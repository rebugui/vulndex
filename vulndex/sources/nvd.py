"""NVD: the required source for standalone software, and a fallback for missing scores."""

from collections.abc import Sequence
from typing import Any, Optional

from .. import cvss
from ..cache import DAY
from ..evaluate import evaluate_cpe
from ..http import HttpClient, RateLimiter, SourceError
from ..model import COMPLETE, FAILED, REQUIRED, TRUNCATED, Advisory, ExcludedRecord, Severity, SourceResult, utc_now
from ..software import Software

NAME = 'NVD'
URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
PAGE_SIZE = 2000
MAX_IDS = 100
_METRICS = (
    ('cvssMetricV40', 'CVSS_V4'),
    ('cvssMetricV31', 'CVSS_V3'),
    ('cvssMetricV30', 'CVSS_V3'),
    ('cvssMetricV2', 'CVSS_V2'),
)


def severities(cve: dict) -> tuple[Severity, ...]:
    found = []
    for field, system in _METRICS:
        for metric in (cve.get('metrics') or {}).get(field) or []:
            data = metric.get('cvssData') or {}
            score, vector = data.get('baseScore'), data.get('vectorString')
            if score is None:
                continue
            # A "Secondary" score was submitted by someone else, usually the publisher of the CVE.
            source = NAME if metric.get('type') == 'Primary' else str(metric.get('source') or NAME)
            found.append(Severity(source, str(cve.get('id')), system, vector, float(score), cvss.label(score)))
    return tuple(dict.fromkeys(found))


def is_rejected(cve: dict) -> bool:
    return str(cve.get('vulnStatus') or '').lower() == 'rejected'


def to_advisory(cve: dict, software: Software, version: str, fetched_at: str) -> Advisory:
    descriptions = cve.get('descriptions') or []
    return Advisory(
        source=NAME,
        record_id=str(cve['id']),
        evaluation=evaluate_cpe(cve, software.cpes, version, software.name),
        summary=next((d.get('value') or '' for d in descriptions if d.get('lang') == 'en'), ''),
        published=cve.get('published'),
        modified=cve.get('lastModified'),
        references=tuple(dict.fromkeys(r['url'] for r in cve.get('references') or [] if r.get('url'))),
        severities=severities(cve),
        disputed='disputed' in ((cve.get('cveTags') and str(cve['cveTags']).lower()) or ''),
        fetched_at=fetched_at,
    )


class NvdSource:
    def __init__(self, http: HttpClient, cache, api_key: Optional[str] = None, limiter: Optional[RateLimiter] = None):
        self.http = http
        self.cache = cache
        self.headers = {'apiKey': api_key} if api_key else None
        self.limiter = limiter or RateLimiter(50 if api_key else 5, 30.0)

    def _pages(self, params: dict[str, Any], store: bool = True) -> tuple[list[dict], Optional[str], str]:
        """Records, reason when incomplete, and time of retrieval. Raises when nothing arrived."""
        key = [NAME, '2.0', params]
        stored = self.cache.get(key, DAY)
        if stored:
            return stored.value, None, stored.fetched_at
        records: list[dict] = []
        fetched_at = utc_now()
        while True:
            query = {**params, 'resultsPerPage': PAGE_SIZE, 'startIndex': len(records)}
            try:
                data = self.http.get(
                    NAME, URL, params=query, headers=self.headers, timeout=60, limiter=self.limiter
                ).data
                try:
                    total = int(data['totalResults'])
                    page = [entry['cve'] for entry in data['vulnerabilities']]
                except (KeyError, TypeError, ValueError) as error:
                    raise SourceError(NAME, 'schema_mismatch', 'unexpected document') from error
            except SourceError as error:
                if records:
                    return records, error.code, fetched_at
                raise
            records += page
            if len(records) >= total:
                if store:
                    self.cache.put(key, records, fetched_at)
                return records, None, fetched_at
            if not page:
                return records, 'page_limit', fetched_at

    def lookup(self, software: Software, version: str) -> SourceResult:
        advisories, excluded, seen = [], [], set()
        problem, fetched_at = None, utc_now()
        for name in software.cpe_names(version):
            try:
                records, reason, fetched_at = self._pages({'cpeName': name, 'isVulnerable': ''})
            except SourceError as error:
                problem = error.code
                continue
            problem = problem or reason
            for cve in records:
                try:
                    if cve['id'] in seen:
                        continue
                    seen.add(cve['id'])
                    if is_rejected(cve):
                        excluded.append(ExcludedRecord(NAME, cve['id'], 'rejected'))
                    else:
                        advisories.append(to_advisory(cve, software, version, fetched_at))
                except (AttributeError, KeyError, TypeError, ValueError):
                    problem = problem or 'schema_mismatch'
        status = COMPLETE if not problem else TRUNCATED if advisories or excluded else FAILED
        return SourceResult(NAME, REQUIRED, status, problem, tuple(advisories), tuple(excluded), fetched_at)

    def issuer_candidates(self, keyword: str, software: Software, since: str) -> tuple[list[str], Optional[str]]:
        """(IDs of CVEs whose issuer record must be read, reason when incomplete).

        These have the keyword in their text and either no CPE names yet, or CPE names of this software
        and a date from ``since`` on: NVD sometimes leaves out a branch that the issuer lists.
        """
        key = [NAME, '2.0', 'issuer_candidates', keyword, software.cpes, since]
        stored = self.cache.get(key, DAY)
        if stored:
            return stored.value, None
        records, reason, fetched_at = self._pages({'keywordSearch': keyword, 'noRejected': ''}, store=False)
        names = [f'cpe:2.3:{cpe}:' for cpe in software.cpes]

        def wanted(cve: dict) -> bool:
            configurations = cve.get('configurations')
            if not configurations:
                return True
            return str(cve.get('published') or '') >= since and any(name in str(configurations) for name in names)

        found = sorted(str(r.get('id')) for r in records if wanted(r))
        if not reason:
            self.cache.put(key, found, fetched_at)
        return found, reason

    def by_id(self, identifiers: Sequence[str]) -> dict[str, tuple[dict, str]]:
        """CVE ID -> (record, time). Unknown IDs are missing. Raises SourceError on failure."""
        found = {}
        ordered = sorted(set(identifiers))
        for start in range(0, len(ordered), MAX_IDS):
            records, reason, fetched_at = self._pages({'cveIds': ','.join(ordered[start : start + MAX_IDS])})
            if reason:
                raise SourceError(NAME, reason)
            found.update({str(r.get('id')): (r, fetched_at) for r in records})
        return found
