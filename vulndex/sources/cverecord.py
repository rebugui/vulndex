"""Official CVE records, found through the CIRCL vendor/product search.

NVD can only be searched by product for CVEs it has already analysed. This source looks for
the ones it has not, and evaluates the ranges published by the CVE's own issuer. Issuers use
their own names ("F5/NGINX Open Source"), not those of CPE, so the search uses the issuers' names.
"""

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any, NamedTuple, Optional
from urllib.parse import quote

from .. import cvss
from ..cache import DAY
from ..evaluate import evaluate_cve_record
from ..http import HttpClient, RateLimiter, SourceError
from ..model import (
    AFFECTED,
    COMPLETE,
    FAILED,
    NOT_AFFECTED,
    REQUIRED,
    TRUNCATED,
    UNDETERMINED,
    Advisory,
    ExcludedRecord,
    Severity,
    SourceResult,
    utc_now,
)
from ..software import Software
from .nvd import NvdSource, is_rejected, to_advisory

NAME = 'CVE'
SEARCH_URL = 'https://vulnerability.circl.lu/api/vulnerability/search'
RECORD_URL = 'https://cveawg.mitre.org/api/cve'
PAGE_SIZE = 100
MAX_PAGES = 40
WORKERS = 8
# Results arrive newest first. NVD analysed practically everything published before its backlog
# began in February 2024, so older pages cannot add anything.
OLDEST = '2023-12-01'
_ID = re.compile(r'CVE-\d{4}-\d{4,}')


def severities(record: dict) -> tuple[Severity, ...]:
    containers = record.get('containers') or {}
    identifier = str((record.get('cveMetadata') or {}).get('cveId'))
    found = []
    for metric in (containers.get('cna') or {}).get('metrics') or []:
        for field, system in (
            ('cvssV4_0', 'CVSS_V4'),
            ('cvssV3_1', 'CVSS_V3'),
            ('cvssV3_0', 'CVSS_V3'),
            ('cvssV2_0', 'CVSS_V2'),
        ):
            data = metric.get(field) or {}
            if data.get('baseScore') is not None:
                score = float(data['baseScore'])
                found.append(Severity(NAME, identifier, system, data.get('vectorString'), score, cvss.label(score)))
    return tuple(dict.fromkeys(found))


class Candidates(NamedTuple):
    records: dict[str, tuple[Any, str]]  # CVE ID: (record or None, time)
    problem: Optional[str]  # why the list is incomplete


class CveRecordSource:
    def __init__(self, http: HttpClient, cache, nvd: NvdSource, limiter: Optional[RateLimiter] = None):
        self.http = http
        self.cache = cache
        self.nvd = nvd
        self.limiter = limiter or RateLimiter(20, 60.0)

    def _search(self, vendor: str, product: str) -> tuple[dict[str, Any], str, Optional[str]]:
        """({CVE ID: record or None}, time, reason when incomplete) for one product."""
        key = ['CIRCL', 'v2', 'search', vendor, product]
        stored = self.cache.get(key, DAY)
        if stored:
            return stored.value, stored.fetched_at, None
        records: dict[str, Any] = {}
        fetched_at = utc_now()
        for page in range(1, MAX_PAGES + 1):
            url = f'{SEARCH_URL}/{quote(vendor, safe="")}/{quote(product, safe="")}'
            try:
                data = self.http.get(
                    NAME, url, params={'per_page': PAGE_SIZE, 'page': page}, timeout=60, limiter=self.limiter
                ).data
            except SourceError as error:
                if page == 1:
                    raise
                return records, fetched_at, error.code
            try:
                groups, count, newest = data['results'], 0, ''
                for group, entries in groups.items():
                    count += len(entries)
                    if group != 'cvelistv5':
                        continue
                    for entry in entries:
                        identifier, record = entry if isinstance(entry, list) else (entry.get('id'), entry)
                        match = _ID.fullmatch(str(identifier).upper())
                        if match:
                            records[match.group()] = record if isinstance(record, dict) else None
                            published = ((record or {}).get('cveMetadata') or {}).get('datePublished')
                            newest = max(newest, str(published or '9999'))
            except (AttributeError, KeyError, TypeError, ValueError) as error:
                raise SourceError(NAME, 'schema_mismatch', 'unexpected search document') from error
            if count < PAGE_SIZE or '' < newest < OLDEST:
                self.cache.put(key, records, fetched_at)
                return records, fetched_at, None
        return records, fetched_at, 'page_limit'

    def candidates(self, software: Software) -> Candidates:
        """Every CVE whose issuer record may name this software."""
        found: dict[str, tuple[Any, str]] = {}
        problem = None

        def search(name: str):
            vendor, product = ('n/a', name[4:]) if name.startswith('n/a/') else name.split('/', 1)
            try:
                if vendor != 'n/a':
                    return self._search(vendor, product)
                # The search cannot express a vendor with a slash. NVD finds these by their text.
                identifiers, reason = self.nvd.issuer_candidates(product, software, OLDEST)
                return dict.fromkeys(identifiers), utc_now(), reason
            except SourceError as error:
                return {}, utc_now(), error.code

        with ThreadPoolExecutor(3) as executor:
            for records, fetched_at, reason in executor.map(search, software.cve_products):
                problem = problem or reason
                found.update({i: (record, fetched_at) for i, record in records.items()})
        return Candidates(found, problem)

    def _record(self, identifier: str) -> dict:
        key = [NAME, 'record', identifier]
        stored = self.cache.get(key, DAY)
        if stored:
            return stored.value
        data = self.http.get(NAME, f'{RECORD_URL}/{identifier}').data
        if not isinstance(data, dict):
            raise SourceError(NAME, 'schema_mismatch', 'unexpected record')
        self.cache.put(key, data)
        return data

    def lookup(self, software: Software, version: str, first: SourceResult, candidates: Candidates) -> SourceResult:
        """Evaluate the issuer's ranges. ``first`` is what NVD said about this version."""
        rejected = {r.record_id for r in first.excluded}
        confirmed = {a.record_id for a in first.advisories if a.evaluation.verdict == AFFECTED}
        candidates, problem = {i: c for i, c in candidates.records.items() if i not in rejected}, candidates.problem
        fetched_at = min((when for _, when in candidates.values()), default=utc_now())

        def load(item):
            identifier, (record, _) = item
            try:
                return record or self._record(identifier)
            except SourceError as error:
                return error

        ordered = sorted(candidates.items())
        with ThreadPoolExecutor(WORKERS) as executor:
            loaded = list(executor.map(load, ordered))
        advisories: list[Advisory] = []
        excluded: list[ExcludedRecord] = []
        named = {}
        for (identifier, (_, when)), record in zip(ordered, loaded):
            try:
                if isinstance(record, SourceError):
                    raise record
                if str((record.get('cveMetadata') or {}).get('state') or '').upper() == 'REJECTED':
                    excluded.append(ExcludedRecord(NAME, identifier, 'rejected'))
                    continue
                evaluation = evaluate_cve_record(record, software.cve_products, version, software.name)
                # An unreadable range adds nothing to a finding, but a disagreement is worth showing.
                if evaluation and not (identifier in confirmed and evaluation.verdict == UNDETERMINED):
                    named[identifier] = self._advisory(record, identifier, evaluation, when)
            except SourceError as error:
                problem = problem or error.code
            except (AttributeError, KeyError, TypeError, ValueError):
                problem = problem or 'schema_mismatch'
        opinions = self._nvd_opinions(
            {i: a for i, a in named.items() if a.evaluation.verdict != NOT_AFFECTED and i not in confirmed},
            software,
            version,
        )
        # NVD did analyse these. An unreadable range adds nothing to its answer.
        settled = {
            o.record_id
            for o in opinions
            if o.evaluation.verdict == NOT_AFFECTED and named[o.record_id].evaluation.verdict == UNDETERMINED
        }
        advisories += [a for a in (*named.values(), *opinions) if a.record_id not in settled]
        status = COMPLETE if not problem else TRUNCATED if advisories or excluded else FAILED
        return SourceResult(NAME, REQUIRED, status, problem, tuple(advisories), tuple(excluded), fetched_at)

    def _nvd_opinions(self, named: dict[str, Advisory], software: Software, version: str) -> list[Advisory]:
        """NVD may have analysed a candidate under another range: keep its answer as evidence too."""
        if not named:
            return []
        try:
            records = self.nvd.by_id(list(named))
        except SourceError:
            return []
        found = []
        for cve, fetched_at in records.values():
            if is_rejected(cve):
                continue
            advisory = to_advisory(cve, software, version, fetched_at)
            if advisory.evaluation.reason not in ('not_enriched', 'product_not_listed'):
                found.append(advisory)
        return found

    @staticmethod
    def _advisory(record: dict, identifier: str, evaluation, fetched_at: str) -> Advisory:
        metadata, cna = record.get('cveMetadata') or {}, (record.get('containers') or {}).get('cna') or {}
        descriptions = cna.get('descriptions') or []
        return Advisory(
            source=NAME,
            record_id=identifier,
            evaluation=evaluation,
            summary=next((d.get('value') or '' for d in descriptions if str(d.get('lang')).startswith('en')), ''),
            published=metadata.get('datePublished'),
            modified=metadata.get('dateUpdated'),
            references=tuple(r['url'] for r in cna.get('references') or [] if r.get('url')),
            severities=severities(record),
            disputed='disputed' in [str(t).lower() for t in cna.get('tags') or []],
            fetched_at=fetched_at,
        )
