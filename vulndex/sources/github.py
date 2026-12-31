"""GitHub global security advisories: an optional second opinion, asked for many names at once."""

from collections.abc import Sequence
from typing import Any, Optional
from urllib.parse import urlencode, urlsplit

from .. import cvss
from ..cache import HOUR
from ..evaluate import evaluate_github, normalise_name
from ..http import HttpClient, SourceError
from ..model import (
    FAILED,
    NOT_AFFECTED,
    OPTIONAL,
    SKIPPED,
    TRUNCATED,
    Advisory,
    Component,
    ExcludedRecord,
    Severity,
    SourceResult,
    utc_now,
)

NAME = 'GitHub'
URL = 'https://api.github.com'
API_VERSION = '2022-11-28'
MAX_QUERY_BYTES = 6000
MAX_NAMES = 300
MAX_PAGES = 100
ECOSYSTEMS = {
    'npm': 'npm',
    'PyPI': 'pip',
    'Maven': 'maven',
    'Go': 'go',
    'crates.io': 'rust',
    'RubyGems': 'rubygems',
    'Packagist': 'composer',
    'NuGet': 'nuget',
}


def split_names(ecosystem: str, names: Sequence[str]) -> list[list[str]]:
    """Chunks whose encoded query string stays below the URL length GitHub accepts."""
    chunks: list[list[str]] = []
    for name in names:
        candidate = [*chunks[-1], name] if chunks else [name]
        if not chunks or len(candidate) > MAX_NAMES or len(urlencode(_params(ecosystem, candidate))) > MAX_QUERY_BYTES:
            chunks.append([name])
        else:
            chunks[-1] = candidate
    return chunks


def _params(ecosystem: str, names: Sequence[str]) -> dict[str, Any]:
    return {'ecosystem': ecosystem, 'affects': ','.join(names), 'per_page': 100}


class GitHubSource:
    def __init__(self, http: HttpClient, cache, token: Optional[str] = None):
        self.http = http
        self.cache = cache
        self.headers = {'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': API_VERSION}
        if token:
            self.headers['Authorization'] = f'Bearer {token}'

    @staticmethod
    def skipped(components: Sequence[Component]) -> dict[tuple, SourceResult]:
        return {c.key: SourceResult(NAME, OPTIONAL, SKIPPED, 'no_credentials') for c in components}

    def lookup(self, components: Sequence[Component], role: str = OPTIONAL) -> dict[tuple, SourceResult]:
        names: dict[str, dict[str, str]] = {}
        for component in components:
            names.setdefault(component.ecosystem, {})[normalise_name(component.ecosystem, component.name)] = (
                component.name
            )
        answers: dict[tuple[str, str], tuple[list[dict], Optional[str], str]] = {}
        chunks = []
        for ecosystem, wanted in names.items():
            missing = []
            for normalised in sorted(wanted):
                stored = self.cache.get(self._cache_key(ecosystem, normalised), HOUR)
                if stored:
                    answers[ecosystem, normalised] = stored.value, None, stored.fetched_at
                else:
                    missing.append(normalised)
            chunks += [(ecosystem, chunk) for chunk in split_names(ECOSYSTEMS[ecosystem], missing)]

        problem = self._budget_problem(len(chunks))
        for ecosystem, chunk in chunks:
            if problem:
                answers.update({(ecosystem, name): ([], problem, utc_now()) for name in chunk})
            else:
                self._fetch(ecosystem, chunk, answers)
        return {c.key: self._result(c, answers, role) for c in components}

    @staticmethod
    def _cache_key(ecosystem: str, name: str) -> list:
        return [NAME, API_VERSION, 'advisories', ecosystem, name]

    def _budget_problem(self, requests_needed: int) -> Optional[str]:
        """Do not start a lookup that cannot finish within the remaining rate limit."""
        if requests_needed < 2:
            return None
        try:
            limits = self.http.get(NAME, f'{URL}/rate_limit', headers=self.headers).data
            remaining = int(limits['resources']['core']['remaining'])
        except SourceError as error:
            return error.code
        except (KeyError, TypeError, ValueError):
            return 'schema_mismatch'
        return 'rate_limited' if remaining < requests_needed else None

    def _fetch(self, ecosystem: str, names: list[str], answers: dict) -> None:
        fetched_at = utc_now()
        try:
            records, problem = self._pages(ECOSYSTEMS[ecosystem], names)
        except SourceError as error:
            if error.code == 'http_414' and len(names) > 1:
                middle = len(names) // 2
                self._fetch(ecosystem, names[:middle], answers)
                self._fetch(ecosystem, names[middle:], answers)
                return
            records, problem = [], error.code

        found: dict[str, list[dict]] = {name: [] for name in names}
        for record in records:
            affected = {
                normalise_name(ecosystem, package.get('name') or '')
                for package in ((v.get('package') or {}) for v in record.get('vulnerabilities') or [])
                if (package.get('ecosystem') or '').lower() == ECOSYSTEMS[ecosystem]
            }
            for name in affected & set(names):
                found[name].append(record)
        if records and not any(found.values()):
            problem = 'filter_not_applied'
        for name in names:
            answers[ecosystem, name] = found[name], problem, fetched_at
            if not problem:
                self.cache.put(self._cache_key(ecosystem, name), found[name], fetched_at)

    def _pages(self, ecosystem: str, names: list[str]) -> tuple[list[dict], Optional[str]]:
        records: list[dict] = []
        url, params, visited = f'{URL}/advisories', _params(ecosystem, names), set()
        while url:
            visited.add(url)
            try:
                reply = self.http.get(NAME, url, params=params, headers=self.headers)
            except SourceError as error:
                if records:
                    return records, error.code
                raise
            if not isinstance(reply.data, list) or not all(isinstance(r, dict) for r in reply.data):
                raise SourceError(NAME, 'schema_mismatch', 'the answer is not a list of advisories')
            records += reply.data
            url, params = reply.next_url, None  # the link already carries the query
            if url and urlsplit(url)[:2] != urlsplit(URL)[:2]:
                return records, 'unexpected_next_host'  # never send the token to another host
            if url and (url in visited or len(visited) >= MAX_PAGES):
                return records, 'page_limit'
        return records, None

    def _result(self, component: Component, answers: dict, role: str) -> SourceResult:
        key = component.ecosystem, normalise_name(component.ecosystem, component.name)
        records, problem, fetched_at = answers[key]
        advisories, excluded = [], []
        for record in records:
            try:
                advisory = self._advisory(record, component, fetched_at)
                if not record.get('withdrawn_at'):
                    advisories.append(advisory)
                elif advisory.evaluation.verdict != NOT_AFFECTED:
                    excluded.append(ExcludedRecord(NAME, advisory.record_id, 'withdrawn', advisory.aliases))
            except (AttributeError, KeyError, TypeError):
                problem = problem or 'schema_mismatch'
        status = 'complete' if not problem else TRUNCATED if advisories or excluded else FAILED
        return SourceResult(NAME, role, status, problem, tuple(advisories), tuple(excluded), fetched_at)

    @staticmethod
    def _advisory(record: dict, component: Component, fetched_at: str) -> Advisory:
        identifier = str(record['ghsa_id'])
        evaluation = evaluate_github(
            record, component.ecosystem, component.name, component.version, ECOSYSTEMS[component.ecosystem]
        )
        severities = []
        scores = record.get('cvss_severities') or {'cvss_v3': record.get('cvss')}
        for field, system in (('cvss_v4', 'CVSS_V4'), ('cvss_v3', 'CVSS_V3')):
            entry = scores.get(field) or {}
            vector = entry.get('vector_string')
            if vector:  # without a vector GitHub sends 0.0, which means "not scored"
                score = entry.get('score') or cvss.score(vector)
                severities.append(
                    Severity(NAME, identifier, system, vector, score, None if score is None else cvss.label(score))
                )
        if record.get('severity') and record['severity'] != 'unknown':
            severities.append(Severity(NAME, identifier, 'label', label=record['severity'].upper()))
        references = [r.get('url') if isinstance(r, dict) else r for r in record.get('references') or []]
        return Advisory(
            source=NAME,
            record_id=identifier,
            evaluation=evaluation,
            aliases=tuple(i['value'] for i in record.get('identifiers') or [] if i.get('value')),
            summary=str(record.get('summary') or record.get('description') or ''),
            published=record.get('published_at'),
            modified=record.get('updated_at'),
            references=tuple(r for r in [*references, record.get('html_url')] if r),
            severities=tuple(severities),
            kind='malware' if record.get('type') == 'malware' else 'vulnerability',
            fetched_at=fetched_at,
        )
