"""OSV.dev: the required source for every package ecosystem."""

from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from typing import Any, NamedTuple, Optional
from urllib.parse import quote

from .. import cvss
from ..cache import HOUR
from ..evaluate import evaluate_osv, same_name
from ..http import HttpClient, SourceError
from ..model import (
    AFFECTED,
    COMPLETE,
    FAILED,
    REQUIRED,
    TRUNCATED,
    Advisory,
    Component,
    Evaluation,
    ExcludedRecord,
    Severity,
    SourceResult,
    utc_now,
)

NAME = 'OSV'
URL = 'https://api.osv.dev/v1'
BATCH_SIZE = 1000
MAX_PAGES = 50
WORKERS = 8


# Packagist names are lower case, but these records exist only under the spelling of the repository,
# and the server compares names literally. ``tools/audit_osv_names.py`` lists them.
_SPELLINGS = {
    name.lower(): name
    for name in (
        'KnpLabs/knp-snappy',
        'Studio-42/elFinder',
        'WWBN/AVideo',
        'nilsteampassnet/TeamPass',
        'phpMyFAQ/phpMyFAQ',
        'thorsten/phpMyFAQ',
    )
}


def merge(results: Sequence[SourceResult]) -> SourceResult:
    """One result for several questions about the same component. Any gap makes it incomplete."""
    incomplete = [r for r in results if r.status != COMPLETE]
    status = COMPLETE
    if incomplete:
        status = FAILED if all(r.status == FAILED for r in results) else TRUNCATED
    return replace(
        results[0],
        status=status,
        detail=incomplete[0].detail if incomplete else None,
        advisories=tuple({a.record_id: a for r in results for a in r.advisories}.values()),
        excluded=tuple(dict.fromkeys(e for r in results for e in r.excluded)),
        fetched_at=min(r.fetched_at for r in results),
    )


class Reference(NamedTuple):
    record_id: str
    modified: Optional[str]


class Answer(NamedTuple):
    references: tuple[Reference, ...] = ()
    status: str = COMPLETE
    detail: Optional[str] = None
    fetched_at: str = ''


def severities(record: dict, component: Component, source: str = NAME) -> tuple[Severity, ...]:
    identifier = str(record.get('id') or '')
    entries = list(record.get('severity') or [])
    for affected in record.get('affected') or []:
        package = affected.get('package') or {}
        if same_name(component.ecosystem, package.get('name') or '', component.name):
            entries += affected.get('severity') or []
    found = []
    for entry in entries:
        kind, vector = entry.get('type'), entry.get('score')
        if vector and kind in ('CVSS_V2', 'CVSS_V3', 'CVSS_V4'):
            score = cvss.score(vector)
            found.append(
                Severity(source, identifier, kind, vector, score, None if score is None else cvss.label(score))
            )
    label = (record.get('database_specific') or {}).get('severity')
    if isinstance(label, str) and label:
        found.append(Severity(source, identifier, 'label', label=label.upper()))
    return tuple(dict.fromkeys(found))


def to_advisory(record: dict, component: Component, evaluation: Evaluation, fetched_at: str) -> Advisory:
    identifier = str(record['id'])
    return Advisory(
        source=NAME,
        record_id=identifier,
        evaluation=evaluation,
        aliases=tuple(str(a) for a in record.get('aliases') or []),
        related=tuple(str(r) for r in [*(record.get('related') or []), *(record.get('upstream') or [])]),
        summary=str(record.get('summary') or record.get('details') or ''),
        published=record.get('published'),
        modified=record.get('modified'),
        references=tuple(r['url'] for r in record.get('references') or [] if isinstance(r, dict) and r.get('url')),
        severities=severities(record, component),
        kind='malware' if identifier.startswith('MAL-') else 'vulnerability',
        fetched_at=fetched_at,
    )


def judge(record: Any, component: Component, fetched_at: str, server_matched: bool):
    """Advisory or ExcludedRecord for one full record. ValueError when it is unusable."""
    if not isinstance(record, dict) or not record.get('id'):
        raise ValueError('record without id')
    if record.get('withdrawn'):
        return ExcludedRecord(NAME, str(record['id']), 'withdrawn', tuple(record.get('aliases') or ()))
    try:
        evaluation = evaluate_osv(record, component.ecosystem, component.name, component.version)
        if server_matched:
            # OSV compared this exact version itself. Local ranges only add detail.
            evaluation = replace(evaluation, verdict=AFFECTED, basis='source_exact_version', reason=None)
        return to_advisory(record, component, evaluation, fetched_at)
    except (AttributeError, KeyError, TypeError) as error:
        raise ValueError(f'malformed record {record["id"]}') from error


class OsvSource:
    def __init__(self, http: HttpClient, cache):
        self.http = http
        self.cache = cache

    def lookup(self, components: Sequence[Component], role: str = REQUIRED) -> dict[tuple, SourceResult]:
        """One result per component, including records filed under another spelling of its name."""
        spellings = {c.key: self._spellings(c) for c in components}
        found = self._look_up([s for group in spellings.values() for s in group], role)
        return {key: merge([found[s.key] for s in group]) for key, group in spellings.items()}

    @staticmethod
    def _spellings(component: Component) -> list[Component]:
        if component.ecosystem != 'Packagist':
            return [component]
        usual = component.name.lower()
        names = dict.fromkeys(n for n in (usual, _SPELLINGS.get(usual)) if n)
        return [replace(component, name=name) for name in names]

    def _look_up(self, components: Sequence[Component], role: str) -> dict[tuple, SourceResult]:
        unique = {c.key: c for c in components}
        answers: dict[tuple, Answer] = {}
        records: dict[Reference, tuple[Any, str]] = {}
        missing = []
        for key, component in unique.items():
            stored = self.cache.get(self._cache_key(component), HOUR)
            if stored:
                answers[key] = Answer(tuple(Reference(*r) for r in stored.value), fetched_at=stored.fetched_at)
            else:
                missing.append(component)

        if len(missing) == 1:
            answers[missing[0].key] = self._query(missing[0], records)
        else:
            for start in range(0, len(missing), BATCH_SIZE):
                answers.update(self._batch(missing[start : start + BATCH_SIZE]))
        for component in missing:
            answer = answers[component.key]
            if answer.status == COMPLETE:
                self.cache.put(self._cache_key(component), [list(r) for r in answer.references], answer.fetched_at)

        self._load_records({r for a in answers.values() for r in a.references}, records)
        return {key: self._result(unique[key], answer, records, role) for key, answer in answers.items()}

    @staticmethod
    def _cache_key(component: Component) -> list:
        return [NAME, 'v1', 'query', *component.key]

    @staticmethod
    def _body(component: Component) -> dict:
        return {'package': {'ecosystem': component.ecosystem, 'name': component.name}, 'version': component.version}

    # --- one package ---------------------------------------------------------------------------

    def _query(self, component: Component, records: dict[Reference, tuple[Any, str]]) -> Answer:
        references, tokens = [], []
        fetched_at = utc_now()
        while True:
            body = self._body(component)
            if tokens:
                body['page_token'] = tokens[-1]
            try:
                page = self._object(self.http.post(NAME, f'{URL}/query', body).data)
                vulnerabilities = self._list(page, 'vulns')
            except SourceError as error:
                return Answer(tuple(references), TRUNCATED if references else FAILED, error.code, fetched_at)
            for record in vulnerabilities:
                if not isinstance(record, dict) or not record.get('id'):
                    return Answer(tuple(references), TRUNCATED, 'schema_mismatch', fetched_at)
                reference = Reference(str(record['id']), record.get('modified'))
                references.append(reference)
                records[reference] = record, fetched_at
                self._store_record(reference, record, fetched_at)
            token = page.get('next_page_token')
            if not token:
                return Answer(tuple(references), fetched_at=fetched_at)
            if token in tokens or len(tokens) + 1 >= MAX_PAGES:
                return Answer(tuple(references), TRUNCATED, 'page_limit', fetched_at)
            tokens.append(token)

    # --- many packages -------------------------------------------------------------------------

    def _batch(self, components: Sequence[Component]) -> dict[tuple, Answer]:
        fetched_at = utc_now()
        references: dict[tuple, list[Reference]] = {c.key: [] for c in components}
        tokens: dict[tuple, list[str]] = {c.key: [] for c in components}
        problems: dict[tuple, str] = {}
        pending = list(components)
        while pending:
            queries = []
            for component in pending:
                body = self._body(component)
                if tokens[component.key]:
                    body['page_token'] = tokens[component.key][-1]
                queries.append(body)
            try:
                page = self._object(self.http.post(NAME, f'{URL}/querybatch', {'queries': queries}, timeout=60).data)
                results = self._list(page, 'results')
                if len(results) != len(pending):
                    # Answers are matched by position. A shorter list cannot be assigned safely.
                    raise SourceError(NAME, 'schema_mismatch', 'the batch answer does not match the question')
            except SourceError as error:
                if error.code == 'http_400' and len(pending) > 1:
                    # One unacceptable entry must not hide the results of all the others.
                    middle = len(pending) // 2
                    answers = {**self._batch(pending[:middle]), **self._batch(pending[middle:])}
                    for component in components:
                        answers.setdefault(component.key, self._answer(component.key, references, problems, fetched_at))
                    return answers
                problems.update({c.key: error.code for c in pending})
                break
            following = []
            for component, result in zip(pending, results):
                key, result = component.key, result or {}
                references[key] += [Reference(str(v['id']), v.get('modified')) for v in result.get('vulns') or []]
                token = result.get('next_page_token')
                if not token:
                    continue
                if token in tokens[key] or len(tokens[key]) + 1 >= MAX_PAGES:
                    problems[key] = 'page_limit'
                    continue
                tokens[key].append(token)
                following.append(component)
            pending = following
        return {c.key: self._answer(c.key, references, problems, fetched_at) for c in components}

    @staticmethod
    def _answer(key, references, problems, fetched_at) -> Answer:
        found, problem = tuple(references[key]), problems.get(key)
        if not problem:
            return Answer(found, fetched_at=fetched_at)
        return Answer(found, TRUNCATED if found or problem == 'page_limit' else FAILED, problem, fetched_at)

    # --- full records --------------------------------------------------------------------------

    def _store_record(self, reference: Reference, record: dict, fetched_at: str) -> None:
        if reference.modified:
            self.cache.put([NAME, 'v1', 'vuln', *reference], record, fetched_at)

    def _load_records(self, references: Iterable[Reference], records: dict[Reference, tuple[Any, str]]) -> None:
        missing = []
        for reference in sorted(set(references) - set(records), key=lambda r: r.record_id):
            stored = self.cache.get([NAME, 'v1', 'vuln', *reference], None) if reference.modified else None
            if stored:
                records[reference] = stored.value, stored.fetched_at
            else:
                missing.append(reference)

        def load(reference: Reference):
            try:
                record = self.http.get(NAME, f'{URL}/vulns/{quote(reference.record_id, safe="")}').data
                return record if isinstance(record, dict) and record.get('id') else None
            except SourceError:
                return None

        with ThreadPoolExecutor(WORKERS) as executor:
            for reference, record in zip(missing, executor.map(load, missing)):
                if record is not None:
                    fetched_at = utc_now()
                    records[reference] = record, fetched_at
                    self._store_record(reference, record, fetched_at)

    def _result(self, component: Component, answer: Answer, records, role: str) -> SourceResult:
        advisories, excluded = [], []
        status, detail = answer.status, answer.detail
        for reference in dict.fromkeys(answer.references):
            record, fetched_at = records.get(reference, (None, answer.fetched_at))
            try:
                judged = judge(record, component, fetched_at, server_matched=True)
            except ValueError:
                # The server said this record applies, so it stays in the report without details.
                evaluation = Evaluation(
                    NAME, reference.record_id, AFFECTED, 'source_exact_version', reason='details_unavailable'
                )
                judged = Advisory(NAME, reference.record_id, evaluation, fetched_at=answer.fetched_at)
                status, detail = TRUNCATED, detail or 'details_unavailable'
            (excluded if isinstance(judged, ExcludedRecord) else advisories).append(judged)
        return SourceResult(NAME, role, status, detail, tuple(advisories), tuple(excluded), answer.fetched_at)

    @staticmethod
    def _object(data: Any) -> dict:
        if not isinstance(data, dict):
            raise SourceError(NAME, 'schema_mismatch', 'the answer is not an object')
        return data

    @staticmethod
    def _list(page: dict, field: str) -> list:
        value = page.get(field) or []
        if not isinstance(value, list):
            raise SourceError(NAME, 'schema_mismatch', f'{field} is not a list')
        return value
