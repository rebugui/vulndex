"""Advisories that a language community files itself, often before or without OSV.

* Packagist: the feed behind ``composer audit``. It joins GitHub with FriendsOfPHP/security-advisories.
* RubySec: ruby-advisory-db, the database behind ``bundler-audit``.
"""

import io
import re
import tarfile
from collections.abc import Iterable, Sequence
from typing import Any, Callable, NamedTuple, Optional

from .. import cvss
from ..cache import DAY, HOUR
from ..evaluate import Span, Verdict, check_spans, parse_conditions
from ..http import HttpClient, SourceError
from ..model import (
    AFFECTED,
    COMPLETE,
    FAILED,
    NOT_AFFECTED,
    REQUIRED,
    TRUNCATED,
    UNDETERMINED,
    Advisory,
    Component,
    Evaluation,
    Severity,
    SourceResult,
    utc_now,
)
from ..versions import parser_for


class Answer(NamedTuple):
    records: list[dict]
    problem: Optional[str]
    fetched_at: str


def _identifiers(texts: Iterable[Any]) -> tuple[str, ...]:
    found = re.findall(r'CVE-\d{4}-\d{4,}|GHSA(?:-[a-z0-9]{4}){3}', ' '.join(str(t) for t in texts if t))
    return tuple(dict.fromkeys(found))


class _Source:
    name: str

    def __init__(self, http: HttpClient, cache):
        self.http = http
        self.cache = cache

    def _records(self, names: Sequence[str]) -> dict[str, Answer]:
        raise NotImplementedError

    def _advisory(self, record: dict, component: Component, fetched_at: str) -> Advisory:
        raise NotImplementedError

    def lookup(self, components: Sequence[Component]) -> dict[tuple, SourceResult]:
        answers = self._records(sorted({self._key(c) for c in components})) if components else {}
        return {c.key: self._result(c, answers[self._key(c)]) for c in components}

    @staticmethod
    def _key(component: Component) -> str:
        return component.name

    def _result(self, component: Component, answer: Answer) -> SourceResult:
        advisories, problem = [], answer.problem
        for record in answer.records:
            try:
                advisories.append(self._advisory(record, component, answer.fetched_at))
            except (AttributeError, KeyError, TypeError, ValueError):
                problem = problem or 'schema_mismatch'
        status = COMPLETE if not problem else TRUNCATED if advisories else FAILED
        return SourceResult(self.name, REQUIRED, status, problem, tuple(advisories), (), answer.fetched_at)


# --- Packagist -----------------------------------------------------------------------------------


class PackagistSource(_Source):
    name = 'Packagist'
    url = 'https://packagist.org/api/security-advisories/'
    chunk = 100

    @staticmethod
    def _key(component: Component) -> str:
        return component.name.lower()

    def _records(self, names: Sequence[str]) -> dict[str, Answer]:
        answers, missing = {}, []
        for name in names:
            stored = self.cache.get([self.name, 'advisories', name], HOUR)
            if stored:
                answers[name] = Answer(stored.value, None, stored.fetched_at)
            else:
                missing.append(name)
        for start in range(0, len(missing), self.chunk):
            wanted, fetched_at = missing[start : start + self.chunk], utc_now()
            try:
                data = self.http.get(self.name, self.url, params={'packages[]': wanted}).data
                # PHP writes an empty mapping as [].
                found = data['advisories'] or {}
                records = {name: list(found.get(name) or []) for name in wanted}
            except SourceError as error:
                answers.update({name: Answer([], error.code, fetched_at) for name in wanted})
                continue
            except (AttributeError, KeyError, TypeError):
                answers.update({name: Answer([], 'schema_mismatch', fetched_at) for name in wanted})
                continue
            for name, entries in records.items():
                answers[name] = Answer(entries, None, fetched_at)
                self.cache.put([self.name, 'advisories', name], entries, fetched_at)
        return answers

    def _advisory(self, record: dict, component: Component, fetched_at: str) -> Advisory:
        text, parse = str(record['affectedVersions']), parser_for('Packagist')
        try:
            spans = [_composer_span(part) for part in re.split(r'\|\|?', text)]
            verdict = check_spans(component.version, [s._replace(fixed=_fix(s)) for s in spans], parse)
        except ValueError:
            verdict = Verdict(UNDETERMINED, reason='range_unparseable')
        others = [s.get('remoteId') for s in record.get('sources') or []]
        aliases = _identifiers([record.get('cve'), *others])
        identifier = str(record['advisoryId'])
        label = str(record.get('severity') or '').upper()
        return Advisory(
            source=self.name,
            record_id=identifier,
            evaluation=_evaluation(self.name, identifier, verdict, text),
            aliases=aliases,
            summary=str(record.get('title') or ''),
            published=record.get('reportedAt'),
            references=(record['link'],) if record.get('link') else (),
            severities=(Severity(self.name, identifier, 'label', label=label),) if label else (),
            fetched_at=fetched_at,
        )


def _composer_span(text: str) -> Span:
    """One alternative of a Composer constraint. ValueError when it uses another notation."""
    text = text.strip()
    if text == '*':
        return Span()
    text = re.sub(r'^(\S+)\s+-\s+(\d+\.\d+\.\d+\S*)$', r'>=\1,<=\2', text)
    text = re.sub(r'(?<=[^<>=,\s])\s+(?=[<>=])', ',', text)  # a space also joins conditions
    if text[:1] not in '<>=':
        text = f'={text}'
    return _strictest([_with_prereleases(parse_conditions(part)) for part in text.split(',')], parser_for('Packagist'))


def _with_prereleases(span: Span) -> Span:
    """Composer reads "<2.0" as "<2.0-dev" and ">=2.0" as ">=2.0-dev": 2.0-RC1 already belongs to 2.0."""
    if span.lower == span.upper:
        return span
    lower = f'{span.lower}-dev' if span.lower_inclusive and _is_stable(span.lower) else span.lower
    upper = f'{span.upper}-dev' if not span.upper_inclusive and _is_stable(span.upper) else span.upper
    return span._replace(lower=lower, upper=upper)


def _strictest(conditions: Sequence[Span], parse: Callable[[str], Any]) -> Span:
    """All conditions apply together."""
    span = Span()
    for condition in conditions:
        if condition.lower and (span.lower is None or parse(condition.lower) >= parse(span.lower)):
            span = span._replace(lower=condition.lower, lower_inclusive=condition.lower_inclusive)
        if condition.upper and (span.upper is None or parse(condition.upper) <= parse(span.upper)):
            span = span._replace(upper=condition.upper, upper_inclusive=condition.upper_inclusive)
    return span


def _is_stable(version: Optional[str]) -> bool:
    return bool(re.fullmatch(r'v?[\d.]+', version or ''))


def _fix(span: Span) -> Optional[str]:
    return re.sub('-dev$', '', span.upper) if span.upper and not span.upper_inclusive else None


def _evaluation(source: str, identifier: str, verdict: Verdict, shown: str) -> Evaluation:
    return Evaluation(
        source, identifier, verdict.verdict, 'range', verdict.matched, verdict.fixed, verdict.reason, shown
    )


# --- RubySec -------------------------------------------------------------------------------------

_FIELD = re.compile(r'^([a-z_0-9]+):[ \t]*(.*)$')
_KEPT = ('gem', 'platform', 'cve', 'ghsa', 'osvdb', 'url', 'title', 'date', 'cvss_v3', 'cvss_v4')
_LISTS = ('patched_versions', 'unaffected_versions')


def parse_ruby_advisory(text: str) -> dict:
    """The top-level fields needed here. The files use a small, linted subset of YAML."""
    record: dict[str, Any] = {name: [] for name in _LISTS}
    field = None
    for line in text.splitlines():
        match = _FIELD.match(line)
        if match:
            field, value = match.groups()
            if field in _LISTS and value.strip() not in ('', '[]'):
                raise ValueError(f'unexpected list notation: {line!r}')
            if field in _KEPT:
                record[field] = value if field == 'title' else _scalar(value)
        elif field in _LISTS and line.strip() and not line.lstrip().startswith('#'):
            item = re.fullmatch(r'\s*-\s+(.*)', line)
            if not item:
                raise ValueError(f'unexpected list entry: {line!r}')
            record[field].append(_scalar(item.group(1)))
        elif field == 'title' and line.startswith(' '):  # folded over several lines
            record['title'] = f'{record["title"]} {line.strip()}'
    record['title'] = _scalar(re.sub(r'^[>|]-?\s', '', record.get('title', '')))
    return record


def _scalar(text: str) -> str:
    text = text.strip()
    if text[:1] in ('"', "'"):
        return text[1 : text.rindex(text[0]) or None].replace('\\"', '"')
    return re.sub(r'\s+#.*$', '', text)


def ruby_spans(requirement: str) -> Span:
    """'~> 5.2.4, >= 5.2.4.3' -> Span."""
    conditions = []
    for part in requirement.split(','):
        text = part.strip()
        pessimistic = re.fullmatch(r'~>\s*(\S+)', text)
        if pessimistic:
            value = pessimistic.group(1)
            numbers = re.match(r'\d+(?:\.\d+)*', value)
            if not numbers:
                raise ValueError(f'unreadable requirement: {text!r}')
            parts = numbers.group().split('.')
            kept = parts[:-1] or parts
            conditions.append(Span(value, '.'.join([*kept[:-1], str(int(kept[-1]) + 1)]) + '.a'))
        else:
            conditions.append(parse_conditions(text if re.match('[<>=]', text) else f'= {text}'))
    return _strictest(conditions, parser_for('RubyGems'))


class RubySecSource(_Source):
    name = 'RubySec'
    url = 'https://codeload.github.com/rubysec/ruby-advisory-db/tar.gz/refs/heads/master'
    minimum = 1000  # the database had 1,632 advisories on 2026-12-31

    def _records(self, names: Sequence[str]) -> dict[str, Answer]:
        key = [self.name, 'v1', 'database']
        stored = self.cache.get(key, DAY)
        if stored:
            database, problem, fetched_at = stored.value['gems'], stored.value['problem'], stored.fetched_at
        else:
            fetched_at = utc_now()
            try:
                database, problem = self._read(self.http.get(self.name, self.url, timeout=60, binary=True).data)
            except SourceError as error:
                return {name: Answer([], error.code, fetched_at) for name in names}
            self.cache.put(key, {'gems': database, 'problem': problem}, fetched_at)
        return {name: Answer(database.get(name, []), problem.get(name), fetched_at) for name in names}

    def _read(self, archive: bytes) -> tuple[dict[str, list[dict]], dict[str, str]]:
        """({gem: advisories}, {gem: reason when one of its files could not be read})."""
        gems: dict[str, list[dict]] = {}
        problems: dict[str, str] = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(archive), mode='r:gz') as files:
                for member in files:
                    path = re.fullmatch(r'[^/]+/gems/([^/]+)/([^/]+)\.yml', member.name)
                    if not path or not member.isfile() or member.size > 1024 * 1024:
                        continue
                    try:
                        record = parse_ruby_advisory(files.extractfile(member).read().decode('utf-8'))
                        record['id'] = path.group(2)
                        gems.setdefault(path.group(1), []).append(record)
                    except ValueError:
                        problems[path.group(1)] = 'schema_mismatch'
        except (tarfile.TarError, OSError, EOFError) as error:
            raise SourceError(self.name, 'schema_mismatch', 'unreadable archive') from error
        if sum(map(len, gems.values())) < self.minimum:
            raise SourceError(self.name, 'schema_mismatch', 'the archive has too few advisories')
        return gems, problems

    def _advisory(self, record: dict, component: Component, fetched_at: str) -> Advisory:
        parse = parser_for('RubyGems')
        safe = [ruby_spans(text) for text in (*record['patched_versions'], *record['unaffected_versions'])]
        outside = check_spans(component.version, safe, parse) if safe else Verdict(NOT_AFFECTED)
        if outside.verdict == UNDETERMINED:
            verdict = outside
        elif outside.verdict == AFFECTED:  # inside one of the safe ranges
            verdict = Verdict(NOT_AFFECTED)
        elif record.get('platform'):
            verdict = Verdict(UNDETERMINED, reason='environment_unknown')
        else:
            installed = parse(component.version)
            lowest = [s.lower for s in map(ruby_spans, record['patched_versions']) if s.lower and s.lower_inclusive]
            fixes = tuple(v for v in sorted(lowest, key=parse) if parse(v) > installed)
            verdict = Verdict(AFFECTED, self._shown(record), fixes)
        cve, ghsa = record.get('cve'), record.get('ghsa')
        aliases = (*([f'CVE-{cve}'] if cve else []), *([f'GHSA-{ghsa}'] if ghsa else []))
        identifier = aliases[0] if aliases else str(record['id'])
        severities = []
        for field, system in (('cvss_v4', 'CVSS_V4'), ('cvss_v3', 'CVSS_V3')):
            if record.get(field):
                score = float(record[field])
                severities.append(Severity(self.name, identifier, system, None, score, cvss.label(score)))
        return Advisory(
            source=self.name,
            record_id=identifier,
            evaluation=_evaluation(self.name, identifier, verdict, self._shown(record)),
            aliases=aliases,
            summary=str(record.get('title') or ''),
            published=record.get('date'),
            references=(record['url'],) if record.get('url') else (),
            severities=tuple(severities),
            fetched_at=fetched_at,
        )

    @staticmethod
    def _shown(record: dict) -> str:
        platform = f' on {record["platform"]}' if record.get('platform') else ''
        safe = [*record['patched_versions'], *record['unaffected_versions']]
        return ('all versions except ' + ' or '.join(safe) if safe else 'all versions') + platform
