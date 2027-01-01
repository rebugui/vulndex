"""Decide whether a version is affected by a source record.

Every function answers affected, not affected or undetermined. Anything that cannot be read
or compared is undetermined: it is never treated as a match and never as a proof of safety.
"""

import re
from collections.abc import Iterable, Sequence
from typing import Any, NamedTuple, Optional

from .model import AFFECTED, NOT_AFFECTED, SOFTWARE, UNDETERMINED, Evaluation
from .versions import Parser, before_release, parser_for

ANY = ('*', '-')


class Span(NamedTuple):
    """One contiguous affected range. Missing bounds are open."""

    lower: Optional[str] = None
    upper: Optional[str] = None
    lower_inclusive: bool = True
    upper_inclusive: bool = False
    fixed: Optional[str] = None

    def __str__(self) -> str:
        if self.lower is not None and self.lower == self.upper:
            return f'={self.lower}'
        parts = []
        if self.lower is not None:
            parts.append(('>=' if self.lower_inclusive else '>') + self.lower)
        if self.upper is not None:
            parts.append(('<=' if self.upper_inclusive else '<') + self.upper)
        return ', '.join(parts) or '*'

    def contains(self, key: Any, parse: Parser) -> bool:
        if self.lower is not None:
            lower = parse(self.lower)
            if key < lower or (key == lower and not self.lower_inclusive):
                return False
        if self.upper is not None:
            upper = parse(self.upper)
            if key > upper or (key == upper and not self.upper_inclusive):
                return False
        return True


class Verdict(NamedTuple):
    verdict: str
    matched: Optional[str] = None
    fixed: tuple[str, ...] = ()
    reason: Optional[str] = None


def join(spans: Iterable[Any]) -> Optional[str]:
    return ' | '.join(dict.fromkeys(str(span) for span in spans)) or None


def check_spans(version: Optional[str], spans: Sequence[Span], parse: Optional[Parser]) -> Verdict:
    """Spans are alternatives: one match is enough, one unreadable span leaves doubt."""
    if parse is None:
        return Verdict(UNDETERMINED, reason='no_comparator')
    try:
        key = parse(version or '')
    except ValueError:
        return Verdict(UNDETERMINED, reason='version_unparseable')
    matched, unreadable = [], False
    for span in spans:
        try:
            if span.contains(key, parse):
                matched.append(span)
        except ValueError:
            unreadable = True
    if matched:
        return Verdict(AFFECTED, join(matched), tuple(dict.fromkeys(s.fixed for s in matched if s.fixed)))
    if unreadable:
        return Verdict(UNDETERMINED, reason='range_unparseable')
    return Verdict(NOT_AFFECTED)


def combine(verdicts: Sequence[Verdict]) -> Verdict:
    """Alternatives: affected wins, then undetermined, then not affected."""
    affected = [v for v in verdicts if v.verdict == AFFECTED]
    if affected:
        return Verdict(
            AFFECTED,
            join(v.matched for v in affected if v.matched),
            tuple(dict.fromkeys(f for v in affected for f in v.fixed)),
        )
    for verdict in verdicts:
        if verdict.verdict == UNDETERMINED:
            return verdict
    return Verdict(NOT_AFFECTED) if verdicts else Verdict(UNDETERMINED, reason='no_version_data')


def same_name(ecosystem: Optional[str], left: str, right: str) -> bool:
    return normalise_name(ecosystem, left) == normalise_name(ecosystem, right)


def normalise_name(ecosystem: Optional[str], name: str) -> str:
    if ecosystem == 'PyPI':
        return re.sub(r'[-_.]+', '-', name).lower()
    if ecosystem == 'crates.io':
        return name.replace('_', '-').lower()
    return name.lower() if ecosystem in ('NuGet', 'Packagist') else name


# --- OSV -----------------------------------------------------------------------------------------


def osv_spans(events: Sequence[dict[str, str]], parse: Parser) -> list[Span]:
    """Turn the events of one OSV range into spans, in version order. ValueError if unreadable."""
    limits = [e['limit'] for e in events if 'limit' in e and e['limit'] != '*']
    ordered = []
    for position, event in enumerate(events):
        for kind in ('introduced', 'fixed', 'last_affected'):
            if kind in event:
                value = str(event[kind])
                start = kind == 'introduced' and value == '0'
                # "0" sorts before every version and need not be a valid version itself.
                # Equal versions keep their order: "introduced 2, fixed 2" is an empty range.
                ordered.append(((0,) if start else (1, parse(value), position), kind, value))
    ordered.sort(key=lambda item: item[0])

    spans, lower, is_open = [], None, False
    for _, kind, value in ordered:
        if kind == 'introduced':
            if not is_open:
                lower, is_open = (None if value == '0' else value), True
        elif is_open:
            spans.append(Span(lower, value, upper_inclusive=kind == 'last_affected', fixed=_fixed(kind, value)))
            is_open = False
        elif kind == 'last_affected':
            # Some records list affected versions this way. Like the OSV server, match them exactly.
            spans.append(Span(value, value, upper_inclusive=True))
    if is_open:
        spans.append(Span(lower))
    if limits:
        # A version must lie before at least one limit, that is before the highest.
        limit = max(limits, key=parse)
        spans = [
            s
            if s.upper is not None and parse(s.upper) <= parse(limit)
            else s._replace(upper=limit, upper_inclusive=False, fixed=None)
            for s in spans
        ]
    return spans


def _fixed(kind: str, value: str) -> Optional[str]:
    return value if kind == 'fixed' else None


def evaluate_osv(record: dict, ecosystem: str, name: str, version: str, source: str = 'OSV') -> Evaluation:
    parse = parser_for(ecosystem)
    results: list[Verdict] = []
    all_spans: list[Span] = []
    listed = False
    listed_versions: list[str] = []

    for entry in record.get('affected') or []:
        package = entry.get('package') or {}
        if package.get('ecosystem') != ecosystem or not same_name(ecosystem, package.get('name') or '', name):
            continue
        versions = [str(v) for v in entry.get('versions') or []]
        listed_versions += versions
        listed = listed or _in_list(version, versions, parse).verdict == AFFECTED
        ranges = [r for r in entry.get('ranges') or [] if r.get('type') in ('SEMVER', 'ECOSYSTEM')]
        for version_range in ranges:
            if parse is None:
                results.append(Verdict(UNDETERMINED, reason='no_comparator'))
                continue
            try:
                spans = osv_spans(version_range.get('events') or [], parse)
            except (ValueError, TypeError):
                results.append(Verdict(UNDETERMINED, reason='range_unparseable'))
                continue
            all_spans += spans
            results.append(check_spans(version, spans, parse))
        if not ranges:
            if versions:
                results.append(_in_list(version, versions, parse))
            else:
                reason = 'git_range_only' if entry.get('ranges') else 'no_version_data'
                results.append(Verdict(UNDETERMINED, reason=reason))

    verdict, basis = combine(results), 'range'
    if listed and verdict.verdict != AFFECTED:
        verdict = Verdict(AFFECTED, f'={version}')
    if listed:
        basis = 'version_list'
    ranges_text = join(all_spans) or join(f'={v}' for v in listed_versions)
    return Evaluation(
        source,
        str(record.get('id') or ''),
        verdict.verdict,
        basis,
        verdict.matched,
        verdict.fixed,
        verdict.reason,
        ranges_text,
    )


def _in_list(version: str, versions: Sequence[str], parse: Optional[Parser]) -> Verdict:
    """An explicit list is exhaustive: a readable version that is not on it is not affected."""
    if version in versions:
        return Verdict(AFFECTED, f'={version}')
    return check_spans(version, [Span(v, v, upper_inclusive=True) for v in versions], parse)


# --- GitHub --------------------------------------------------------------------------------------

_CONDITION = re.compile(r'(<=|>=|<|>|=)\s*([^\s,]+)')


def parse_conditions(text: str) -> Span:
    """'>= 2.0.0, < 2.6.0' -> Span. All comma-separated conditions apply together."""
    span = Span()
    for part in (p.strip() for p in text.split(',')):
        match = _CONDITION.fullmatch(part)
        if not match:
            raise ValueError(f'unreadable condition: {part!r}')
        operator, value = match.groups()
        if operator == '=':
            span = Span(value, value, upper_inclusive=True)
        elif operator[0] == '>':
            span = span._replace(lower=value, lower_inclusive=operator == '>=')
        else:
            span = span._replace(upper=value, upper_inclusive=operator == '<=')
    return span


def evaluate_github(advisory: dict, ecosystem: str, name: str, version: str, github_ecosystem: str) -> Evaluation:
    results, shown = [], []
    for entry in advisory.get('vulnerabilities') or []:
        package = entry.get('package') or {}
        if (package.get('ecosystem') or '').lower() != github_ecosystem:
            continue
        if not same_name(ecosystem, package.get('name') or '', name):
            continue
        text = entry.get('vulnerable_version_range')
        if not text:
            results.append(Verdict(UNDETERMINED, reason='no_version_data'))
            continue
        try:
            span = parse_conditions(text)._replace(fixed=entry.get('first_patched_version') or None)
        except ValueError:
            shown.append(text)
            results.append(Verdict(UNDETERMINED, reason='range_unparseable'))
            continue
        shown.append(span)
        results.append(check_spans(version, [span], parser_for(ecosystem)))
    verdict = combine(results)
    return Evaluation(
        'GitHub',
        str(advisory.get('ghsa_id') or ''),
        verdict.verdict,
        'range',
        verdict.matched,
        verdict.fixed,
        verdict.reason,
        join(shown),
    )


# --- NVD CPE configurations ----------------------------------------------------------------------


def split_cpe(criteria: str) -> list[str]:
    """cpe:2.3:part:vendor:product:version:update:edition:language:sw_edition:target_sw:target_hw:other"""
    fields = [f.replace('\\', '') for f in re.split(r'(?<!\\):', criteria)][2:]
    return fields + ['*'] * (11 - len(fields))


def _software_parser(software: str, version: str) -> Parser:
    """Prerelease limits are read only when a final release is installed: see ``before_release``."""
    parse = parser_for(SOFTWARE, software)
    try:
        parse(version)
    except ValueError:
        return parse
    return before_release(parse)


def _cpe_match(match: dict, products: Sequence[str], version: str, parse: Parser) -> Optional[Verdict]:
    """Verdict of one cpeMatch, or None when it is not about the scanned product."""
    part, vendor, product, exact, update, edition, _, sw_edition, target_sw, _, _ = split_cpe(
        match.get('criteria') or ''
    )[:11]
    if not match.get('vulnerable') or f'{part}:{vendor}:{product}' not in products:
        return None
    bounds = {
        k: match[k]
        for k in ('versionStartIncluding', 'versionStartExcluding', 'versionEndIncluding', 'versionEndExcluding')
        if match.get(k)
    }
    if bounds:
        span = Span(
            bounds.get('versionStartIncluding') or bounds.get('versionStartExcluding'),
            bounds.get('versionEndIncluding') or bounds.get('versionEndExcluding'),
            'versionStartExcluding' not in bounds,
            'versionEndIncluding' in bounds,
            bounds.get('versionEndExcluding'),
        )
        result = check_spans(version, [span], parse)
    elif exact in ANY:
        result = Verdict(UNDETERMINED, reason='version_unbounded')
    else:
        names = {exact} if update in ANY else {f'{exact}{s}{update}' for s in ('', '-', '.', ' ')}
        if version in names or (
            update == '*' and version.startswith(exact) and re.match(r'p\d', version[len(exact) :])
        ):
            result = Verdict(AFFECTED, f'={version}')
        elif update in ANY:
            result = check_spans(version, [Span(exact, exact, upper_inclusive=True)], parse)
        else:
            result = Verdict(NOT_AFFECTED)
    if sw_edition == 'open_source':
        sw_edition = '*'  # the edition this scanner is about
    if result.verdict == AFFECTED and any(v not in ANY for v in (edition, sw_edition, target_sw)):
        return Verdict(UNDETERMINED, reason='environment_unknown')
    return result


def _merge_editions(matches: Sequence[dict]) -> list[dict]:
    """The same range for the community and the enterprise edition covers every installation."""

    def without_edition(match: dict) -> tuple:
        fields = split_cpe(match.get('criteria') or '')
        bounds = [str(match.get(k)) for k in sorted(match) if k.startswith('version')]
        return (*fields[:7], *fields[8:], *bounds, bool(match.get('vulnerable')))

    editions: dict[tuple, set[str]] = {}
    for match in matches:
        editions.setdefault(without_edition(match), set()).add(split_cpe(match.get('criteria') or '')[7])
    merged = []
    for match in matches:
        if {'community', 'enterprise'} <= editions[without_edition(match)]:
            fields = split_cpe(match['criteria'])
            match = {**match, 'criteria': ':'.join(['cpe', '2.3', *fields[:7], '*', *fields[8:]])}
        if match not in merged:
            merged.append(match)
    return merged


def _combined_with_environment(results: list[Verdict], operator: Optional[str], others: bool) -> Verdict:
    result = combine(results)
    if result.verdict == AFFECTED and operator == 'AND' and others:
        # The other half names an operating system or hardware we know nothing about.
        return Verdict(UNDETERMINED, reason='environment_unknown')
    return result


def evaluate_cpe(cve: dict, products: Sequence[str], version: str, software: str) -> Evaluation:
    """``products`` are 'part:vendor:product' names of the scanned software."""
    parse = _software_parser(software, version)
    outcomes, shown = [], []
    for configuration in cve.get('configurations') or []:
        own, foreign_nodes = [], 0
        for node in configuration.get('nodes') or []:
            matches = _merge_editions(node.get('cpeMatch') or [])
            results = [_cpe_match(m, products, version, parse) for m in matches]
            known = [r for r in results if r is not None]
            shown += [_cpe_text(m) for m, r in zip(matches, results) if r is not None]
            if not known:
                foreign_nodes += 1
                continue
            outcome = _combined_with_environment(known, node.get('operator'), len(known) < len(results))
            if node.get('negate'):
                outcome = Verdict(UNDETERMINED, reason='negated_condition')
            own.append(outcome)
        if own:
            outcome = _combined_with_environment(own, configuration.get('operator'), foreign_nodes > 0)
            if configuration.get('negate'):
                outcome = Verdict(UNDETERMINED, reason='negated_condition')
            outcomes.append(outcome)
    if outcomes:
        verdict = combine(outcomes)
    elif cve.get('configurations'):
        verdict = Verdict(UNDETERMINED, reason='product_not_listed')
    else:
        verdict = Verdict(UNDETERMINED, reason='not_enriched')
    return Evaluation(
        'NVD',
        str(cve.get('id') or ''),
        verdict.verdict,
        'cpe_range',
        verdict.matched,
        verdict.fixed,
        verdict.reason,
        join(shown),
    )


def _cpe_text(match: dict) -> str:
    fields = split_cpe(match.get('criteria') or '')
    parts = []
    for key, sign in (
        ('versionStartIncluding', '>='),
        ('versionStartExcluding', '>'),
        ('versionEndIncluding', '<='),
        ('versionEndExcluding', '<'),
    ):
        if match.get(key):
            parts.append(sign + match[key])
    if parts:
        return ', '.join(parts)
    return '*' if fields[3] in ANY else '=' + fields[3] + (fields[4] if fields[4] not in ANY else '')


# --- CVE records ---------------------------------------------------------------------------------


def evaluate_cve_record(record: dict, names: Sequence[str], version: str, software: str) -> Optional[Evaluation]:
    """Evaluate the publisher's own ranges. ``names`` are lower-case 'vendor/product' pairs.

    Returns None when the record does not name the product at all.
    """
    parse = _software_parser(software, version)
    containers = record.get('containers') or {}
    results, shown = [], []
    for affected in (containers.get('cna') or {}).get('affected') or []:
        product = f'{affected.get("vendor") or ""}/{affected.get("product") or ""}'.lower()
        if product not in names:
            continue
        results.append(_cve_product(affected, version, parse, shown))
    if not results:
        return None
    verdict = combine(results)
    identifier = str((record.get('cveMetadata') or {}).get('cveId') or '')
    return Evaluation(
        'CVE', identifier, verdict.verdict, 'cve_record', verdict.matched, verdict.fixed, verdict.reason, join(shown)
    )


_HYPHENATED = re.compile(r'(\d+(?:\.\d+)+)\s*-\s*(\d+(?:\.\d+)+)')
_NOT_RELEASES = ('git', 'date', 'original_commit_for_fix')


def _is_past(version: str, fixes: Sequence[str], parse: Parser) -> bool:
    try:
        return any(parse(version) >= parse(fix) for fix in fixes)
    except ValueError:
        return True


def _cve_product(affected: dict, version: str, parse: Parser, shown: list[Any]) -> Verdict:
    outcomes = {'affected': AFFECTED, 'unaffected': NOT_AFFECTED}
    unreadable = False
    in_words = [
        e.get('status') == 'affected' and str(e.get('version') or '').strip()[:1] in ('<', '>', '=')
        for e in affected.get('versions') or []
    ]
    fixes = [e['lessThan'] for e in affected.get('versions') or [] if e.get('lessThan') not in (None, '', '*')]
    for entry in affected.get('versions') or []:
        value = str(entry.get('version') or '')
        upper = entry.get('lessThan') or entry.get('lessThanOrEqual')
        status = entry.get('status') or 'unknown'
        both = None if upper else _HYPHENATED.fullmatch(value)
        if both:  # "8.4.0-8.4.12" in one field
            entry, (value, upper) = {**entry, 'lessThanOrEqual': both.group(2)}, both.groups()
        if upper:
            span = Span(
                None if value in ('0', '*', 'unspecified') else value,
                None if upper == '*' else upper,
                upper_inclusive='lessThanOrEqual' in entry,
                fixed=entry.get('lessThan') if upper != '*' else None,
            )
        elif value.strip()[:1] in ('<', '>', '='):  # GitHub writes "< 2.0.13" or ">= 2.1.0, < 2.2.9" in this field
            try:
                span = parse_conditions(value)
            except ValueError:
                shown.append(value)
                unreadable = True
                continue
            span = span._replace(fixed=span.upper if not span.upper_inclusive else None)
        else:
            span = Span(value, value, upper_inclusive=True)
        if status == 'affected':
            shown.append(span)
        if version == value and not upper:
            result = Verdict(AFFECTED, str(span))
        elif entry.get('versionType') in _NOT_RELEASES:
            unreadable = True
            continue
        else:
            # Other types ("custom", "rpm") are read only when every bound is a plain release number.
            result = check_spans(version, [span], parse)
        changes = [str(c.get('at')) for c in entry.get('changes') or []]
        passed = _is_past(version, changes + (fixes if upper == '*' else []), parse)
        if result.verdict == AFFECTED and passed:
            # "1.30.0 < 1.30.9" next to "0.7.44 < *": this version may already contain the fix.
            unreadable = True
            continue
        if result.verdict == AFFECTED:  # here: the version lies inside this entry
            verdict = outcomes.get(status, UNDETERMINED)
            if verdict == AFFECTED:
                return Verdict(AFFECTED, result.matched, result.fixed)
            return Verdict(verdict, reason='status_unknown' if verdict == UNDETERMINED else None)
        unreadable = unreadable or result.verdict == UNDETERMINED
    if unreadable:
        return Verdict(UNDETERMINED, reason='unsupported_version_type')
    if in_words and all(in_words) and not affected.get('defaultStatus'):
        return Verdict(NOT_AFFECTED)  # like a GitHub advisory, such a record lists every affected range
    default = outcomes.get(affected.get('defaultStatus') or 'unknown', UNDETERMINED)
    if not affected.get('versions') and default == UNDETERMINED:
        return Verdict(UNDETERMINED, reason='no_version_data')
    return Verdict(default, reason='status_unknown' if default == UNDETERMINED else None)
