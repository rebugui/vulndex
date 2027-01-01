"""Turn source results into the dictionaries used by the reports and the JSON output."""

from collections.abc import Sequence
from typing import Optional

from .cvss import label
from .evaluate import check_spans, combine, parse_conditions
from .grouping import Finding, group, id_rank
from .model import (
    AFFECTED,
    COMPLETE,
    FAILED,
    NOT_AFFECTED,
    OPTIONAL,
    SOFTWARE,
    TRUNCATED,
    UNDETERMINED,
    Component,
    SourceResult,
)
from .versions import parse_dotted, parser_for

LEVELS = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'NONE')
RANKS = {'NONE': 0, 'LOW': 1, 'MEDIUM': 2, 'HIGH': 3, 'CRITICAL': 4}


def finding_severity(vulnerability: dict) -> str:
    """Label of the score, or the label the source gave when there is no score."""
    score = vulnerability.get('cvss_score')
    if score is not None:
        return label(score)
    given = str(vulnerability.get('severity') or '').upper()
    given = {'MODERATE': 'MEDIUM', 'IMPORTANT': 'HIGH'}.get(given, given)
    return given if given in LEVELS else 'UNKNOWN'


def severity_summary(vulnerabilities: Sequence[dict]) -> dict[str, int]:
    summary = dict.fromkeys(LEVELS, 0)
    for vulnerability in vulnerabilities:
        severity = finding_severity(vulnerability)
        summary[severity] = summary.get(severity, 0) + 1
    return summary


def identifiers(vulnerability: dict) -> list[str]:
    aliases = vulnerability.get('aliases') or []
    aliases = [aliases] if isinstance(aliases, str) else aliases
    values = [vulnerability.get(k) for k in ('canonical_id', 'cve_id', 'ghsa_id', 'osv_id')] + list(aliases)
    return sorted({str(v) for v in values if v}, key=id_rank)


def primary_id(vulnerability: dict) -> Optional[str]:
    return next(
        (vulnerability[k] for k in ('canonical_id', 'cve_id', 'osv_id', 'ghsa_id') if vulnerability.get(k)), None
    )


# --- one vulnerability ---------------------------------------------------------------------------


def _evidence(finding: Finding) -> list[dict]:
    evidence = []
    for advisory in finding.advisories:
        evaluation = advisory.evaluation
        entry = {
            'source': advisory.source,
            'record_id': advisory.record_id,
            'verdict': evaluation.verdict,
            'basis': evaluation.basis,
            'matched': evaluation.matched,
            'ranges': evaluation.ranges,
            'fixed_versions': list(evaluation.fixed_versions),
            'fetched_at': advisory.fetched_at,
        }
        if evaluation.reason:
            entry['reason'] = evaluation.reason
        evidence.append(entry)
    return evidence


def vulnerability_dict(finding: Finding) -> dict:
    ids = finding.identifiers
    affected = [a for a in finding.advisories if a.evaluation.verdict == AFFECTED]
    shown = affected or list(finding.advisories)
    severities = finding.severities
    chosen = severities[0] if severities else None
    dates = [a.published for a in shown if a.published]
    return {
        'cve_id': next((i for i in ids if i.upper().startswith('CVE-')), None),
        'osv_id': next((a.record_id for a in shown if a.source == 'OSV'), None),
        'ghsa_id': next((i for i in ids if i.upper().startswith('GHSA-')), None),
        'canonical_id': finding.canonical_id,
        'aliases': ids,
        'verdict': finding.verdict,
        'conflict': finding.conflict,
        'alias_conflict': finding.alias_conflict,
        'kind': 'malware' if any(a.kind == 'malware' for a in shown) else 'vulnerability',
        'disputed': any(a.disputed for a in shown),
        'cvss_score': chosen.score if chosen else None,
        'cvss_vector': chosen.vector if chosen else None,
        'severity': chosen.label if chosen else None,
        'severities': [s.as_dict() for s in severities],
        'description': next((a.summary for a in shown if a.summary), ''),
        'affected_versions': next((a.evaluation.ranges for a in shown if a.evaluation.ranges), None),
        'fixed_version': next((f for a in affected for f in a.evaluation.fixed_versions), None),
        'references': list(dict.fromkeys(r for a in shown for r in a.references)),
        'related': sorted({r for a in shown for r in a.related} - set(ids), key=id_rank),
        'published_date': min(dates) if dates else None,
        'sources': list(dict.fromkeys(a.source for a in shown)),
        'evidence': _evidence(finding),
    }


# --- versions that resolve the findings ----------------------------------------------------------


def _candidate_status(vulnerability: dict, candidate: str, parse) -> str:
    evidence = vulnerability.get('evidence') or []
    texts = [e.get('ranges') for e in evidence if e.get('verdict') == AFFECTED]
    texts = texts or [vulnerability.get('affected_versions')]
    verdicts = []
    for text in texts:
        if not text:
            return 'unknown'
        try:
            spans = [parse_conditions(part) for part in text.split(' | ')]
        except ValueError:
            return 'unknown'
        verdicts.append(check_spans(candidate, spans, parse))
    return {AFFECTED: 'remaining', NOT_AFFECTED: 'resolved', UNDETERMINED: 'unknown'}[combine(verdicts).verdict]


def upgrade_recommendation(
    vulnerabilities: Sequence[dict], current: str, latest: Optional[str], ecosystem: Optional[str], name: str = ''
) -> dict:
    """Check every candidate against every finding, instead of trusting the highest fixed version."""
    parse = parser_for(ecosystem, name) if ecosystem else parse_dotted

    def key(version):
        try:
            return parse(version) if parse else None
        except ValueError:
            return None

    installed = key(current or '')
    candidates = {
        str(f)
        for v in vulnerabilities
        for f in [v.get('fixed_version'), *(x for e in v.get('evidence') or [] for x in e['fixed_versions'])]
        if f
    }
    if latest:
        candidates.add(str(latest))
    assessments, safe = {}, []
    ordered = sorted(candidates, key=lambda c: (key(c) is None, key(c) if key(c) is not None else c))
    for candidate in ordered:
        position = key(candidate)
        if position is not None and installed is not None and position < installed:
            continue  # a downgrade is not a recommendation
        groups = {'resolved': [], 'remaining': [], 'unknown': []}
        for vulnerability in vulnerabilities:
            groups[_candidate_status(vulnerability, candidate, parse)].append(primary_id(vulnerability) or 'unknown')
        assessments[candidate] = groups
        if vulnerabilities and not groups['unknown'] and not groups['remaining']:
            safe.append(candidate)

    labels = [finding_severity(v) for v in vulnerabilities]
    return {
        'minimum_safe_version': safe[0] if safe else None,
        'candidate_assessments': assessments,
        'latest_version': latest,
        'urgency': next(
            (x for x in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW') if x in labels),
            'UNKNOWN' if 'UNKNOWN' in labels else 'LOW',
        ),
        'critical_high_count': sum(x in ('CRITICAL', 'HIGH') for x in labels),
    }


# --- one package ---------------------------------------------------------------------------------


def scan_status(results: Sequence[SourceResult]) -> str:
    """Optional sources never change the status, except to supply results when the required one failed."""
    decisive = [r for r in results if r.role != OPTIONAL]
    if decisive and all(r.status == COMPLETE for r in decisive):
        return 'complete'
    usable = any(r.status in (COMPLETE, TRUNCATED) for r in results)
    return 'partial' if usable else 'failed'


_EXPLANATIONS = {
    'only_supported_releases_listed': (
        'NVD lists only the Java releases that were supported when an advisory appeared, '
        'so findings are missing for older updates'
    ),
    'operating_system_not_covered': (
        'NVD does not describe vulnerabilities per operating system release. Scan the installed software, '
        "or use the distribution's own security tracker"
    ),
}


def _errors(results: Sequence[SourceResult]) -> tuple[list[str], list[str]]:
    messages, codes = [], []
    for result in results:
        if result.role == OPTIONAL or result.status == COMPLETE:
            continue
        outcome = 'failed' if result.status == FAILED else 'incomplete'
        messages.append(_EXPLANATIONS.get(result.detail or '') or f'{result.source} vulnerability lookup {outcome}')
        codes.append(result.detail or f'source_{result.status}')
    return messages, codes


def base_result(component: Component) -> dict:
    return {
        'name': component.name,
        'current_version': component.version,
        'latest_version': None,
        'ecosystem': component.ecosystem,
        'ecosystem_basis': component.ecosystem_basis if component.ecosystem else None,
        'purl': component.purl,
        'total_cves': 0,
        'severity_summary': dict.fromkeys(LEVELS, 0),
        'vulnerabilities': [],
        'undetermined': [],
        'excluded_records': [],
        'input_issues': [],
        'upgrade_recommendation': {},
        'errors': [],
        'error_codes': [],
        'source_status': {},
        'source_details': {},
        'scan_status': 'complete',
    }


def failed_result(component: Component, code: str, message: str) -> dict:
    result = base_result(component)
    result.update(
        total_cves=None,
        scan_status='failed',
        errors=[message],
        error_codes=[code],
        upgrade_recommendation={'urgency': None},
    )
    return result


def package_result(component: Component, sources: Sequence[SourceResult], latest: Optional[str] = None) -> dict:
    findings: list[Finding] = group([a for s in sources for a in s.advisories])
    vulnerabilities = [vulnerability_dict(f) for f in findings if f.verdict == AFFECTED]
    vulnerabilities.sort(key=lambda v: (-(v['cvss_score'] or 0), -RANKS.get(finding_severity(v), 0)))
    errors, codes = _errors(sources)
    result = base_result(component)
    result.update(
        latest_version=latest,
        total_cves=len(vulnerabilities),
        severity_summary=severity_summary(vulnerabilities),
        vulnerabilities=vulnerabilities,
        undetermined=[_undetermined(f) for f in findings if f.verdict == UNDETERMINED],
        excluded_records=[r.as_dict() for s in sources for r in s.excluded],
        upgrade_recommendation=upgrade_recommendation(
            vulnerabilities, component.version or '', latest, component.ecosystem, component.name
        ),
        errors=errors,
        error_codes=codes,
        source_status={s.source: s.status for s in sources},
        source_details={s.source: s.detail for s in sources if s.detail},
        scan_status=scan_status(sources),
    )
    if result['scan_status'] == 'failed':
        result['total_cves'] = None
        result['upgrade_recommendation']['urgency'] = None
    if component.ecosystem == SOFTWARE:
        result['type'] = 'independent_software'
    return result


def _undetermined(finding: Finding) -> dict:
    full = vulnerability_dict(finding)
    fields = ('canonical_id', 'aliases', 'cvss_score', 'severity', 'description', 'affected_versions', 'evidence')
    reason = next((a.evaluation.reason for a in finding.advisories if a.evaluation.verdict == UNDETERMINED), None)
    return {**{field: full[field] for field in fields}, 'reason': reason}
