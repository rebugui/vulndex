"""Plain-text scan report for interactive terminals."""

import shutil
import textwrap
from typing import Optional

from .text import exploitation, one_line


def render(results: list[dict], width: Optional[int] = None) -> str:
    width = max(1, width or shutil.get_terminal_size().columns)
    lines = ['VulnDex', '─' * min(width, 60)]
    if not results:
        lines.append('No packages to scan.')
    for package in results:
        lines += _package(package)
    return '\n'.join(
        piece
        for line in lines
        for piece in (textwrap.wrap(one_line(line) if line.strip() == line else '  ' + one_line(line), width) or [''])
    ).rstrip()


def _package(package: dict) -> list[str]:
    lines = [
        f'{package["name"]}@{package["current_version"] or "unresolved"}  [{package.get("ecosystem") or "unknown"}]',
        f'Status   {package["scan_status"]}',
    ]
    sources, details = package.get('source_status', {}), package.get('source_details', {})
    shown = [f'{s} {sources[s]}' + (f' ({details[s]})' if details.get(s) else '') for s in sorted(sources)]
    lines.append('Sources  ' + (', '.join(shown) or 'unavailable'))
    lines += [f'Error    {error}' for error in package.get('errors', [])]
    findings = package.get('vulnerabilities', [])
    if package['scan_status'] != 'failed':
        lines.append(f'Findings {len(findings)}')
    if package.get('undetermined'):
        identifiers = ', '.join(u['canonical_id'] for u in package['undetermined'])
        lines.append(f'Review   {len(package["undetermined"])} undetermined: {identifiers}')
    for finding in findings:
        lines += _finding(finding)
    assessments = package.get('upgrade_recommendation', {}).get('candidate_assessments', {})
    for candidate, assessment in assessments.items():
        lines.append(f'Candidate {candidate}')
        lines += [f'  {outcome}: {", ".join(ids)}' for outcome, ids in assessment.items() if ids]
    return [*lines, '']


def _finding(finding: dict) -> list[str]:
    identifier = next(
        (finding[k] for k in ('canonical_id', 'cve_id', 'ghsa_id', 'osv_id') if finding.get(k)), 'Unknown ID'
    )
    score = finding['cvss_score'] if finding.get('cvss_score') is not None else 'unknown'
    label = f'  {finding["severity"]}' if score == 'unknown' and finding.get('severity') else ''
    notes = [text for key, text in (('conflict', 'sources disagree'), ('disputed', 'disputed')) if finding.get(key)]
    if finding.get('kind') == 'malware':
        notes.insert(0, 'malware')
    evidence = finding.get('sources') or [finding.get('source') or 'unknown']
    lines = [
        f'  {identifier}  CVSS {score}{label}',
        f'  Affected {finding.get("affected_versions") or "unknown"}',
        f'  Fixed    {finding.get("fixed_version") or "unknown"}',
        '  Source   ' + ', '.join(evidence),
    ]
    if exploitation(finding):
        lines.append(f'  Exploit  {exploitation(finding)}')
    if notes:
        lines.append('  Note     ' + ', '.join(notes))
    return lines
