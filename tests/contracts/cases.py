"""Synthetic scan results shared by the output contract tests."""

import copy

ZERO = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}


def _finding(identifier, score, **extra):
    record = {
        'cve_id': identifier,
        'osv_id': 'GHSA-aaaa-bbbb-cccc',
        'ghsa_id': 'GHSA-aaaa-bbbb-cccc',
        'aliases': [identifier, 'GHSA-aaaa-bbbb-cccc'],
        'cvss_score': score,
        'severity': None,
        'cvss_vector': None,
        'description': '설명, "따옴표"와 한글 🔒 text',
        'affected_versions': '>=1.0.0, <2.0.0 | >=3.0.0, <3.1.0',
        'fixed_version': '2.0.0',
        'references': ['https://example.invalid/advisory'],
        'published_date': '2050-01-02',
        'canonical_id': identifier,
        'sources': ['OSV'],
    }
    record.update(extra)
    return record


def _package(name, status, findings, **extra):
    summary = dict(ZERO)
    for finding in findings:
        score = finding['cvss_score']
        if score is not None:
            label = 'CRITICAL' if score >= 9 else 'HIGH' if score >= 7 else 'MEDIUM' if score >= 4 else 'LOW'
            summary[label if score > 0 else 'NONE'] += 1
    package = {
        'name': name,
        'current_version': '1.5.0',
        'latest_version': '3.2.0',
        'ecosystem': 'npm',
        'total_cves': None if status == 'failed' else len(findings),
        'severity_summary': summary,
        'vulnerabilities': findings,
        'upgrade_recommendation': {
            'minimum_safe_version': '3.2.0' if findings else None,
            'candidate_assessments': {},
            'latest_version': '3.2.0',
            'urgency': None if status == 'failed' else 'HIGH' if findings else 'LOW',
            'critical_high_count': summary['CRITICAL'] + summary['HIGH'],
        },
        'errors': [],
        'source_status': {'OSV': 'complete', 'GitHub': 'complete'},
        'scan_status': status,
    }
    package.update(extra)
    return package


_CASES = {
    'empty': [],
    'clean': [_package('demo-clean', 'complete', [])],
    'findings': [
        _package(
            'demo-패키지',
            'complete',
            [
                _finding('CVE-2050-0001', 7.5),
                _finding('CVE-2050-0002', 0.0, fixed_version=None, description='zero score'),
                _finding('CVE-2050-0003', None, affected_versions=None, description='line one\nline two'),
            ],
            dependency_file='package.json',
        ),
    ],
    'partial': [
        _package(
            'demo-partial',
            'partial',
            [],
            errors=['GitHub vulnerability lookup failed'],
            source_status={'OSV': 'complete', 'GitHub': 'failed'},
        ),
    ],
    'partial_high': [
        _package(
            'demo-partial-high',
            'partial',
            [_finding('CVE-2050-0004', 9.8)],
            errors=['GitHub vulnerability lookup failed'],
            source_status={'OSV': 'complete', 'GitHub': 'failed'},
        ),
    ],
    'failed': [
        _package(
            'demo-failed',
            'failed',
            [],
            current_version=None,
            latest_version=None,
            errors=['Installed version unresolved for demo-failed (>=2.0)'],
            source_status={},
        ),
    ],
}


def case(name):
    return copy.deepcopy(_CASES[name])


CASE_NAMES = sorted(_CASES)
