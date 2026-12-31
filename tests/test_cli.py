import json
import sys

import pytest

from open_cve_scanner import cli


def test_scan_aliases_produce_equivalent_reports(monkeypatch, capsys):
    result = {'package': 'example', 'version': '1', 'vulnerabilities': []}
    monkeypatch.setattr(cli.CVEScanner, 'scan_package', lambda *args: result)
    reports = []
    for entrypoint, prefix in [
        (cli.main, ['vulndex', 'scan']),
        (cli.main, ['cvelens', 'scan']),
        (cli.legacy_main, ['cve-scanner']),
    ]:
        monkeypatch.setattr(sys, 'argv', [*prefix, 'example', '1', '-o', 'json', '-q'])
        assert entrypoint() is None
        report = json.loads(capsys.readouterr().out)
        del report['report_metadata']['generated_at']
        reports.append(report)
    assert reports[0] == reports[1] == reports[2]


@pytest.mark.parametrize(
    'arguments',
    [
        ['lodash', '1', '--file', 'requirements.txt'],
        ['--file', 'requirements.txt', '-s', 'HIGH,HGIH'],
        ['--file', 'requirements.txt', '--max-retries', '-1'],
    ],
)
def test_invalid_inputs_rejected_before_scan(arguments, monkeypatch):
    monkeypatch.setattr(cli, 'CVEScanner', lambda **kwargs: pytest.fail('unexpected scan'))
    with pytest.raises(SystemExit) as exc:
        cli.run(arguments, 'vulndex scan')
    assert exc.value.code == 2


@pytest.mark.parametrize('width', [38, 80])
def test_terminal_report_shows_source_failure_and_evidence(monkeypatch, capsys, width):
    result = {
        'name': 'lodash',
        'current_version': '4.17.15',
        'ecosystem': 'npm',
        'scan_status': 'partial',
        'source_status': {'OSV': 'complete', 'GitHub': 'failed'},
        'vulnerabilities': [
            {
                'cve_id': 'CVE-2021-23337',
                'sources': ['OSV'],
                'affected_versions': '<4.17.21',
                'fixed_version': '4.17.21',
            }
        ],
    }
    monkeypatch.setattr(cli.CVEScanner, 'scan_package', lambda *args: result)
    monkeypatch.setenv('COLUMNS', str(width))
    with pytest.raises(SystemExit) as exc:
        cli.run(['lodash', '4.17.15', '-q', '-o', 'terminal'], 'vulndex scan')
    assert exc.value.code == 1
    screen = capsys.readouterr().out
    for detail in ['GitHub failed', 'partial', 'CVE-2021-23337', '<4.17.21', 'OSV']:
        assert detail in screen
    assert max(map(len, screen.splitlines())) <= width
    assert '\x1b' not in screen


def test_display_filter_preserves_policy_and_scores(monkeypatch, capsys):
    findings = [{'cve_id': 'CVE-test', 'cvss_score': 7.5}, {'cvss_score': None, 'affected_versions': '<2'}]

    def scan(self, name, version, ecosystem, severity=None):
        return {
            'name': name,
            'current_version': version,
            'vulnerabilities': self.filter_by_severity(findings, severity),
        }

    monkeypatch.setattr(cli.CVEScanner, 'scan_package', scan)
    with pytest.raises(SystemExit) as exc:
        cli.run(['demo', '1', '-s', 'CRITICAL', '--fail-on', 'HIGH', '-o', 'json'], 'vulndex scan')
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)['packages'][0]['vulnerabilities'] == []
    assert findings[1]['cvss_score'] is None


def test_candidate_with_unknown_fix():
    scanner = cli.CVEScanner()
    rec = scanner._get_upgrade_recommendation(
        [{'cve_id': 'A', 'fixed_version': '2', 'affected_versions': '<2'}, {'cve_id': 'B'}], '1', '2'
    )
    assert rec['minimum_safe_version'] is None
    assert rec['candidate_assessments']['2'] == {'resolved': ['A'], 'remaining': [], 'unknown': ['B']}


def test_zero_and_absent_cvss_remain_distinct():
    from open_cve_scanner.terminal import render

    findings = [
        {'cve_id': 'A', 'cvss_score': 0.0, 'affected_versions': '<2'},
        {'cve_id': 'B', 'cvss_score': None, 'affected_versions': '<2'},
    ]
    assert cli.CVEScanner().filter_by_severity(findings, ['MEDIUM']) == []
    screen = render([{'name': 'test', 'current_version': '1', 'scan_status': 'complete', 'vulnerabilities': findings}])
    assert screen.startswith('VulnDex')
    assert 'A  CVSS 0.0' in screen and 'B  CVSS unknown' in screen


def test_candidate_assessment_respects_npm_ranges():
    findings = [
        {'cve_id': 'A', 'affected_versions': '>=1.0.0, <2.0.0', 'fixed_version': '2.0.0'},
        {'cve_id': 'B', 'affected_versions': '<3.0.0', 'fixed_version': '3.0.0'},
    ]
    rec = cli.CVEScanner()._get_upgrade_recommendation(findings, '1.0.0', '3.0.0', 'npm')
    assert rec['minimum_safe_version'] == '3.0.0'
    assert rec['candidate_assessments']['2.0.0']['remaining'] == ['B']


@pytest.mark.parametrize('prog', ['vulndex scan', 'cve-scanner'])
@pytest.mark.parametrize(
    'environment, options, expected',
    [
        ({'NVD_API_KEY': 'env-nvd', 'GITHUB_TOKEN': 'env-gh'}, [], ('env-nvd', 'env-gh')),
        ({}, ['--nvd-key', 'opt-nvd', '--github-token', 'opt-gh'], ('opt-nvd', 'opt-gh')),
        ({'NVD_API_KEY': 'env-nvd', 'GITHUB_TOKEN': 'env-gh'}, ['--github-token', 'opt-gh'], ('env-nvd', 'opt-gh')),
    ],
)
def test_keys_from_environment_and_options(monkeypatch, capsys, prog, environment, options, expected):
    for name in ('NVD_API_KEY', 'GITHUB_TOKEN'):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    scanners = []

    def scan(scanner, *args, **kwargs):
        scanners.append(scanner)
        raise RuntimeError('offline')

    monkeypatch.setattr(cli.CVEScanner, 'scan_package', scan)
    with pytest.raises(SystemExit):
        cli.run(['demo', '1.0.0', *options], prog)
    [scanner] = scanners
    assert scanner.nvd.headers == {'apiKey': expected[0]}
    assert scanner.github.headers['Authorization'] == f'Bearer {expected[1]}'
    output = ''.join(capsys.readouterr())
    assert not any(key in output for key in expected)
