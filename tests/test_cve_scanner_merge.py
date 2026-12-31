"""Tests for suppressions and the severity policy."""

from scripts.cve_scanner import CVEScanner


def make_scanner():
    return CVEScanner(quiet=True, max_retries=1)


def test_ignore_file_suppresses_global_and_package_scoped_ids(tmp_path):
    scanner = make_scanner()
    ignore_file = tmp_path / '.cveignore'
    ignore_file.write_text(
        '# suppress by package and globally\nlodash:CVE-2021-23337 # not reachable\nGHSA-29mw-wpgm-hmr9\n',
        encoding='utf-8',
    )
    results = [
        {
            'name': 'lodash',
            'current_version': '4.17.15',
            'latest_version': '4.17.21',
            'vulnerabilities': [
                {'cve_id': 'CVE-2021-23337', 'cvss_score': 8.0, 'fixed_version': '4.17.21'},
                {'ghsa_id': 'GHSA-29mw-wpgm-hmr9', 'cvss_score': 5.0, 'fixed_version': '4.17.21'},
                {'cve_id': 'CVE-9999-0001', 'cvss_score': 9.0, 'fixed_version': '5.0.0'},
            ],
        }
    ]

    scanner.apply_ignore_file(results, str(ignore_file))

    assert results[0]['total_cves'] == 1
    assert results[0]['vulnerabilities'][0]['cve_id'] == 'CVE-9999-0001'
    assert len(results[0]['suppressed_vulnerabilities']) == 2


def test_policy_failures_respect_fail_on_threshold():
    scanner = make_scanner()
    results = [
        {
            'name': 'lodash',
            'current_version': '4.17.15',
            'vulnerabilities': [
                {'cve_id': 'CVE-MEDIUM', 'cvss_score': 5.0},
                {'cve_id': 'CVE-HIGH', 'cvss_score': 7.0},
            ],
        }
    ]

    failures = scanner.policy_failures(results, 'HIGH')

    assert len(failures) == 1
    assert failures[0]['vulnerability'] == 'CVE-HIGH'
