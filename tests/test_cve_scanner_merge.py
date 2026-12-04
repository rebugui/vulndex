"""Tests for CVEScanner merge, range normalization, and OSV batch prefetch."""

import json

from scripts.cve_scanner import CVEScanner


def make_scanner():
    return CVEScanner(quiet=True, max_retries=1)


def test_merge_cves_uses_canonical_aliases_and_deduplicates_ranges():
    scanner = make_scanner()

    merged = scanner._merge_cves([
        {
            'cve_id': 'CVE-2024-0001',
            'osv_id': 'GHSA-abcd-efgh-ijkl',
            'ghsa_id': 'GHSA-abcd-efgh-ijkl',
            'aliases': ['CVE-2024-0001', 'GHSA-abcd-efgh-ijkl'],
            'cvss_score': 7.5,
            'affected_versions': '>=0, <2.0.0, >=0, <2.0.0',
            'fixed_version': '2.0.0',
            'references': ['https://osv.dev/vulnerability/GHSA-abcd-efgh-ijkl'],
            'source': 'OSV',
        },
        {
            'ghsa_id': 'GHSA-abcd-efgh-ijkl',
            'aliases': ['CVE-2024-0001'],
            'cvss_score': 8.1,
            'affected_versions': '<2.0.0',
            'fixed_version': '2.0.0',
            'references': ['https://github.com/advisories/GHSA-abcd-efgh-ijkl'],
            'source': 'GitHub',
        },
        {
            'cve_id': 'CVE-2024-0001',
            'cvss_score': 6.5,
            'affected_versions': '<2.0.0',
            'references': ['https://nvd.nist.gov/vuln/detail/CVE-2024-0001'],
            'source': 'NVD',
        },
    ])

    assert len(merged) == 1
    vuln = merged[0]
    assert vuln['canonical_id'] == 'CVE-2024-0001'
    assert set(vuln['sources']) == {'OSV', 'GitHub', 'NVD'}
    assert {'CVE-2024-0001', 'GHSA-abcd-efgh-ijkl'} <= set(vuln['aliases'])
    assert vuln['cvss_score'] == 8.1
    assert vuln['affected_versions'] == '<2.0.0'
    assert len(vuln['references']) == 3


def test_filter_by_version_range_supports_or_groups():
    scanner = make_scanner()
    cves = [{
        'cve_id': 'CVE-2024-0002',
        'affected_versions': '>=1.0.0, <2.0.0 | >=3.0.0, <4.0.0',
        'cvss_score': 5.0,
    }]

    assert scanner.filter_by_version_range(cves, '3.2.0') == cves
    assert scanner.filter_by_version_range(cves, '2.5.0') == []


def test_scan_file_prefetches_osv_batch_for_supported_ecosystem(tmp_path, monkeypatch):
    package_json = tmp_path / 'package.json'
    package_json.write_text(json.dumps({
        'dependencies': {
            'lodash': '4.17.15',
            'axios': '1.6.0',
        }
    }), encoding='utf-8')

    scanner = make_scanner()

    def fake_query_batch_grouped(queries):
        assert [q['package']['name'] for q in queries] == ['lodash', 'axios']
        assert all(q['package']['ecosystem'] == 'npm' for q in queries)
        return [
            [{
                'cve_id': 'CVE-2020-8203',
                'osv_id': 'GHSA-p6mc-m468-83gw',
                'affected_versions': '<4.17.19',
                'source': 'OSV',
            }],
            [],
        ]

    calls = []

    def fake_scan_package(name, version, ecosystem=None, severity_filter=None, prefetched_osv_cves=None):
        calls.append((name, version, ecosystem, prefetched_osv_cves))
        return {
            'name': name,
            'current_version': version,
            'ecosystem': ecosystem,
            'total_cves': len(prefetched_osv_cves or []),
            'severity_summary': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0},
            'vulnerabilities': prefetched_osv_cves or [],
            'errors': [],
        }

    monkeypatch.setattr(scanner.osv_client, 'query_batch_grouped', fake_query_batch_grouped)
    monkeypatch.setattr(scanner, 'scan_package', fake_scan_package)

    results = scanner.scan_file(str(package_json))

    assert len(results) == 2
    assert calls[0][0] == 'lodash'
    assert calls[0][3][0]['cve_id'] == 'CVE-2020-8203'
    assert calls[1][0] == 'axios'
    assert calls[1][3] == []


def test_ignore_file_suppresses_global_and_package_scoped_ids(tmp_path):
    scanner = make_scanner()
    ignore_file = tmp_path / '.cveignore'
    ignore_file.write_text(
        '# suppress by package and globally\n'
        'lodash:CVE-2021-23337 # not reachable\n'
        'GHSA-29mw-wpgm-hmr9\n',
        encoding='utf-8',
    )
    results = [{
        'name': 'lodash',
        'current_version': '4.17.15',
        'latest_version': '4.17.21',
        'vulnerabilities': [
            {'cve_id': 'CVE-2021-23337', 'cvss_score': 8.0, 'fixed_version': '4.17.21'},
            {'ghsa_id': 'GHSA-29mw-wpgm-hmr9', 'cvss_score': 5.0, 'fixed_version': '4.17.21'},
            {'cve_id': 'CVE-9999-0001', 'cvss_score': 9.0, 'fixed_version': '5.0.0'},
        ],
    }]

    scanner.apply_ignore_file(results, str(ignore_file))

    assert results[0]['total_cves'] == 1
    assert results[0]['vulnerabilities'][0]['cve_id'] == 'CVE-9999-0001'
    assert len(results[0]['suppressed_vulnerabilities']) == 2


def test_policy_failures_respect_fail_on_threshold():
    scanner = make_scanner()
    results = [{
        'name': 'lodash',
        'current_version': '4.17.15',
        'vulnerabilities': [
            {'cve_id': 'CVE-MEDIUM', 'cvss_score': 5.0},
            {'cve_id': 'CVE-HIGH', 'cvss_score': 7.0},
        ],
    }]

    failures = scanner.policy_failures(results, 'HIGH')

    assert len(failures) == 1
    assert failures[0]['vulnerability'] == 'CVE-HIGH'


def test_exact_osv_evidence_is_scoped_to_query_identity():
    scanner = make_scanner()
    record = {"affected_versions": "<2.2.21", "fixed_version": "2.2.21",
              "osv_exact_query": {"package": {"name": "Django", "ecosystem": "PyPI"}, "version": "3.2.0"}}
    for name, version, eco, expected in [
        ("Django", "3.2.0", "PyPI", [record]), ("other", "3.2.0", "PyPI", []),
        ("Django", "3.2.1", "PyPI", []), ("Django", "3.2.0", "npm", []),
    ]:
        assert scanner.filter_by_version_range([record], version, None, name, eco) == expected


def test_id_only_osv_batch_uses_full_lookup(monkeypatch):
    scanner = make_scanner()
    monkeypatch.setattr(scanner.osv_client, "query_batch_grouped",
                        lambda queries: [[{"osv_id": "GHSA-test"}] for _ in queries])
    assert scanner._prefetch_osv_for_dependencies([{"name": "lodash", "version": "4.17.15"}], "npm") == {}
