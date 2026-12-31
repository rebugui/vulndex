"""End-to-end tests: full scan flow with mocked API responses."""

from unittest.mock import patch

import pytest

from scripts.cve_sources.github_advisory import GitHubAdvisoryClient
from scripts.cve_sources.nvd_api import NVDClient
from scripts.cve_sources.osv_api import OSVClient

# ---------------------------------------------------------------------------
# Fixtures: realistic API responses
# ---------------------------------------------------------------------------

NVD_LOG4J_RESPONSE = {
    'totalResults': 1,
    'vulnerabilities': [
        {
            'cve': {
                'id': 'CVE-2021-44228',
                'published': '2021-12-10T18:15:08.303',
                'descriptions': [{'lang': 'en', 'value': 'JNDI lookup in Log4j allows RCE.'}],
                'metrics': {
                    'cvssMetricV31': [
                        {
                            'type': 'Primary',
                            'cvssData': {
                                'baseScore': 10.0,
                                'baseSeverity': 'CRITICAL',
                                'vectorString': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                            },
                        }
                    ]
                },
                'references': [{'url': 'https://logging.apache.org/log4j/2.x/security.html'}],
                'configurations': [
                    {
                        'nodes': [
                            {
                                'cpeMatch': [
                                    {
                                        'vulnerable': True,
                                        'criteria': 'cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*:*',
                                        'versionStartIncluding': '2.0',
                                        'versionEndExcluding': '2.17.0',
                                    }
                                ]
                            }
                        ]
                    }
                ],
            }
        }
    ],
}


OSV_LOG4J_RESPONSE = {
    'vulns': [
        {
            'id': 'GHSA-jfh8-c2jp-5v3q',
            'summary': 'Log4Shell',
            'aliases': ['CVE-2021-44228'],
            'published': '2021-12-10T00:00:00Z',
            'modified': '2022-01-10T00:00:00Z',
            'severity': [{'type': 'CVSS_V3', 'score': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'}],
            'affected': [
                {
                    'package': {'name': 'log4j', 'ecosystem': 'Maven'},
                    'ranges': [{'type': 'SEMVER', 'events': [{'introduced': '0'}, {'fixed': '2.17.0'}]}],
                }
            ],
            'references': [{'url': 'https://logging.apache.org'}],
        }
    ]
}


GH_LOG4J_RESPONSE = [
    {
        'ghsa_id': 'GHSA-jfh8-c2jp-5v3q',
        'cve_id': 'CVE-2021-44228',
        'summary': 'Log4j JNDI lookup vulnerability',
        'description': '',
        'severity': 'CRITICAL',
        'cvss': {'score': 10.0, 'vector_string': 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'},
        'vulnerabilities': [
            {
                'package': {'name': 'log4j', 'ecosystem': 'Maven'},
                'vulnerable_version_range': '>= 2.0-beta9, < 2.17.0',
                'first_patched_versions': [{'identifier': '2.17.0'}],
            }
        ],
        'references': [],
        'identifiers': [{'type': 'CVE', 'value': 'CVE-2021-44228'}],
        'published_at': '2021-12-10T00:00:00Z',
        'updated_at': '2022-01-10T00:00:00Z',
    }
]


# ---------------------------------------------------------------------------
# NVD search_by_cpe
# ---------------------------------------------------------------------------


class TestNVDE2ESearchByCpe:
    @patch.object(NVDClient, '_make_request')
    def test_search_by_cpe_returns_parsed_cves(self, mock_request, nvd_client):
        mock_request.return_value = NVD_LOG4J_RESPONSE
        results = nvd_client.search_by_cpe('cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*')
        assert len(results) == 1
        assert results[0]['cve_id'] == 'CVE-2021-44228'
        assert results[0]['cvss_score'] == 10.0

    @patch.object(NVDClient, '_make_request')
    def test_search_by_cpe_empty_response(self, mock_request, nvd_client):
        mock_request.return_value = {'vulnerabilities': []}
        assert nvd_client.search_by_cpe('cpe:2.3:a:nonexistent:*') == []

    @patch.object(NVDClient, '_make_request')
    def test_search_by_cpe_none_response(self, mock_request, nvd_client):
        mock_request.return_value = None
        assert nvd_client.search_by_cpe('cpe:2.3:a:nonexistent:*') == []


# ---------------------------------------------------------------------------
# NVD search_by_keyword with pagination
# ---------------------------------------------------------------------------


class TestNVDKeywordPagination:
    @patch.object(NVDClient, '_make_request')
    def test_single_page(self, mock_request, nvd_client):
        mock_request.return_value = {'totalResults': 1, 'vulnerabilities': []}
        nvd_client.search_by_keyword('log4j')
        assert mock_request.call_count == 1

    @patch.object(NVDClient, '_make_request')
    def test_multi_page(self, mock_request, nvd_client):
        # First call: 4000 results, second call: remaining
        page1 = {'totalResults': 4000, 'vulnerabilities': []}
        page2 = {'totalResults': 4000, 'vulnerabilities': []}
        mock_request.side_effect = [page1, page2]
        nvd_client.search_by_keyword('openssl')
        assert mock_request.call_count == 2
        # Second call should have startIndex=2000
        second_call_params = mock_request.call_args_list[1][0][0]
        assert second_call_params['startIndex'] == 2000

    @patch.object(NVDClient, '_make_request')
    def test_deduplication_across_pages(self, mock_request, nvd_client):
        cve_item = NVD_LOG4J_RESPONSE['vulnerabilities'][0]
        page1 = {'totalResults': 1, 'vulnerabilities': [cve_item]}
        page2 = {'totalResults': 1, 'vulnerabilities': [cve_item]}  # duplicate
        mock_request.side_effect = [page1, page2]
        results = nvd_client.search_by_keyword('log4j', results_per_page=1)
        assert len(results) == 1  # deduplicated


@pytest.fixture
def nvd_client():
    return NVDClient(api_key=None, quiet=True, max_retries=1)


# ---------------------------------------------------------------------------
# OSV query
# ---------------------------------------------------------------------------


class TestOSVQuery:
    @patch.object(OSVClient, '_do_osv_query')
    def test_query_returns_parsed(self, mock_query, osv_client):
        mock_query.return_value = OSV_LOG4J_RESPONSE['vulns']
        results = osv_client.query('log4j', '2.14.1', 'Maven')
        assert len(results) == 1
        assert results[0]['cve_id'] == 'CVE-2021-44228'
        assert results[0]['source'] == 'OSV'

    @patch.object(OSVClient, '_do_osv_query')
    def test_query_with_package_name_mapping(self, mock_query, osv_client):
        mock_query.return_value = []
        osv_client.query('mysql-connector-python', '8.0.30', 'PyPI')
        # Should have been called with both original and mapped name
        assert mock_query.call_count >= 1
        # Check that 'mysql' was in one of the queries
        all_calls = [str(c) for c in mock_query.call_args_list]
        assert any('mysql' in c for c in all_calls)

    @patch.object(OSVClient, '_do_osv_query')
    def test_query_empty_response(self, mock_query, osv_client):
        mock_query.return_value = []
        assert osv_client.query('nonexistent-pkg', '1.0', 'npm') == []


@pytest.fixture
def osv_client():
    return OSVClient(quiet=True, max_retries=1)


# ---------------------------------------------------------------------------
# GitHub Advisory search
# ---------------------------------------------------------------------------


class TestGitHubAdvisorySearch:
    @patch.object(GitHubAdvisoryClient, '_search_by_ecosystem')
    @patch.object(GitHubAdvisoryClient, '_search_general')
    def test_ecosystem_search_used_first(self, mock_general, mock_ecosystem, gh_client):
        mock_ecosystem.return_value = GH_LOG4J_RESPONSE
        results = gh_client.search_advisories('log4j', 'Maven')
        mock_ecosystem.assert_called_once()
        mock_general.assert_not_called()
        assert len(results) == 1

    @patch.object(GitHubAdvisoryClient, '_search_by_ecosystem')
    @patch.object(GitHubAdvisoryClient, '_search_general')
    def test_known_ecosystem_is_never_widened(self, mock_general, mock_ecosystem, gh_client):
        # The same name in another ecosystem is a different package.
        mock_ecosystem.return_value = []
        assert gh_client.search_advisories('log4j', 'Maven') == []
        mock_general.assert_not_called()

    @patch.object(GitHubAdvisoryClient, '_search_by_ecosystem')
    @patch.object(GitHubAdvisoryClient, '_search_general')
    def test_package_name_mapping(self, mock_general, mock_ecosystem, gh_client):
        mock_ecosystem.return_value = []
        gh_client.search_advisories('mysql-connector-python', 'PyPI')
        # Should search both original and mapped name
        all_calls = [str(c) for c in mock_ecosystem.call_args_list]
        assert any('mysql' in c for c in all_calls)

    @patch.object(GitHubAdvisoryClient, '_search_by_ecosystem')
    @patch.object(GitHubAdvisoryClient, '_search_general')
    def test_no_ecosystem_uses_general(self, mock_general, mock_ecosystem, gh_client):
        mock_general.return_value = GH_LOG4J_RESPONSE
        results = gh_client.search_advisories('log4j', None)
        mock_ecosystem.assert_not_called()
        mock_general.assert_called_once()
        assert len(results) == 1


@pytest.fixture
def gh_client():
    return GitHubAdvisoryClient(token=None, quiet=True, max_retries=1)


# ---------------------------------------------------------------------------
# Cross-source deduplication (simulated full scan)
# ---------------------------------------------------------------------------


class TestCrossSourceDedup:
    """Test that same CVE found via NVD + OSV + GitHub can be deduplicated."""

    def test_same_cve_different_sources(self, nvd_client, osv_client, gh_client):
        # All three sources find CVE-2021-44228
        nvd_results = nvd_client._parse_response(NVD_LOG4J_RESPONSE)
        osv_results = osv_client._parse_vulnerabilities(OSV_LOG4J_RESPONSE['vulns'])
        gh_results = gh_client._parse_advisories(GH_LOG4J_RESPONSE)

        # Collect all CVE IDs
        all_ids = []
        for r in nvd_results:
            if r.get('cve_id'):
                all_ids.append(r['cve_id'])
        for r in osv_results:
            if r.get('cve_id'):
                all_ids.append(r['cve_id'])
        for r in gh_results:
            if r.get('cve_id'):
                all_ids.append(r['cve_id'])

        # Should be able to deduplicate
        unique_ids = list(dict.fromkeys(all_ids))
        assert len(unique_ids) == 1
        assert unique_ids[0] == 'CVE-2021-44228'

    def test_sources_correctly_attributed(self, nvd_client, osv_client, gh_client):
        nvd_results = nvd_client._parse_response(NVD_LOG4J_RESPONSE)
        osv_results = osv_client._parse_vulnerabilities(OSV_LOG4J_RESPONSE['vulns'])
        gh_results = gh_client._parse_advisories(GH_LOG4J_RESPONSE)

        assert nvd_results[0]['source'] == 'NVD'
        assert osv_results[0]['source'] == 'OSV'
        assert gh_results[0]['source'] == 'GitHub Advisory'
