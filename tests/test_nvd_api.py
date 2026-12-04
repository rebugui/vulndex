"""Tests for NVD API client — response parsing, CPE construction, version extraction."""

import pytest
from unittest.mock import patch, MagicMock
import json

# Module-level imports (conftest.py adds scripts dirs to sys.path)
from scripts.cve_sources.nvd_api import NVDClient


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def nvd_client():
    return NVDClient(api_key=None, quiet=True, max_retries=1)


@pytest.fixture
def sample_nvd_response():
    """Realistic NVD API v2.0 response for CVE-2021-44228 (Log4Shell)."""
    return {
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-44228",
                    "published": "2021-12-10T18:15:08.303",
                    "descriptions": [
                        {"lang": "en", "value": "JNDI lookup in Log4j."},
                        {"lang": "ko", "value": "Log4j JNDI 조회 취약점."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "type": "Primary",
                                "cvssData": {
                                    "baseScore": 10.0,
                                    "baseSeverity": "CRITICAL",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                                }
                            }
                        ]
                    },
                    "references": [
                        {"url": "https://logging.apache.org/log4j/2.x/security.html"}
                    ],
                    "configurations": [
                        {
                            "nodes": [
                                {
                                    "cpeMatch": [
                                        {
                                            "vulnerable": True,
                                            "criteria": "cpe:2.3:a:apache:log4j:2.0:*:*:*:*:*:*:*:*",
                                            "versionEndExcluding": "2.17.0"
                                        }
                                    ]
                                }
                            ]
                        }
                    ]
                }
            }
        ]
    }


@pytest.fixture
def sample_nvd_multi_cve():
    """Response with multiple CVEs including different CVSS versions."""
    return {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2021-23369",
                    "descriptions": [{"lang": "en", "value": "Prototype pollution."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}
                        ]
                    },
                    "references": [],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:lodash:lodash:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.17.21"}]}]}]
                }
            },
            {
                "cve": {
                    "id": "CVE-2020-28500",
                    "descriptions": [{"lang": "en", "value": "ReDoS in trim."}],
                    "metrics": {
                        "cvssMetricV2": [
                            {"type": "Primary", "cvssData": {"baseScore": 5.3, "baseSeverity": "MEDIUM", "vectorString": "CVSS:2.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}}
                        ]
                    },
                    "references": [],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:lodash:lodash:*:*:*:*:*:*:*:*", "versionEndExcluding": "4.17.21"}]}]}]
                }
            }
        ]
    }


@pytest.fixture
def sample_nvd_with_vendor_filter():
    """Response where multiple vendors exist and filtering is needed."""
    return {
        "totalResults": 2,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-FAKE1",
                    "descriptions": [{"lang": "en", "value": "Redis DoS."}],
                    "metrics": {},
                    "references": [],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:a:redis:redis:*:*:*:*:*:*:*:*", "versionEndExcluding": "7.0.0"}
                        ]}]}
                    ]
                }
            },
            {
                "cve": {
                    "id": "CVE-2023-FAKE2",
                    "descriptions": [{"lang": "en", "value": "Unrelated product."}],
                    "metrics": {},
                    "references": [],
                    "configurations": [
                        {"nodes": [{"cpeMatch": [
                            {"vulnerable": True, "criteria": "cpe:2.3:a:ibm:security_verify_access_docker:*:*:*:*:*:*:*:*"}
                        ]}]}
                    ]
                }
            }
        ]
    }


# ---------------------------------------------------------------------------
# _parse_response
# ---------------------------------------------------------------------------

class TestParseResponse:
    def test_basic_parsing(self, nvd_client, sample_nvd_response):
        result = nvd_client._parse_response(sample_nvd_response)
        assert len(result) == 1
        cve = result[0]
        assert cve['cve_id'] == 'CVE-2021-44228'
        assert cve['cvss_score'] == 10.0
        assert cve['description'] == 'JNDI lookup in Log4j.'
        assert cve['fixed_version'] == '2.17.0'
        assert cve['published_date'] == '2021-12-10'
        assert cve['source'] == 'NVD'

    def test_skips_non_english_description(self, nvd_client, sample_nvd_response):
        cve = nvd_client._parse_response(sample_nvd_response)[0]
        assert 'JNDI lookup' in cve['description']
        assert '조회' not in cve['description']

    def test_cvss_v31_preferred_over_v2(self, nvd_client, sample_nvd_multi_cve):
        result = nvd_client._parse_response(sample_nvd_multi_cve)
        assert result[0]['cvss_score'] == 7.5  # v3.1
        assert result[1]['cvss_score'] == 5.3  # v2 fallback

    def test_no_metrics_fallback_to_severity_string(self, nvd_client):
        data = {
            "vulnerabilities": [{
                "cve": {
                    "id": "CVE-2024-0001",
                    "descriptions": [{"lang": "en", "value": "Test"}],
                    "metrics": {
                        "cvssMetricV31": [
                            {"type": "Primary", "cvssData": {"baseSeverity": "CRITICAL", "vectorString": None, "baseScore": None}}
                        ]
                    },
                    "references": [],
                    "configurations": []
                }
            }]
        }
        result = nvd_client._parse_response(data)
        assert result[0]['cvss_score'] is None
        assert result[0]['severity'] == 'CRITICAL'

    def test_empty_vulnerabilities(self, nvd_client):
        assert nvd_client._parse_response({"vulnerabilities": []}) == []
        assert nvd_client._parse_response({}) == []

    def test_references_extracted(self, nvd_client, sample_nvd_response):
        cve = nvd_client._parse_response(sample_nvd_response)[0]
        assert 'https://logging.apache.org' in cve['references'][0]

    def test_vendor_product_filter_keeps_match(self, nvd_client, sample_nvd_with_vendor_filter):
        result = nvd_client._parse_response(
            sample_nvd_with_vendor_filter,
            target_vendor='redis', target_product='redis'
        )
        ids = [c['cve_id'] for c in result]
        assert 'CVE-2023-FAKE1' in ids
        assert 'CVE-2023-FAKE2' not in ids  # ibm:security_verify_access_docker filtered out

    def test_vendor_product_filter_all_mismatch(self, nvd_client, sample_nvd_with_vendor_filter):
        result = nvd_client._parse_response(
            sample_nvd_with_vendor_filter,
            target_vendor='nginx', target_product='nginx'
        )
        assert result == []


# ---------------------------------------------------------------------------
# _parse_configurations
# ---------------------------------------------------------------------------

class TestParseConfigurations:
    def test_version_end_excluding(self, nvd_client):
        configs = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:apache:log4j:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.17.0"}
        ]}]}]
        affected, fixed = nvd_client._parse_configurations(configs)
        assert fixed == '2.17.0'
        assert '<2.17.0' in affected

    def test_version_start_including(self, nvd_client):
        configs = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:test:lib:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "1.0", "versionEndExcluding": "2.0"}
        ]}]}]
        affected, fixed = nvd_client._parse_configurations(configs)
        assert '>=1.0, <2.0' in affected
        assert fixed == '2.0'

    def test_wildcard_version(self, nvd_client):
        configs = [{"nodes": [{"cpeMatch": [
            {"vulnerable": True, "criteria": "cpe:2.3:a:nginx:nginx:*:*:*:*:*:*:*:*"}
        ]}]}]
        affected, fixed = nvd_client._parse_configurations(configs)
        assert '*' in affected
        assert fixed is None

    def test_non_vulnerable_cpe_skipped(self, nvd_client):
        configs = [{"nodes": [{"cpeMatch": [
            {"vulnerable": False, "criteria": "cpe:2.3:a:apache:log4j:2.17.0:*:*:*:*:*:*:*:*"}
        ]}]}]
        affected, fixed = nvd_client._parse_configurations(configs)
        assert affected is None

    def test_no_cpe_match(self, nvd_client):
        affected, fixed = nvd_client._parse_configurations([{"nodes": []}])
        assert affected is None
        assert fixed is None


# ---------------------------------------------------------------------------
# _construct_cpe
# ---------------------------------------------------------------------------

class TestConstructCPE:
    def test_known_package(self, nvd_client):
        cpe = nvd_client._construct_cpe('log4j', '2.14.1')
        assert cpe == 'cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*'

    def test_unknown_package_returns_none(self, nvd_client):
        assert nvd_client._construct_cpe('unknown-xyz-pkg', '1.0') is None

    def test_version_none(self, nvd_client):
        cpe = nvd_client._construct_cpe('django', None)
        assert cpe == 'cpe:2.3:a:djangoproject:django:*:*:*:*:*:*:*:*'

    def test_case_insensitive(self, nvd_client):
        cpe = nvd_client._construct_cpe('Django', '3.2')
        assert cpe is not None
        assert 'djangoproject' in cpe

    def test_docker(self, nvd_client):
        cpe = nvd_client._construct_cpe('docker', '20.10')
        assert 'docker' in cpe


# ---------------------------------------------------------------------------
# _generate_search_keywords
# ---------------------------------------------------------------------------

class TestGenerateKeywords:
    def test_scoped_package(self, nvd_client):
        keywords = nvd_client._generate_search_keywords('@angular/core')
        assert 'angular' in keywords or '@angular' in keywords or 'core' in keywords

    def test_simple_name(self, nvd_client):
        keywords = nvd_client._generate_search_keywords('lodash')
        # lodash is too short for split parts to pass len > 3 filter
        assert isinstance(keywords, list)

    def test_no_duplicate(self, nvd_client):
        keywords = nvd_client._generate_search_keywords('vendor/project')
        assert len(keywords) == len(set(keywords))


# ---------------------------------------------------------------------------
# _normalize_name_with_aliases / _matches_with_aliases
# ---------------------------------------------------------------------------

class TestAliasMatching:
    def test_redislabs_normalized_to_redis(self, nvd_client):
        assert nvd_client._normalize_name_with_aliases('redislabs', nvd_client.VENDOR_ALIASES) == 'redis'

    def test_unknown_name_unchanged(self, nvd_client):
        assert nvd_client._normalize_name_with_aliases('totally-unknown', nvd_client.VENDOR_ALIASES) == 'totally-unknown'

    def test_matches_with_aliases(self, nvd_client):
        assert nvd_client._matches_with_aliases('redislabs', 'redis', nvd_client.VENDOR_ALIASES) is True

    def test_no_false_substring_match(self, nvd_client):
        # "docker" should NOT match inside "security_verify_access_docker"
        assert nvd_client._matches_with_aliases('security_verify_access_docker', 'docker', nvd_client.VENDOR_ALIASES) is False
    def test_no_false_substring_in_compound_word(self, nvd_client):
        assert nvd_client._matches_with_aliases('dockerized-app', 'docker', nvd_client.VENDOR_ALIASES) is False

    def test_exact_match(self, nvd_client):
        assert nvd_client._matches_with_aliases('redis', 'redis', nvd_client.VENDOR_ALIASES) is True

    def test_empty_input(self, nvd_client):
        assert nvd_client._matches_with_aliases('', 'redis', nvd_client.VENDOR_ALIASES) is False
        assert nvd_client._matches_with_aliases('redis', '', nvd_client.VENDOR_ALIASES) is False


# ---------------------------------------------------------------------------
# Rate limiting
# ---------------------------------------------------------------------------

class TestRateLimiting:
    def test_rate_limit_without_key(self, nvd_client):
        assert nvd_client.min_request_interval == 6

    def test_rate_limit_with_key(self):
        client = NVDClient(api_key='test-key', quiet=True)
        assert client.min_request_interval == 0.6
