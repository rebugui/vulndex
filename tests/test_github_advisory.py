"""Tests for GitHub Advisory API client — parsing, ecosystem mapping, package matching."""

import pytest
from unittest.mock import patch, MagicMock

from scripts.cve_sources.github_advisory import GitHubAdvisoryClient


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def gh_client():
    return GitHubAdvisoryClient(token=None, quiet=True, max_retries=1)


@pytest.fixture
def sample_advisory():
    """Realistic GitHub advisory response."""
    return {
        "ghsa_id": "GHSA-jfh8-c2jp-5v3q",
        "cve_id": "CVE-2021-44228",
        "summary": "Log4j JNDI lookup vulnerability",
        "description": "Detailed description of Log4Shell.",
        "severity": "CRITICAL",
        "cvss": {
            "score": 10.0,
            "vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        },
        "vulnerabilities": [
            {
                "package": {"name": "log4j", "ecosystem": "Maven"},
                "vulnerable_version_range": ">= 1.2, < 2.17.0",
                "first_patched_versions": [{"identifier": "2.17.0"}]
            }
        ],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}],
        "identifiers": [
            {"type": "CVE", "value": "CVE-2021-44228"},
            {"type": "GHSA", "value": "GHSA-jfh8-c2jp-5v3q"}
        ],
        "published_at": "2021-12-10T00:00:00Z",
        "updated_at": "2022-01-10T00:00:00Z"
    }


@pytest.fixture
def sample_advisory_no_cve():
    """GitHub advisory without CVE ID (GHSA-only)."""
    return {
        "ghsa_id": "GHSA-xxxx-yyyy-zzzz",
        "cve_id": None,
        "summary": "Some advisory without CVE",
        "description": "",
        "severity": "HIGH",
        "cvss": {"score": 7.5, "vector_string": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N"},
        "vulnerabilities": [
            {
                "package": {"name": "some-pkg", "ecosystem": "npm"},
                "vulnerable_version_range": "< 2.0.0",
                "first_patched_versions": [{"identifier": "2.0.0"}]
            }
        ],
        "references": [],
        "identifiers": [{"type": "GHSA", "value": "GHSA-xxxx-yyyy-zzzz"}],
        "published_at": "2024-01-01T00:00:00Z",
        "updated_at": "2024-01-02T00:00:00Z"
    }


@pytest.fixture
def sample_advisory_minimal():
    """Advisory with minimal fields."""
    return {
        "ghsa_id": "GHSA-minimal",
        "cve_id": None,
        "summary": "Minimal advisory",
        "description": "",
        "severity": "MODERATE",
        "cvss": {},
        "vulnerabilities": [],
        "references": [],
        "identifiers": [],
        "published_at": "2024-01-01T00:00:00Z",
        "updated_at": ""
    }


# ---------------------------------------------------------------------------
# _parse_advisory
# ---------------------------------------------------------------------------

class TestParseAdvisory:
    def test_full_parsing(self, gh_client, sample_advisory):
        result = gh_client._parse_advisory(sample_advisory)
        assert result['ghsa_id'] == 'GHSA-jfh8-c2jp-5v3q'
        assert result['cve_id'] == 'CVE-2021-44228'
        assert result['cvss_score'] == 10.0
        assert result['severity'] == 'CRITICAL'
        assert result['fixed_version'] == '2.17.0'
        assert result['source'] == 'GitHub Advisory'
        assert result['published_date'] == '2021-12-10'
        assert result['modified_date'] == '2022-01-10'

    def test_no_cve(self, gh_client, sample_advisory_no_cve):
        result = gh_client._parse_advisory(sample_advisory_no_cve)
        assert result['cve_id'] is None
        assert result['ghsa_id'] == 'GHSA-xxxx-yyyy-zzzz'

    def test_minimal_advisory(self, gh_client, sample_advisory_minimal):
        result = gh_client._parse_advisory(sample_advisory_minimal)
        assert result['ghsa_id'] == 'GHSA-minimal'
        assert result['cvss_score'] is None
        assert result['fixed_version'] is None

    def test_description_includes_summary_and_details(self, gh_client):
        adv = {
            "ghsa_id": "GHSA-test",
            "cve_id": None,
            "summary": "Summary text",
            "description": "Details text",
            "severity": "LOW",
            "cvss": {},
            "vulnerabilities": [],
            "references": [],
            "identifiers": [],
            "published_at": "",
            "updated_at": ""
        }
        result = gh_client._parse_advisory(adv)
        assert 'Summary text' in result['description']
        assert 'Details text' in result['description']

    def test_github_advisory_url_in_references(self, gh_client, sample_advisory):
        result = gh_client._parse_advisory(sample_advisory)
        assert any('github.com/advisories/GHSA-jfh8-c2jp-5v3q' in r for r in result['references'])

    def test_affected_versions_from_range(self, gh_client, sample_advisory):
        result = gh_client._parse_advisory(sample_advisory)
        assert '>= 1.2, < 2.17.0' in result['affected_versions']

    def test_aliases_exclude_ghsa(self, gh_client, sample_advisory):
        result = gh_client._parse_advisory(sample_advisory)
        assert 'CVE-2021-44228' in result['aliases']
        assert 'GHSA-jfh8-c2jp-5v3q' not in result['aliases']


# ---------------------------------------------------------------------------
# _matches_package
# ---------------------------------------------------------------------------

class TestMatchesPackage:
    def test_exact_match(self, gh_client):
        advisory = {"vulnerabilities": [{"package": {"name": "lodash"}}]}
        assert gh_client._matches_package(advisory, "lodash") is True

    def test_case_insensitive(self, gh_client):
        advisory = {"vulnerabilities": [{"package": {"name": "Lodash"}}]}
        assert gh_client._matches_package(advisory, "lodash") is True

    def test_no_match(self, gh_client):
        advisory = {"vulnerabilities": [{"package": {"name": "express"}}]}
        assert gh_client._matches_package(advisory, "lodash") is False

    def test_empty_vulnerabilities(self, gh_client):
        assert gh_client._matches_package({"vulnerabilities": []}, "lodash") is False


# ---------------------------------------------------------------------------
# _normalize_ecosystem
# ---------------------------------------------------------------------------

class TestNormalizeEcosystem:
    def test_pypi_to_pip(self, gh_client):
        assert gh_client._normalize_ecosystem('pypi') == 'pip'

    def test_crates_to_rust(self, gh_client):
        assert gh_client._normalize_ecosystem('crates.io') == 'rust'

    def test_packagist_to_composer(self, gh_client):
        assert gh_client._normalize_ecosystem('packagist') == 'composer'

    def test_npm_unchanged(self, gh_client):
        assert gh_client._normalize_ecosystem('npm') == 'npm'

    def test_unknown_passthrough(self, gh_client):
        assert gh_client._normalize_ecosystem('custom') == 'custom'


# ---------------------------------------------------------------------------
# Token handling
# ---------------------------------------------------------------------------

class TestTokenHandling:
    def test_token_sets_authorization(self):
        client = GitHubAdvisoryClient(token='ghp_test123')
        assert 'Authorization' in client.session.headers
        assert client.session.headers['Authorization'] == 'token ghp_test123'

    def test_no_token(self):
        client = GitHubAdvisoryClient(token=None)
        assert 'Authorization' not in client.session.headers


# ---------------------------------------------------------------------------
# Package name mapping
# ---------------------------------------------------------------------------

class TestPackageNameMap:
    def test_mysql_variant(self, gh_client):
        assert gh_client.PACKAGE_NAME_MAP['mysql-connector-python'] == 'mysql'

    def test_package_name_mapping_keys(self, gh_client):
        assert 'mysql-connector-python' in gh_client.PACKAGE_NAME_MAP
        assert 'tensorflow-gpu' in gh_client.PACKAGE_NAME_MAP
