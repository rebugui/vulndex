"""Tests for OSV API client — parsing, version range checking, ecosystem normalization."""

import pytest
from unittest.mock import patch, MagicMock

from scripts.cve_sources.osv_api import OSVClient


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def osv_client():
    return OSVClient(quiet=True, max_retries=1)


@pytest.fixture
def sample_osv_vuln():
    """Realistic OSV vulnerability response (similar to a real Log4j entry)."""
    return {
        "id": "GHSA-jfh8-c2jp-5v3q",
        "summary": "Log4j JNDI lookup vulnerability",
        "details": "Apache Log4j2 <=2.14.1 JNDI features do not protect against attacker controlled LDAP.",
        "aliases": ["CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q"],
        "published": "2021-12-10T00:00:00Z",
        "modified": "2022-01-10T00:00:00Z",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}
        ],
        "affected": [
            {
                "package": {"name": "log4j", "ecosystem": "Maven"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "2.17.0"}
                        ]
                    }
                ]
            }
        ],
        "references": [{"url": "https://logging.apache.org/log4j/2.x/security.html"}]
    }


@pytest.fixture
def sample_osv_no_cvss():
    """Vulnerability with no CVSS vector but database_specific severity."""
    return {
        "id": "OSV-2024-001",
        "summary": "Test vuln",
        "aliases": [],
        "published": "2024-01-01T00:00:00Z",
        "modified": "2024-01-02T00:00:00Z",
        "severity": [],
        "database_specific": {"severity": "HIGH"},
        "affected": [
            {
                "package": {"name": "test-pkg", "ecosystem": "npm"},
                "ranges": [
                    {"type": "SEMVER", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}
                ]
            }
        ],
        "references": []
    }


@pytest.fixture
def sample_osv_multi_affected():
    """Vulnerability affecting multiple packages with different version ranges."""
    return {
        "id": "OSV-2024-002",
        "summary": "Multi-package vuln",
        "aliases": ["CVE-2024-0001"],
        "published": "2024-01-01T00:00:00Z",
        "severity": [
            {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L"}
        ],
        "affected": [
            {
                "package": {"name": "pkg-a", "ecosystem": "npm"},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "1.0"}, {"fixed": "3.0"}]}]
            },
            {
                "package": {"name": "pkg-b", "ecosystem": "PyPI"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0.5"}, {"fixed": "2.0"}]}]
            }
        ],
        "references": []
    }


# ---------------------------------------------------------------------------
# _parse_vulnerability
# ---------------------------------------------------------------------------

class TestParseVulnerability:
    def test_basic_parsing(self, osv_client, sample_osv_vuln):
        result = osv_client._parse_vulnerability(sample_osv_vuln)
        assert result['osv_id'] == 'GHSA-jfh8-c2jp-5v3q'
        assert result['cve_id'] == 'CVE-2021-44228'
        assert result['ghsa_id'] == 'GHSA-jfh8-c2jp-5v3q'
        assert result['source'] == 'OSV'
        assert result['fixed_version'] == '2.17.0'
        assert result['published_date'] == '2021-12-10'  # first 10 chars

    def test_description_fallback_to_details(self, osv_client):
        vuln = {
            "id": "OSV-2024-TEST",
            "summary": "",
            "details": "Detailed description here",
            "aliases": [],
            "published": "",
            "modified": "",
            "severity": [],
            "affected": [],
            "references": []
        }
        result = osv_client._parse_vulnerability(vuln)
        assert result['description'] == 'Detailed description here'

    def test_no_cvss_with_db_severity_fallback(self, osv_client, sample_osv_no_cvss):
        result = osv_client._parse_vulnerability(sample_osv_no_cvss)
        assert result['cvss_score'] is None
        assert result['severity'] == 'HIGH'

    def test_no_severity_at_all(self, osv_client):
        vuln = {
            "id": "OSV-2024-MIN",
            "summary": "Minimal",
            "aliases": [],
            "published": "",
            "modified": "",
            "severity": [],
            "database_specific": {},
            "affected": [],
            "references": []
        }
        result = osv_client._parse_vulnerability(vuln)
        assert result['cvss_score'] is None

    def test_affected_versions_built_correctly(self, osv_client, sample_osv_vuln):
        result = osv_client._parse_vulnerability(sample_osv_vuln)
        assert '>=0, <2.17.0' in result['affected_versions']

    def test_multi_affected_uses_all_ranges(self, osv_client, sample_osv_multi_affected):
        result = osv_client._parse_vulnerability(sample_osv_multi_affected)
        assert result['cve_id'] == 'CVE-2024-0001'
        # Should have ranges from both pkg-a and pkg-b
        assert '>=1.0, <3.0' in result['affected_versions']
        assert '>=0.5, <2.0' in result['affected_versions']


# ---------------------------------------------------------------------------
# _check_version_in_range
# ---------------------------------------------------------------------------

class TestCheckVersionInRange:
    def test_version_in_range(self, osv_client):
        from packaging import version as pv
        events = [{"introduced": "1.0"}, {"fixed": "2.0"}]
        assert osv_client._check_version_in_range(pv.parse("1.5"), events) is True

    def test_version_at_fixed(self, osv_client):
        from packaging import version as pv
        events = [{"introduced": "1.0"}, {"fixed": "2.0"}]
        assert osv_client._check_version_in_range(pv.parse("2.0"), events) is False

    def test_version_before_introduced(self, osv_client):
        from packaging import version as pv
        events = [{"introduced": "1.0"}, {"fixed": "2.0"}]
        assert osv_client._check_version_in_range(pv.parse("0.9"), events) is False

    def test_version_with_last_affected(self, osv_client):
        from packaging import version as pv
        events = [{"introduced": "1.0"}, {"last_affected": "1.9"}]
        assert osv_client._check_version_in_range(pv.parse("1.9"), events) is True
        assert osv_client._check_version_in_range(pv.parse("2.0"), events) is False

    def test_unparseable_introduced_allows_all(self, osv_client):
        from packaging import version as pv
        events = [{"introduced": "invalid.version"}, {"fixed": "2.0"}]
        # unparseable introduced → assume in_range=True → then fixed excludes
        assert osv_client._check_version_in_range(pv.parse("1.5"), events) is False


# ---------------------------------------------------------------------------
# _is_version_affected
# ---------------------------------------------------------------------------

class TestIsVersionAffected:
    def test_affected(self, osv_client, sample_osv_vuln):
        assert osv_client._is_version_affected(sample_osv_vuln, "2.14.1") is True

    def test_not_affected(self, osv_client, sample_osv_vuln):
        assert osv_client._is_version_affected(sample_osv_vuln, "2.17.0") is False

    def test_unparseable_version_assumes_affected(self, osv_client):
        assert osv_client._is_version_affected(sample_osv_vuln, "not-a-version") is True


# ---------------------------------------------------------------------------
# _normalize_ecosystem
# ---------------------------------------------------------------------------

class TestNormalizeEcosystem:
    def test_npm(self, osv_client):
        assert osv_client._normalize_ecosystem('npm') == 'npm'

    def test_pypi(self, osv_client):
        assert osv_client._normalize_ecosystem('pypi') == 'PyPI'

    def test_golang(self, osv_client):
        assert osv_client._normalize_ecosystem('go') == 'Go'

    def test_unknown_passthrough(self, osv_client):
        assert osv_client._normalize_ecosystem('something-weird') == 'something-weird'


# ---------------------------------------------------------------------------
# Package name mapping
# ---------------------------------------------------------------------------

class TestPackageNameMap:
    def test_mysql_connector_mapped(self, osv_client):
        assert 'mysql' in osv_client.PACKAGE_NAME_MAP['mysql-connector-python']

    def test_tensorflow_gpu_mapped(self, osv_client):
        assert osv_client.PACKAGE_NAME_MAP['tensorflow-gpu'] == 'tensorflow'


# ---------------------------------------------------------------------------
# _extract_cvss_score
# ---------------------------------------------------------------------------

class TestExtractCvssScore:
    def test_valid_v3_vector(self, osv_client):
        score = osv_client._extract_cvss_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H")
        assert score == 10.0

    def test_none_input(self, osv_client):
        assert osv_client._extract_cvss_score(None) is None
        assert osv_client._extract_cvss_score("") is None


def test_parallel_release_branches(osv_client, monkeypatch):
    events = [{"introduced": "2.2"}, {"fixed": "2.2.21"},
              {"introduced": "3.2"}, {"fixed": "3.2.1"}]
    record = {"id": "PYSEC-test", "affected": [{"package": {"name": "django", "ecosystem": "PyPI"},
              "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}
    monkeypatch.setattr(osv_client, "_do_osv_query", lambda q: [record])
    result, = osv_client.query("Django", "3.2.0", "PyPI")
    assert result["affected_versions"] == ">=2.2, <2.2.21 | >=3.2, <3.2.1"
    assert result["fixed_version"] == "3.2.1"
