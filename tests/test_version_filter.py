"""Tests for version filter utilities."""

import pytest
from scripts.utils.version_filter import (
    extract_versions_from_description,
    infer_version_range_from_description,
    is_version_in_range_enhanced,
    is_version_in_single_range,
    filter_cves_by_version,
)


class TestExtractVersionsFromDescription:

    def test_product_version(self):
        versions = extract_versions_from_description(
            "nginx 1.18.0 has a vulnerability", "nginx"
        )
        assert "1.18.0" in versions

    def test_before_pattern(self):
        versions = extract_versions_from_description(
            "affected before 2.5.3", "docker"
        )
        assert "2.5.3" in versions

    def test_through_pattern(self):
        versions = extract_versions_from_description(
            "affected through 3.0.0", "redis"
        )
        assert "3.0.0" in versions

    def test_and_earlier(self):
        versions = extract_versions_from_description(
            "4.2.1 and earlier are affected", "mysql"
        )
        assert "4.2.1" in versions

    def test_empty_description(self):
        assert extract_versions_from_description("", "pkg") == []

    def test_none_description(self):
        assert extract_versions_from_description(None, "pkg") == []


class TestInferVersionRange:

    def test_before(self):
        result = infer_version_range_from_description(
            "vulnerability before 2.5.3 in nginx", "nginx"
        )
        assert result == "<2.5.3"

    def test_through(self):
        result = infer_version_range_from_description(
            "affected through 3.0.0", "redis"
        )
        assert result == "<=3.0.0"

    def test_and_earlier(self):
        result = infer_version_range_from_description(
            "4.2.1 and earlier are affected", "mysql"
        )
        assert result == "<=4.2.1"

    def test_range_to(self):
        result = infer_version_range_from_description(
            "affects 1.0.0 to 2.0.0", "pkg"
        )
        assert result == ">=1.0.0, <=2.0.0"

    def test_prior_to(self):
        result = infer_version_range_from_description(
            "versions prior to 5.0.0", "pkg"
        )
        assert result == "<5.0.0"

    def test_no_match(self):
        result = infer_version_range_from_description(
            "something unrelated", "pkg"
        )
        assert result is None

    def test_empty(self):
        assert infer_version_range_from_description("", "pkg") is None


class TestIsVersionInRangeEnhanced:

    def test_lt(self):
        # Note: major-version-jump guard rejects 1.x < 2.x (assumes different product line)
        # This is existing behavior - testing same-major-range
        assert is_version_in_range_enhanced("1.5.0", "<2.0.0") is False  # major jump guard
        assert is_version_in_range_enhanced("2.0.0", "<2.0.0") is False
        assert is_version_in_range_enhanced("1.9.9", "<1.10.0") is True  # same major

    def test_gte_lt(self):
        assert is_version_in_range_enhanced("1.5.0", ">=1.0.0,<2.0.0") is True
        assert is_version_in_range_enhanced("0.9.0", ">=1.0.0,<2.0.0") is False

    def test_hyphen_format(self):
        assert is_version_in_range_enhanced("1.5.0", "1.0.0-2.0.0") is True
        assert is_version_in_range_enhanced("3.0.0", "1.0.0-2.0.0") is False

    def test_pipe_or(self):
        assert is_version_in_range_enhanced("1.5.0", ">=1.0.0,<2.0.0 | >=3.0.0,<4.0.0") is True
        assert is_version_in_range_enhanced("3.5.0", ">=1.0.0,<2.0.0 | >=3.0.0,<4.0.0") is True
        assert is_version_in_range_enhanced("2.5.0", ">=1.0.0,<2.0.0 | >=3.0.0,<4.0.0") is False

    def test_with_spaces(self):
        assert is_version_in_range_enhanced("1.5.0", ">= 1.0.0, < 2.0.0") is True

    def test_invalid_version(self):
        assert is_version_in_range_enhanced("not_a_version", "<2.0.0") is False


class TestIsVersionInSingleRange:

    def test_major_version_jump_guard(self):
        """When only upper bound set and current major < upper major, NOT affected."""
        from packaging.version import parse
        v = parse("2.14.0")
        # Should NOT be affected because major 2 < major 3
        assert is_version_in_single_range(v, "<3.17.0") is False

    def test_major_version_same(self):
        from packaging.version import parse
        v = parse("3.14.0")
        # Same major, should be affected
        assert is_version_in_single_range(v, "<3.17.0") is True


class TestFilterCvesByVersion:

    def test_filters_by_fixed_version(self):
        cves = [
            {'cve_id': 'CVE-2021-0001', 'affected_versions': '<4.17.21', 'fixed_version': '4.17.21', 'description': 'test'},
        ]
        # Version 4.17.15 < 4.17.21 -> affected
        filtered, stats = filter_cves_by_version(cves, '4.17.15')
        assert len(filtered) == 1

    def test_filters_out_already_fixed(self):
        cves = [
            {'cve_id': 'CVE-2021-0001', 'affected_versions': '<4.17.21', 'fixed_version': '4.17.21', 'description': 'test'},
        ]
        # Version 4.17.21 >= 4.17.21 -> not affected
        filtered, stats = filter_cves_by_version(cves, '4.17.21')
        assert len(filtered) == 0

    def test_stats(self):
        cves = [
            {'cve_id': 'CVE-2021-0001', 'affected_versions': '<4.17.21', 'fixed_version': '4.17.21', 'description': 'test'},
            {'cve_id': 'CVE-2021-0002', 'affected_versions': '<4.17.20', 'fixed_version': '4.17.20', 'description': 'test'},
        ]
        filtered, stats = filter_cves_by_version(cves, '4.17.15')
        assert stats['total_cves_found'] == 2
        assert stats['cves_affecting_version'] == len(filtered)

    def test_old_cve_excluded(self):
        """CVEs before 2020 with no matching version info should be excluded."""
        cves = [
            {'cve_id': 'CVE-2019-0001', 'affected_versions': '', 'description': 'test'},
        ]
        filtered, stats = filter_cves_by_version(cves, '1.0.0')
        assert len(filtered) == 0
