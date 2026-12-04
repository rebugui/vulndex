"""Tests for VersionRangeConflictResolver."""

import pytest
from scripts.utils.version_range_resolver import VersionRangeConflictResolver


@pytest.fixture
def resolver():
    return VersionRangeConflictResolver()


class TestResolve:

    def test_empty_input(self, resolver):
        assert resolver.resolve([]) is None

    def test_single_range(self, resolver):
        result = resolver.resolve([(">=2.0.0,<2.10.0", "OSV")])
        assert result == ">=2.0.0,<2.10.0"

    def test_two_ranges_with_intersection(self, resolver):
        """Two overlapping ranges should produce intersection."""
        result = resolver.resolve([
            (">=2.0.0,<2.10.0", "OSV"),
            (">=2.5.0,<2.15.0", "NVD"),
        ])
        # Intersection: >=2.5.0,<2.10.0
        assert result is not None
        assert "2.5.0" in result
        assert "2.10.0" in result

    def test_two_ranges_trust_highest_reliability(self, resolver):
        """When intersection fails, highest reliability source wins."""
        result = resolver.resolve([
            (">=2.0.0,<2.10.0", "OSV"),
            (">=5.0.0,<5.10.0", "NVD"),
        ])
        # No intersection (disjoint ranges), OSV wins (higher reliability)
        assert "2.0.0" in result or "2.10.0" in result

    def test_na_range_ignored(self, resolver):
        result = resolver.resolve([
            ("N/A", "NVD"),
            (">=1.0.0,<2.0.0", "OSV"),
        ])
        assert result == ">=1.0.0,<2.0.0"

    def test_empty_range_ignored(self, resolver):
        result = resolver.resolve([
            ("", "NVD"),
            (">=1.0.0", "OSV"),
        ])
        assert "1.0.0" in result

    def test_gte_zero_ignored(self, resolver):
        """Range '>=0' is too broad and should be ignored."""
        result = resolver.resolve([
            (">=0", "NVD"),
            (">=2.0.0,<3.0.0", "OSV"),
        ])
        assert result == ">=2.0.0,<3.0.0"

    def test_combines_lower_and_upper(self, resolver):
        """Two ranges with different bounds should combine."""
        result = resolver.resolve([
            (">=2.0.0", "OSV"),
            ("<2.10.0", "NVD"),
        ])
        # Should combine: >=2.0.0,<2.10.0
        assert result is not None


class TestParseRangeToBounds:

    def test_gte_lt(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds(">=2.0.0,<2.10.0")
        assert min_v == "2.0.0"
        assert max_v == "2.10.0"

    def test_gte_only(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds(">=1.0.0")
        assert min_v == "1.0.0"
        assert max_v is None

    def test_lt_only(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds("<3.0.0")
        assert min_v is None
        assert max_v == "3.0.0"

    def test_lte(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds("<=3.0.0")
        assert min_v is None
        assert max_v == "3.0.0"

    def test_gt(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds(">1.0.0")
        assert min_v == "1.0.0"
        assert max_v is None

    def test_exact(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds("=2.5.0")
        assert min_v == "2.5.0"
        assert max_v == "2.5.0"

    def test_empty(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds("")
        assert min_v is None
        assert max_v is None

    def test_na(self, resolver):
        min_v, max_v = resolver._parse_range_to_bounds("N/A")
        assert min_v is None
        assert max_v is None

    def test_pipe_as_separator(self, resolver):
        """Pipe should be treated like comma."""
        min_v, max_v = resolver._parse_range_to_bounds(">=1.0.0|<2.0.0")
        assert min_v == "1.0.0"
        assert max_v == "2.0.0"


class TestCalculateIntersection:

    def test_overlapping_ranges(self, resolver):
        ranges = [
            (">=2.0.0,<2.10.0", "OSV", 0.96),
            (">=2.5.0,<2.15.0", "NVD", 0.72),
        ]
        result = resolver._calculate_intersection(ranges)
        assert result is not None
        assert "2.5.0" in result  # max lower
        assert "2.10.0" in result  # min upper

    def test_disjoint_ranges_no_intersection(self, resolver):
        ranges = [
            (">=1.0.0,<2.0.0", "OSV", 0.96),
            (">=3.0.0,<4.0.0", "NVD", 0.72),
        ]
        result = resolver._calculate_intersection(ranges)
        assert result is None

    def test_empty_ranges(self, resolver):
        result = resolver._calculate_intersection([])
        assert result is None

    def test_single_bound(self, resolver):
        ranges = [
            (">=2.0.0", "OSV", 0.96),
            (">=1.5.0", "NVD", 0.72),
        ]
        result = resolver._calculate_intersection(ranges)
        assert result is not None
        assert "2.0.0" in result  # max lower


class TestNormalizeRange:

    def test_basic_normalization(self, resolver):
        result = resolver.normalize_range(">=2.0.0, <2.10.0")
        assert ">=" in result
        assert "<" in result

    def test_pipe_replaced(self, resolver):
        result = resolver.normalize_range(">=1.0.0|<2.0.0")
        assert "|" not in result
        assert "," in result

    def test_empty(self, resolver):
        assert resolver.normalize_range("") == ""

    def test_na(self, resolver):
        assert resolver.normalize_range("N/A") == ""

    def test_deduplication(self, resolver):
        result = resolver.normalize_range(">=1.0.0, >=1.0.0")
        # Should only have one >=1.0.0
        assert result.count(">=1.0.0") == 1
