"""Tests for Version and VersionComparator."""

import pytest
from scripts.utils.version_compare import Version, VersionComparator


class TestVersion:
    """Tests for the Version class."""

    def test_parse_simple(self):
        v = Version("1.2.3")
        assert v.parts == (1, 2, 3)

    def test_parse_v_prefix(self):
        v = Version("v1.2.3")
        assert v.parts == (1, 2, 3)

    def test_parse_two_parts(self):
        v = Version("1.2")
        assert v.parts == (1, 2, 0)

    def test_parse_single_part(self):
        v = Version("5")
        assert v.parts == (5, 0, 0)

    def test_parse_wildcard(self):
        v = Version("*")
        assert v.parts == (999999,)

    def test_parse_latest(self):
        v = Version("latest")
        assert v.parts == (999999,)

    def test_parse_dev(self):
        v = Version("dev")
        assert v.parts == (999999,)

    def test_parse_with_prerelease_suffix(self):
        v = Version("1.2.3-beta")
        assert v.parts == (1, 2, 3)

    def test_parse_with_underscore(self):
        v = Version("1_2_3")
        assert v.parts == (1, 2, 3)

    def test_equality(self):
        assert Version("1.2.3") == Version("1.2.3")

    def test_inequality(self):
        assert not (Version("1.2.3") == Version("1.2.4"))

    def test_less_than(self):
        assert Version("1.2.3") < Version("1.2.4")

    def test_greater_than(self):
        assert Version("2.0.0") > Version("1.9.9")

    def test_str(self):
        assert str(Version("1.2.3")) == "1.2.3"

    def test_repr(self):
        v = Version("1.2.3")
        assert repr(v) == "Version(1.2.3)"

    def test_hash(self):
        s = {Version("1.2.3"), Version("1.2.3")}
        assert len(s) == 1

    def test_compare_with_string(self):
        assert Version("1.2.3") == "1.2.3"


class TestVersionComparator:
    """Tests for the VersionComparator class."""

    def setup_method(self):
        self.comp = VersionComparator()

    # -- compare --

    def test_compare_equal(self):
        assert self.comp.compare("1.2.3", "1.2.3") == 0

    def test_compare_less(self):
        assert self.comp.compare("1.2.3", "1.2.4") == -1

    def test_compare_greater(self):
        assert self.comp.compare("2.0.0", "1.9.9") == 1

    def test_compare_major(self):
        assert self.comp.compare("2.0.0", "1.0.0") == 1

    def test_compare_minor(self):
        assert self.comp.compare("1.2.0", "1.1.0") == 1

    def test_compare_patch(self):
        assert self.comp.compare("1.0.1", "1.0.0") == 1

    # -- parse_version --

    def test_parse_version(self):
        v = self.comp.parse_version("3.14.2")
        assert v.parts == (3, 14, 2)

    # -- is_affected --

    def test_is_affected_no_range_no_fixed(self):
        assert self.comp.is_affected("1.0.0", "", None) is True

    def test_is_affected_fixed_version(self):
        # current < fixed -> affected
        assert self.comp.is_affected("1.0.0", "", fixed_version="2.0.0") is True

    def test_is_affected_already_fixed(self):
        # current >= fixed -> not affected
        assert self.comp.is_affected("2.0.0", "", fixed_version="2.0.0") is False

    def test_is_affected_range_lt(self):
        assert self.comp.is_affected("1.0.0", "<2.0.0") is True

    def test_is_affected_range_gt(self):
        assert self.comp.is_affected("2.0.0", ">=2.0.0") is True

    def test_is_affected_range_gt_not(self):
        assert self.comp.is_affected("1.0.0", ">=2.0.0") is False

    # -- is_in_range --

    def test_is_in_range_wildcard(self):
        assert self.comp.is_in_range("1.0.0", "*") is True

    def test_is_in_range_na(self):
        assert self.comp.is_in_range("1.0.0", "N/A") is True

    def test_is_in_range_empty(self):
        assert self.comp.is_in_range("1.0.0", "") is True

    def test_is_in_range_lt(self):
        assert self.comp.is_in_range("17.0.0", "<18.06.0") is True
        assert self.comp.is_in_range("18.06.0", "<18.06.0") is False

    def test_is_in_range_gte_lt(self):
        assert self.comp.is_in_range("1.3.1", ">=1.3.0, <1.3.2") is True
        assert self.comp.is_in_range("1.3.0", ">=1.3.0, <1.3.2") is True
        assert self.comp.is_in_range("1.2.9", ">=1.3.0, <1.3.2") is False
        assert self.comp.is_in_range("1.3.2", ">=1.3.0, <1.3.2") is False

    def test_is_in_range_exact(self):
        assert self.comp.is_in_range("1.12.2", "1.12.2") is True
        assert self.comp.is_in_range("1.12.3", "1.12.2") is False

    def test_is_in_range_gte(self):
        assert self.comp.is_in_range("2.0.0", ">=2.0.0") is True
        assert self.comp.is_in_range("1.9.9", ">=2.0.0") is False

    def test_is_in_range_lte(self):
        assert self.comp.is_in_range("2.0.0", "<=2.0.0") is True
        assert self.comp.is_in_range("2.0.1", "<=2.0.0") is False

    # -- get_min_safe_version --

    def test_get_min_safe_version(self):
        result = self.comp.get_min_safe_version(["4.17.20", "4.17.21", "4.17.19"])
        assert result == "4.17.21"

    def test_get_min_safe_version_empty(self):
        assert self.comp.get_min_safe_version([]) is None

    def test_get_min_safe_version_single(self):
        assert self.comp.get_min_safe_version(["1.0.0"]) == "1.0.0"

    # -- get_upgrade_path --

    def test_get_upgrade_path(self):
        path = self.comp.get_upgrade_path("1.0.0", "2.0.0")
        assert path == ["2.0.0"]
