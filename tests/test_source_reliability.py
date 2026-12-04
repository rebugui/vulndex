"""Tests for SourceReliabilityScorer."""

import pytest
from datetime import datetime, timedelta
from scripts.utils.source_reliability import SourceReliabilityScorer


class TestCalculateReliability:

    def test_base_reliability_osv(self):
        score = SourceReliabilityScorer.calculate_reliability('OSV')
        assert score == 0.96

    def test_base_reliability_nvd(self):
        score = SourceReliabilityScorer.calculate_reliability('NVD')
        assert score == 0.72

    def test_base_reliability_github(self):
        score = SourceReliabilityScorer.calculate_reliability('GitHub')
        assert score == 0.89

    def test_unknown_source_default(self):
        score = SourceReliabilityScorer.calculate_reliability('UnknownSource')
        assert score == 0.80

    def test_ecosystem_adjustment_npm_osv(self):
        """OSV reliability for npm should be higher than base."""
        score = SourceReliabilityScorer.calculate_reliability('OSV', ecosystem='npm')
        assert score == 0.98

    def test_ecosystem_adjustment_npm_nvd(self):
        """NVD reliability for npm should be lower than base."""
        score = SourceReliabilityScorer.calculate_reliability('NVD', ecosystem='npm')
        assert score == 0.70

    def test_ecosystem_adjustment_maven_nvd(self):
        """NVD reliability for Maven should be higher than npm."""
        score = SourceReliabilityScorer.calculate_reliability('NVD', ecosystem='Maven')
        assert score == 0.75

    def test_unknown_ecosystem_uses_base(self):
        """Unknown ecosystem falls back to base reliability."""
        score = SourceReliabilityScorer.calculate_reliability('OSV', ecosystem='unknown_eco')
        assert score == 0.96  # base value

    def test_age_adjustment_osv_recent(self):
        """OSV with very recent CVE (< 7 days) should be penalized."""
        recent = datetime.now() - timedelta(days=3)
        score = SourceReliabilityScorer.calculate_reliability('OSV', cve_published_date=recent)
        # base 0.96 * age_adj 0.85 = 0.816, clamped to 0.816
        assert score == pytest.approx(0.816, abs=0.01)

    def test_age_adjustment_osv_old(self):
        """OSV with old CVE (> 1 year) should be at base."""
        old = datetime.now() - timedelta(days=400)
        score = SourceReliabilityScorer.calculate_reliability('OSV', cve_published_date=old)
        assert score == pytest.approx(0.96, abs=0.01)

    def test_age_adjustment_nvd_recent(self):
        """NVD with very recent CVE should be boosted (> base)."""
        recent = datetime.now() - timedelta(days=3)
        score = SourceReliabilityScorer.calculate_reliability('NVD', cve_published_date=recent)
        # base 0.72 * age_adj 1.05 = 0.756, clamped to 0.756
        assert score == pytest.approx(0.756, abs=0.01)

    def test_score_bounded_max_1(self):
        """Score should never exceed 1.0."""
        # Even with high ecosystem adjustment, score <= 1.0
        recent = datetime.now() - timedelta(days=3)
        score = SourceReliabilityScorer.calculate_reliability('NVD', ecosystem='npm', cve_published_date=recent)
        assert score <= 1.0

    def test_score_bounded_min_0(self):
        """Score should never be negative."""
        score = SourceReliabilityScorer.calculate_reliability('NVD')
        assert score >= 0.0

    def test_combined_ecosystem_and_age(self):
        """Test with both ecosystem and age adjustments."""
        recent = datetime.now() - timedelta(days=3)
        score = SourceReliabilityScorer.calculate_reliability('OSV', ecosystem='npm', cve_published_date=recent)
        # ecosystem adj overrides base to 0.98, then age_adj 0.85 -> 0.833
        assert score == pytest.approx(0.833, abs=0.01)

    def test_no_date_no_age_adjustment(self):
        """Without a date, no age adjustment is applied."""
        score_no_date = SourceReliabilityScorer.calculate_reliability('OSV')
        score_with_old_date = SourceReliabilityScorer.calculate_reliability(
            'OSV', cve_published_date=datetime.now() - timedelta(days=100)
        )
        # Old date should give full reliability (1.0 multiplier)
        assert score_no_date == score_with_old_date


class TestGetAgeAdjustment:

    def test_osv_very_recent(self):
        adj = SourceReliabilityScorer._get_age_adjustment('OSV', 3)
        assert adj == 0.85

    def test_osv_week_old(self):
        adj = SourceReliabilityScorer._get_age_adjustment('OSV', 14)
        assert adj == 0.95

    def test_osv_month_old(self):
        adj = SourceReliabilityScorer._get_age_adjustment('OSV', 60)
        assert adj == 1.0

    def test_nvd_recent(self):
        adj = SourceReliabilityScorer._get_age_adjustment('NVD', 3)
        assert adj == 1.05

    def test_unknown_source(self):
        adj = SourceReliabilityScorer._get_age_adjustment('Unknown', 10)
        assert adj == 1.0


class TestGetBestSource:

    def test_empty_list(self):
        assert SourceReliabilityScorer.get_best_source([]) == 'OSV'

    def test_single_source(self):
        cves = [{'source': 'NVD'}]
        assert SourceReliabilityScorer.get_best_source(cves) == 'NVD'

    def test_most_frequent_source(self):
        cves = [
            {'source': 'NVD'},
            {'source': 'OSV'},
            {'source': 'OSV'},
            {'source': 'OSV'},
        ]
        assert SourceReliabilityScorer.get_best_source(cves) == 'OSV'


class TestRankSources:

    def test_rank_basic(self):
        ranked = SourceReliabilityScorer.rank_sources(['NVD', 'GitHub', 'OSV'])
        assert ranked[0] == 'OSV'  # highest reliability
        assert ranked[-1] == 'NVD'  # lowest

    def test_rank_with_ecosystem(self):
        ranked = SourceReliabilityScorer.rank_sources(['NVD', 'GitHub', 'OSV'], ecosystem='npm')
        assert ranked[0] == 'OSV'  # 0.98 for npm

    def test_rank_single(self):
        ranked = SourceReliabilityScorer.rank_sources(['NVD'])
        assert ranked == ['NVD']

    def test_rank_empty(self):
        ranked = SourceReliabilityScorer.rank_sources([])
        assert ranked == []
