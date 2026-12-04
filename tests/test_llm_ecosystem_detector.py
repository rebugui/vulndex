"""Tests for LLM ecosystem detector fallback behavior."""

from scripts.utils.llm_ecosystem_detector import LLMEcosystemDetector


def make_detector(tmp_path):
    return LLMEcosystemDetector(quiet=True, cache_file=str(tmp_path / 'ecosystem_cache.json'))


def test_parse_exact_allowed_choice(tmp_path):
    detector = make_detector(tmp_path)
    assert detector._parse_response('PyPI') == 'PyPI'
    assert detector._parse_response('crates.io') == 'crates.io'


def test_parse_rejects_ambiguous_or_negated_response(tmp_path):
    detector = make_detector(tmp_path)
    assert detector._parse_response('not npm') is None
    assert detector._parse_response('npm or PyPI') is None


def test_parse_short_explanatory_single_choice(tmp_path):
    detector = make_detector(tmp_path)
    assert detector._parse_response('The ecosystem is Maven.') == 'Maven'


def test_uses_portable_cache_file(tmp_path):
    detector = make_detector(tmp_path)
    assert str(tmp_path) in detector.cache_file


def test_cache_supports_old_and_new_shapes(tmp_path):
    detector = make_detector(tmp_path)
    LLMEcosystemDetector.cache['old-shape'] = 'npm'
    LLMEcosystemDetector.cache['new-shape'] = {'ecosystem': 'PyPI'}
    assert detector.detect('old-shape') == 'npm'
    assert detector.detect('new-shape') == 'PyPI'
