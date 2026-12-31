"""Version order of every ecosystem (acceptance test A15).

``fixtures/versions/*.txt`` holds random pairs with the answer of the original implementation:
node-semver, RubyGems ``Gem::Version``, Maven 3.9.9 ``ComparableVersion``, composer/semver and NuGet.Versioning 6.11.1.
"""

import itertools
from pathlib import Path

import pytest

from vulndex.model import SOFTWARE
from vulndex.versions import parser_for

REFERENCE = Path(__file__).parent / 'fixtures' / 'versions'
CHAINS = {
    'npm': [
        '1.0.0-alpha',
        '1.0.0-alpha.1',
        '1.0.0-alpha.beta',
        '1.0.0-beta',
        '1.0.0-beta.2',
        '1.0.0-beta.11',
        '1.0.0-rc.1',
        '1.0.0',
        '1.0.1',
    ],
    'crates.io': ['0.1.0-a', '0.1.0', '0.2.0'],
    'PyPI': ['1.0.dev1', '1.0a1', '1.0rc1', '1.0', '1.0.post1', '1!0.1'],
    'Go': ['v0.0.0-20200101000000-abcdefabcdef', 'v0.0.1', 'v1.0.0-rc.1', 'v1.0.0', 'v2.0.0+incompatible'],
    'RubyGems': ['1.0.a', '1.0.b1', '1.0.rc1', '1.0', '1.0.1', '1.1'],
    'NuGet': ['1.0.0-alpha', '1.0.0-beta', '1.0.0', '1.0.0.1', '1.0.1'],
    'Packagist': ['1.0.0-dev', '1.0.0-alpha1', '1.0.0-beta1', '1.0.0-beta2', '1.0.0-RC1', '1.0.0', '1.0.0-p1', '1.0.1'],
    'Maven': [
        '1-alpha-1',
        '1-alpha-2',
        '1-beta-1',
        '1-milestone-1',
        '1-rc-1',
        '1-SNAPSHOT',
        '1',
        '1-sp',
        '1-abc',
        '1-1',
        '1.1',
    ],
}
EQUAL = {
    'Maven': [('1', '1.0.0'), ('1', '1-ga'), ('1', '1.final'), ('1-rc1', '1-cr1'), ('1a1', '1-alpha-1')],
    'RubyGems': [('1.0', '1'), ('1.0.a', '1.a')],
    'NuGet': [('1.0', '1.0.0.0'), ('1.0.0-RC', '1.0.0-rc')],
    'npm': [('1.2.3+a', '1.2.3+b')],
    'PyPI': [('1.0', 'v1.0.0')],
    'Packagist': [('1.0', 'v1.0.0.0')],
}


def order(left, right):
    return (left > right) - (left < right)


@pytest.mark.parametrize('ecosystem', CHAINS)
def test_documented_order(ecosystem):
    keys = [parser_for(ecosystem)(v) for v in CHAINS[ecosystem]]
    for (i, left), (j, right) in itertools.product(enumerate(keys), repeat=2):
        assert order(left, right) == order(i, j), (CHAINS[ecosystem][i], CHAINS[ecosystem][j])


@pytest.mark.parametrize('ecosystem', EQUAL)
def test_equal_spellings(ecosystem):
    parse = parser_for(ecosystem)
    assert all(parse(a) == parse(b) for a, b in EQUAL[ecosystem])


@pytest.mark.parametrize('ecosystem', ['npm', 'RubyGems', 'Maven', 'Packagist', 'NuGet'])
def test_agrees_with_the_original_implementation(ecosystem):
    parse, lines = parser_for(ecosystem), (REFERENCE / f'{ecosystem.lower()}.txt').read_text().splitlines()
    assert len(lines) > 100
    wrong = [line for line in lines for a, b, answer in [line.split()] if order(parse(a), parse(b)) != int(answer)]
    assert wrong == []


@pytest.mark.parametrize(
    'name, versions',
    [
        ('openssl', ['1.0.2', '1.0.2a', '1.0.2zh', '1.1.1', '1.1.1k', '3.0.0']),
        ('openssh', ['8.9', '8.9p1', '9.0', '9.3p1', '9.3p2']),
        ('redis', ['6.2', '6.2.1', '7.0.0', '7.0.10']),
    ],
)
def test_product_versions(name, versions):
    keys = [parser_for(SOFTWARE, name)(v) for v in versions]
    assert all(a < b for a, b in zip(keys, keys[1:]))


@pytest.mark.parametrize(
    'ecosystem, text',
    [
        ('npm', '1.2.x'),
        ('npm', 'latest'),
        ('PyPI', 'not a version'),
        ('Go', 'master'),
        ('Packagist', 'dev-main'),
        ('NuGet', 'x'),
        ('RubyGems', '1..2'),
        (SOFTWARE, '1.1.1k'),
        (SOFTWARE, 'stable'),
        (SOFTWARE, '3.0.0-alpha1'),
    ],
)
def test_unreadable_versions_raise(ecosystem, text):
    with pytest.raises(ValueError):
        parser_for(ecosystem, 'demo')(text)


def test_unknown_ecosystem_has_no_comparator():
    assert parser_for('Hex') is None
