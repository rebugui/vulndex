"""Version ordering rules, one per package ecosystem.

Every parser returns a key that Python can compare, or raises ``ValueError``. An
ecosystem without a parser has no ordering: callers must answer "undetermined"
instead of borrowing the rules of another ecosystem.
"""

import re
from functools import total_ordering
from typing import Any, Callable, Optional

from packaging.version import InvalidVersion
from packaging.version import Version as Pep440

from .model import SOFTWARE

Parser = Callable[[str], Any]

_SEMVER = re.compile(
    r'(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z.-]+)?', re.ASCII
)


def _identifiers(text: str) -> tuple:
    # Numeric identifiers sort before alphanumeric ones (SemVer 2.0.0, rule 11).
    return tuple((0, int(part), '') if part.isdigit() else (1, 0, part) for part in text.split('.'))


def parse_semver(text: str) -> tuple:
    match = _SEMVER.fullmatch(text.strip())
    if not match:
        raise ValueError(f'not a semantic version: {text!r}')
    major, minor, patch, prerelease = match.groups()
    return int(major), int(minor or 0), int(patch or 0), (0, _identifiers(prerelease)) if prerelease else (1, ())


def parse_npm(text: str) -> tuple:
    return parse_semver(re.sub(r'^[=v\s]+', '', text))


def parse_go(text: str) -> tuple:
    return parse_semver(re.sub(r'^(?:go|v)', '', text.strip()))


def parse_pypi(text: str) -> Pep440:
    try:
        return Pep440(text)
    except InvalidVersion as error:
        raise ValueError(str(error)) from error


def parse_nuget(text: str) -> tuple:
    match = re.fullmatch(
        r'v?(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?',
        text.strip(),
        re.ASCII,
    )
    if not match:
        raise ValueError(f'not a NuGet version: {text!r}')
    *numbers, prerelease = match.groups()
    return (*(int(n or 0) for n in numbers), (0, _identifiers(prerelease.lower())) if prerelease else (1, ()))


def parse_rubygems(text: str) -> tuple:
    text = text.strip()
    if not re.fullmatch(r'[0-9]+(?:\.[0-9a-zA-Z]+)*(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?', text, re.ASCII):
        raise ValueError(f'not a RubyGems version: {text!r}')
    segments = re.findall(r'[0-9]+|[a-z]+', text.replace('-', '.pre.'), re.IGNORECASE)
    numbers = [int(s) if s.isdigit() else s for s in segments]
    # Gem::Version ignores zeros at the end and right before the first letter segment.
    split = next((i for i, s in enumerate(numbers) if isinstance(s, str)), len(numbers))
    release, prerelease = numbers[:split], numbers[split:]
    for part in (release, prerelease):
        while part and part[-1] == 0:
            part.pop()
    # A missing segment counts as 0: letters < end marker (== 0) < positive numbers.
    key = [(0, 0, s) if isinstance(s, str) else (1, s, '') for s in release + prerelease]
    return (*key, (1, 0, ''))


_COMPOSER_STABILITY = {'dev': 0, 'alpha': 1, 'a': 1, 'beta': 2, 'b': 2, 'rc': 3, '': 4, 'patch': 5, 'pl': 5, 'p': 5}


def parse_composer(text: str) -> tuple:
    match = re.fullmatch(
        r'v?(\d{1,8})(?:\.(\d+))?(?:\.(\d+))?(?:\.(\d+))?'
        r'(?:[._-]?(stable|beta|b|rc|alpha|a|patch|pl|p)((?:[.-]?\d+)*))?([.-]?dev)?(?:\+[^\s]+)?',
        re.sub(r'[._-]dev$', '-dev', text.strip(), flags=re.IGNORECASE),
        re.IGNORECASE | re.ASCII,
    )
    if not match:
        raise ValueError(f'not a Composer version: {text!r}')
    *numbers, stability, suffix, dev = match.groups()
    stability = (stability or '').lower()
    if stability == 'stable':  # Composer ignores everything after an explicit "stable"
        stability, suffix, dev = '', '', None
    counters = tuple(int(n) for n in re.findall(r'\d+', suffix or ''))
    # "1.0.0-dev" sorts below every alpha; "1.0.0-beta1-dev" only below beta1.
    rank = _COMPOSER_STABILITY['dev' if dev and not stability else stability]
    return (*(int(n or 0) for n in numbers), rank, counters, 0 if dev else 1)


# --- Maven: port of org.apache.maven.artifact.versioning.ComparableVersion 3.9.9 ------------------

_MAVEN_QUALIFIERS = ('alpha', 'beta', 'milestone', 'rc', 'snapshot', '', 'sp')
_MAVEN_ALIASES = {'ga': '', 'final': '', 'release': '', 'cr': 'rc'}
_MAVEN_SHORT = {'a': 'alpha', 'b': 'beta', 'm': 'milestone'}


def _maven_text(token: str, before_digit: bool) -> str:
    if before_digit:
        token = _MAVEN_SHORT.get(token, token)
    return _MAVEN_ALIASES.get(token, token)


def _maven_parse(text: str) -> list:
    """Nested lists: a hyphen or a change between digits and letters opens a sub-list."""
    root = current = []
    lists = [root]
    start, digits = 0, False

    def nest() -> list:
        nested = []
        current.append(nested)
        lists.append(nested)
        return nested

    for index, char in enumerate(text):
        if char in '.-':
            token = text[start:index]
            current.append((int(token) if digits else _maven_text(token, False)) if token else 0)
            start = index + 1
            if char == '-':
                current = nest()
        elif char.isdigit():
            if not digits and index > start:
                if current:
                    current = nest()
                current.append(_maven_text(text[start:index], True))
                start = index
                current = nest()
            digits = True
        else:
            if digits and index > start:
                current.append(int(text[start:index]))
                start = index
                current = nest()
            digits = False
    if start < len(text):
        if not digits and current:
            current = nest()
        current.append(int(text[start:]) if digits else _maven_text(text[start:], False))

    for items in reversed(lists):
        # Null values are dropped from the end, looking past sub-lists.
        for index in range(len(items) - 1, -1, -1):
            if items[index] in (0, '', []):
                del items[index]
            elif not isinstance(items[index], list):
                break
    return root


def _maven_qualifier(value: str) -> str:
    if value in _MAVEN_QUALIFIERS:
        return str(_MAVEN_QUALIFIERS.index(value))
    return f'{len(_MAVEN_QUALIFIERS)}-{value}'


def _maven_compare(left, right) -> int:
    if left is None:
        return 0 if right is None else -_maven_compare(right, None)
    if isinstance(left, list) and (right is None or isinstance(right, list)):
        right = right or []
        for index in range(max(len(left), len(right))):
            result = _maven_compare(
                left[index] if index < len(left) else None, right[index] if index < len(right) else None
            )
            if result:
                return result
        return 0
    if right is None:
        if isinstance(left, int):
            return 1 if left else 0
        left, right = _maven_qualifier(left), _maven_qualifier('')
    elif isinstance(left, str) and isinstance(right, str):
        left, right = _maven_qualifier(left), _maven_qualifier(right)
    elif type(left) is not type(right):
        order = (str, list, int)  # a qualifier sorts before a sub-list, a sub-list before a number
        left, right = order.index(type(left)), order.index(type(right))
    return (left > right) - (left < right)


@total_ordering
class _MavenKey:
    __slots__ = ('items',)
    __hash__ = None

    def __init__(self, text: str):
        self.items = _maven_parse(text.lower())

    def __eq__(self, other):
        return _maven_compare(self.items, other.items) == 0

    def __lt__(self, other):
        return _maven_compare(self.items, other.items) < 0


def parse_maven(text: str) -> _MavenKey:
    text = text.strip()
    if not re.fullmatch(r'[0-9A-Za-z][0-9A-Za-z._+-]*', text, re.ASCII) or not re.search(r'\d', text):
        raise ValueError(f'not a Maven version: {text!r}')
    return _MavenKey(text)


# --- Standalone software -----------------------------------------------------------------------


def parse_dotted(text: str) -> tuple:
    """Plain numbers only. Letters mean something different in every product."""
    match = re.fullmatch(r'v?(\d+(?:\.\d+)*)', text.strip(), re.ASCII)
    if not match:
        raise ValueError(f'not a plain numeric version: {text!r}')
    numbers = [int(n) for n in match.group(1).split('.')]
    while len(numbers) > 1 and numbers[-1] == 0:
        numbers.pop()
    return tuple(numbers)


def parse_openssl(text: str) -> tuple:
    """OpenSSL before 3.0 appends patch letters: 1.0.2 < 1.0.2a < 1.0.2z < 1.0.2za."""
    match = re.fullmatch(r'(\d+)\.(\d+)\.(\d+)([a-z]{0,2})', text.strip(), re.ASCII)
    if not match:
        raise ValueError(f'not an OpenSSL release: {text!r}')
    major, minor, patch, letters = match.groups()
    return int(major), int(minor), int(patch), len(letters), letters


def parse_openssh(text: str) -> tuple:
    """Portable OpenSSH appends pN: 8.9 < 8.9p1 < 9.0."""
    match = re.fullmatch(r'(\d+(?:\.\d+)*)(?:[:_]?p(\d+))?', text.strip(), re.ASCII)
    if not match:
        raise ValueError(f'not an OpenSSH release: {text!r}')
    return parse_dotted(match.group(1)), int(match.group(2) or 0)


def parse_minio(text: str) -> tuple:
    """MinIO is named after its build time: RELEASE.2024-01-31T20-20-33Z."""
    match = re.fullmatch(
        r'(?:RELEASE\.)?(\d{4})-(\d\d)-(\d\d)T(\d\d)[-:](\d\d)[-:](\d\d)Z', text.strip(), re.ASCII | re.IGNORECASE
    )
    if not match:
        raise ValueError(f'not a MinIO release: {text!r}')
    return tuple(int(n) for n in match.groups())


_PRERELEASE = re.compile(
    r'(v?\d+(?:\.\d+)*)[-._ ]?(?:alpha|beta|rc|ea|dev|pre|preview|snapshot|milestone|m)[-.]?\d*(?:\.\d+)*',
    re.ASCII | re.IGNORECASE,
)


def before_release(parse: Parser) -> Parser:
    """Also read prereleases in the ranges of an advisory, to compare them with a final release.

    "3.7.0-rc.1" is placed after every 3.6 release and before 3.7. Prereleases of one release are not
    told apart, so this must not be used when the installed version is a prerelease itself.
    """

    def read(text: str) -> Any:
        match = _PRERELEASE.fullmatch(text.strip()) if parse is parse_dotted else None
        if not match:
            return parse(text)
        *first, last = parse_dotted(match.group(1))
        return (*first, last - 1, float('inf'))

    return read


_PARSERS: dict[str, Parser] = {
    'npm': parse_npm,
    'crates.io': parse_npm,
    'Go': parse_go,
    'PyPI': parse_pypi,
    'Maven': parse_maven,
    'RubyGems': parse_rubygems,
    'NuGet': parse_nuget,
    'Packagist': parse_composer,
}
_SOFTWARE_PARSERS: dict[str, Parser] = {
    'openssl': parse_openssl,
    'openssh': parse_openssh,
    'minio': parse_minio,
}


def parser_for(ecosystem: Optional[str], product: Optional[str] = None) -> Optional[Parser]:
    if ecosystem == SOFTWARE:
        return _SOFTWARE_PARSERS.get((product or '').lower(), parse_dotted)
    return _PARSERS.get(ecosystem or '')
