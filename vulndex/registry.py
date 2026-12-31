"""Package registries: does this exact release exist, and what is the newest one?

Used only to identify a package whose ecosystem was not given and to show the newest
version. Nothing found here is evidence about vulnerabilities.
"""

import json
import re
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple, Optional
from urllib.parse import quote

from .cache import HOUR
from .http import HttpClient, SourceError
from .versions import parse_maven, parser_for

NAME = 'Registry'
_NAMES = {
    'npm': r'(?:@[\w.~-]+/)?[\w.~-]+',
    'PyPI': r'[A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?',
    'Maven': r'[\w.-]+:[\w.-]+',
    'Go': r'[\w.~-]+\.[a-z]+(?:/[\w.~-]+)+',
    'crates.io': r'[A-Za-z][\w-]*',
    'RubyGems': r'[\w.-]+',
    'Packagist': r'[a-z0-9_.-]+/[a-z0-9_.-]+',
    'NuGet': r'[\w.-]+',
}


class Release(NamedTuple):
    exists: bool
    latest: Optional[str]


class Lookup(NamedTuple):
    release: Optional[Release]  # None when the package is unknown or the lookup failed
    error: Optional[str] = None


def candidates(name: str) -> list[str]:
    """Ecosystems in which this can be a valid package name."""
    return [ecosystem for ecosystem, pattern in _NAMES.items() if re.fullmatch(pattern, name, re.ASCII)]


def _go_escape(text: str) -> str:
    return re.sub('[A-Z]', lambda m: '!' + m.group().lower(), text)


class Registry:
    def __init__(self, http: HttpClient, cache):
        self.http = http
        self.cache = cache

    def lookup(self, ecosystem: str, name: str, version: str) -> Lookup:
        """Never raises: a registry problem must not stop a vulnerability lookup."""
        if ecosystem not in _NAMES or not re.fullmatch(_NAMES[ecosystem], name, re.ASCII):
            return Lookup(None)
        key = [NAME, ecosystem, name, version]
        stored = self.cache.get(key, HOUR)
        if stored:
            return Lookup(Release(*stored.value) if stored.value else None)
        try:
            release = getattr(self, '_' + re.sub(r'\W', '_', ecosystem).lower())(name, version)
        except SourceError as error:
            if error.code not in ('http_404', 'http_410'):
                return Lookup(None, error.code)
            release = None
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            return Lookup(None, 'schema_mismatch')
        self.cache.put(key, list(release) if release else None)
        return Lookup(release)

    def lookup_many(self, requests: Sequence[tuple[str, str, str]]) -> dict[tuple[str, str, str], Lookup]:
        unique = list(dict.fromkeys(requests))
        if not unique:
            return {}
        with ThreadPoolExecutor(8) as executor:
            return dict(zip(unique, executor.map(lambda r: self.lookup(*r), unique)))

    def _json(self, url: str, **options):
        return self.http.get(NAME, url, timeout=10, **options).data

    def _npm(self, name: str, version: str) -> Release:
        # The abbreviated document leaves out READMEs and is far smaller than the full one.
        data = self._json(
            f'https://registry.npmjs.org/{quote(name, safe="@")}',
            headers={'Accept': 'application/vnd.npm.install-v1+json'},
        )
        return Release(version in data['versions'], (data.get('dist-tags') or {}).get('latest'))

    def _pypi(self, name: str, version: str) -> Release:
        data = self._json(f'https://pypi.org/pypi/{quote(name)}/json')
        return Release(version in (data.get('releases') or {}), data['info']['version'])

    def _maven(self, name: str, version: str) -> Release:
        group, artifact = name.split(':')
        query = f'g:"{group}" AND a:"{artifact}"'
        url = 'https://search.maven.org/solrsearch/select'
        recent = self._json(url, params={'q': query, 'core': 'gav', 'rows': 50, 'wt': 'json'})['response']['docs']
        if not recent:
            raise SourceError(NAME, 'http_404')
        versions = [str(d['v']) for d in recent]
        exists = version in versions
        if not exists:
            exact = self._json(url, params={'q': f'{query} AND v:"{version}"', 'core': 'gav', 'rows': 1, 'wt': 'json'})
            exists = exact['response']['numFound'] > 0
        stable = [
            v for v in versions if not re.search(r'(?i)alpha|beta|milestone|snapshot|(?:^|[^a-z])(?:rc|cr|m)\d', v)
        ]
        return Release(exists, max(stable or versions, key=parse_maven))

    def _go(self, name: str, version: str) -> Release:
        base = f'https://proxy.golang.org/{quote(_go_escape(name))}'
        latest = self._json(f'{base}/@latest')['Version']
        try:
            self._json(f'{base}/@v/v{quote(_go_escape(version.lstrip("v")))}.info')
        except SourceError as error:
            if error.code not in ('http_404', 'http_410'):
                raise
            return Release(False, latest.lstrip('v'))
        return Release(True, latest.lstrip('v'))

    def _crates_io(self, name: str, version: str) -> Release:
        # The index Cargo itself reads. The web API allows one request a second, too few for a Cargo.lock.
        lower = name.lower()
        folder = {1: '1', 2: '2', 3: f'3/{lower[0]}'}.get(len(lower), f'{lower[:2]}/{lower[2:4]}')
        lines = self._json(f'https://index.crates.io/{folder}/{lower}', binary=True).decode('utf-8').splitlines()
        releases = [json.loads(line) for line in lines if line.strip()]
        usable = [r['vers'] for r in releases if not r.get('yanked')] or [r['vers'] for r in releases]
        stable = [v for v in usable if '-' not in v.split('+')[0]]
        latest = max(stable or usable, key=parser_for('crates.io'))
        return Release(any(r['vers'] == version for r in releases), latest)

    def _rubygems(self, name: str, version: str) -> Release:
        data = self._json(f'https://rubygems.org/api/v1/versions/{quote(name)}.json')
        stable = next((v['number'] for v in data if not v.get('prerelease')), None)
        return Release(any(v['number'] == version for v in data), stable or data[0]['number'])

    def _packagist(self, name: str, version: str) -> Release:
        data = self._json(f'https://repo.packagist.org/p2/{quote(name)}.json')['packages'][name]
        versions = [str(v['version']) for v in data]
        stable = next((v for v in versions if re.fullmatch(r'v?[\d.]+', v)), versions[0])
        return Release(version.lstrip('v') in [v.lstrip('v') for v in versions], stable.lstrip('v'))

    def _nuget(self, name: str, version: str) -> Release:
        data = self._json(f'https://api.nuget.org/v3-flatcontainer/{quote(name.lower())}/index.json')
        versions = data['versions']
        stable = [v for v in versions if '-' not in v]
        return Release(version.lower() in versions, (stable or versions)[-1])
