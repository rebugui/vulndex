#!/usr/bin/env python3
"""
GitHub Advisory Database API Client
"""

import re
from typing import ClassVar, Optional
from urllib.parse import urlsplit

import requests

from .results import TRUNCATED, SourceError, SourceRecords
from .retry_utils import retry_request


class GitHubAdvisoryClient:
    """Client for GitHub Advisory API"""

    BASE_URL = 'https://api.github.com'
    SOURCE_NAME = 'GitHub'
    MAX_PAGES = 50

    # Ecosystem name mappings
    ECOSYSTEM_MAP: ClassVar[dict] = {
        'npm': 'npm',
        'pypi': 'pip',
        'maven': 'maven',
        'golang': 'go',
        'go': 'go',
        'crates.io': 'rust',
        'rubygems': 'rubygems',
        'packagist': 'composer',
        'nuget': 'nuget',
    }

    # Package name mappings (alternative names for CVE DB)
    PACKAGE_NAME_MAP: ClassVar[dict] = {
        # MySQL variants
        'mysql-connector-python': 'mysql',
        'mysql-connector': 'mysql',
        'mysqlclient': 'mysql',
        'pymysql': 'mysql',
        'mariadb': 'mysql',
        # TensorFlow variants
        'tensorflow-gpu': 'tensorflow',
        'tensorflow-cpu': 'tensorflow',
        # Redis variants
        'redis-py': 'redis',
        # Pillow variants
        'pillow': 'pillow',
        'pil': 'pillow',
        # Other common mappings
        'pyyaml': 'yaml',
        'python-dateutil': 'dateutil',
        'beautifulsoup4': 'beautifulsoup',
    }

    def __init__(self, token: Optional[str] = None, quiet: bool = False, max_retries: int = 3):
        """
        Initialize GitHub Advisory client

        Args:
            token: Optional GitHub token for higher rate limits
            quiet: Suppress warning messages
            max_retries: Maximum number of retries on failure
        """
        self.token = token
        self.quiet = quiet
        self.max_retries = max_retries
        self.session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10)
        self.session.mount('https://', adapter)

        headers = {'User-Agent': 'VulnDex/1.0', 'Accept': 'application/vnd.github.v3+json'}

        if token:
            headers['Authorization'] = f'token {token}'

        self.session.headers.update(headers)

    def search_advisories(self, package_name: str, ecosystem: Optional[str] = None) -> list[dict]:
        """
        Search GitHub Advisories for a package

        Args:
            package_name: Package name
            ecosystem: Package ecosystem

        Returns:
            List of vulnerability dictionaries
        """
        # Get alternative package names to search
        search_names = [package_name]
        if package_name in self.PACKAGE_NAME_MAP:
            mapped_name = self.PACKAGE_NAME_MAP[package_name]
            if mapped_name not in search_names:
                search_names.append(mapped_name)

        gh_ecosystem = self._normalize_ecosystem(ecosystem) if ecosystem else None
        parsed = SourceRecords()
        seen_ids = set()

        for name in search_names:
            # A package of the same name in another ecosystem is a different package, so an
            # empty answer is never widened to a search without the ecosystem.
            advisories = self._search_by_ecosystem(name, gh_ecosystem) if gh_ecosystem else self._search_general(name)
            parsed.absorb(advisories)

            for advisory in advisories:
                if advisory.get('withdrawn_at'):
                    continue
                advisory_id = advisory.get('ghsa_id') or advisory.get('id')
                if advisory_id and advisory_id not in seen_ids:
                    seen_ids.add(advisory_id)
                    parsed.append(self._parse_advisory(advisory, name, gh_ecosystem))

        return parsed

    def _search_by_ecosystem(self, package_name: str, ecosystem: str) -> list[dict]:
        """Search advisories that affect a package of one ecosystem"""
        params = {'ecosystem': ecosystem, 'affects': package_name, 'per_page': 100}
        return self._matching(self._fetch_pages(params), package_name, ecosystem)

    def _search_general(self, package_name: str) -> list[dict]:
        """Search advisories that affect a package name in any ecosystem"""
        return self._matching(self._fetch_pages({'affects': package_name, 'per_page': 100}), package_name)

    def _matching(self, advisories: list[dict], package_name: str, ecosystem: Optional[str] = None) -> list[dict]:
        """Keep advisories naming the package. Reject answers where the server ignored the filter."""
        matching = SourceRecords(a for a in advisories if self._matches_package(a, package_name, ecosystem))
        matching.absorb(advisories)
        if advisories and not matching:
            raise SourceError(self.SOURCE_NAME, 'filter_not_applied', 'returned advisories for other packages only')
        return matching

    def _fetch_pages(self, params: dict) -> list[dict]:
        """Follow the Link header until the last page"""
        records = SourceRecords()
        url, visited = f'{self.BASE_URL}/advisories', set()

        while url:
            visited.add(url)

            def _do_request(url=url, params=params):
                response = self.session.get(url, params=params, timeout=30)
                response.raise_for_status()
                return response.json(), response.links.get('next', {}).get('url')

            page = retry_request(
                _do_request,
                max_retries=self.max_retries,
                base_delay=1.0,
                quiet=self.quiet,
                source_name=self.SOURCE_NAME,
            )

            if page is None:
                if records:
                    records.status, records.detail = TRUNCATED, 'page_failed'
                elif getattr(self, 'raise_on_failure', False):
                    raise SourceError(self.SOURCE_NAME, 'request_failed', 'request failed after retries')
                break

            advisories, url = page
            if not isinstance(advisories, list):
                raise SourceError(self.SOURCE_NAME, 'schema_mismatch', 'returned an unexpected document')
            records.extend(advisories)
            params = None  # the next link already carries the query

            if url and not self._is_api_url(url):
                # The session sends the token with every request: never follow a link to another host.
                records.status, records.detail = TRUNCATED, 'unexpected_next_host'
                break
            if url and (url in visited or len(visited) >= self.MAX_PAGES):
                records.status, records.detail = TRUNCATED, 'page_limit'
                break

        return records

    def _is_api_url(self, url: str) -> bool:
        return urlsplit(url)[:2] == urlsplit(self.BASE_URL)[:2]

    def get_advisory(self, ghsa_id: str) -> Optional[dict]:
        """
        Get detailed information for a specific advisory

        Args:
            ghsa_id: GitHub Security Advisory ID (e.g., GHSA-jfh8-c2jp-5v3q)

        Returns:
            Advisory details dictionary
        """
        url = f'{self.BASE_URL}/advisories/{ghsa_id}'

        def _do_request():
            response = self.session.get(url, timeout=30)
            response.raise_for_status()
            return response.json()

        data = retry_request(
            _do_request, max_retries=self.max_retries, base_delay=1.0, quiet=self.quiet, source_name=self.SOURCE_NAME
        )

        if data is None:
            return None

        return self._parse_advisory(data)

    def _normalize_ecosystem(self, ecosystem: str) -> str:
        """Normalize ecosystem name to GitHub format"""
        ecosystem_lower = ecosystem.lower()
        return self.ECOSYSTEM_MAP.get(ecosystem_lower, ecosystem_lower)

    def _matches_package(self, advisory: dict, package_name: str, ecosystem: Optional[str] = None) -> bool:
        """Check if advisory matches package name"""
        return any(self._is_requested(vuln, package_name, ecosystem) for vuln in advisory.get('vulnerabilities') or [])

    def _is_requested(self, vuln: dict, package_name: str, ecosystem: Optional[str] = None) -> bool:
        package = vuln.get('package') or {}

        def canonical(name):
            # PyPI treats '-', '_' and '.' as the same character (PEP 503).
            return re.sub(r'[-_.]+', '-', name.lower()) if ecosystem == 'pip' else name.lower()

        if canonical(package.get('name') or '') != canonical(package_name):
            return False
        return not ecosystem or self._normalize_ecosystem(package.get('ecosystem') or ecosystem) == ecosystem

    def _parse_advisories(self, advisories: list[dict]) -> list[dict]:
        """Parse list of GitHub advisories"""
        parsed = []

        for advisory in advisories:
            parsed_adv = self._parse_advisory(advisory)
            if parsed_adv:
                parsed.append(parsed_adv)

        return parsed

    def _parse_advisory(
        self, advisory: dict, package_name: Optional[str] = None, ecosystem: Optional[str] = None
    ) -> dict:
        """Parse single GitHub advisory into standardized format

        With a package name, only the ranges and fixes of that package are used.
        """
        ghsa_id = advisory.get('ghsa_id')
        cve_id = advisory.get('cve_id')

        # Get CVSS score
        cvss = advisory.get('cvss') or {}
        cvss_vector = cvss.get('vector_string')
        # GitHub sends 0.0 together with a null vector when no score was assigned.
        cvss_score = cvss.get('score') if cvss_vector or cvss.get('score') else None

        # Get severity level
        severity = (advisory.get('severity') or 'MODERATE').upper()

        # Get description
        description = advisory.get('summary') or ''
        details = advisory.get('description') or ''
        if details:
            description = f'{description}\n\n{details}' if description else details

        # Get affected versions and fixed version from vulnerabilities
        affected_versions = []
        fixed_version = None

        for vuln in advisory.get('vulnerabilities') or []:
            if package_name and not self._is_requested(vuln, package_name, ecosystem):
                continue

            # Get version ranges
            vulnerable_range = vuln.get('vulnerable_version_range', '')
            if vulnerable_range:
                affected_versions.append(vulnerable_range)

            fixed = vuln.get('first_patched_version')
            if isinstance(fixed, dict):  # GraphQL-shaped records
                fixed = fixed.get('identifier')
            if not fixed:  # shape used before the REST field was renamed
                fixed = next((v.get('identifier') for v in vuln.get('first_patched_versions') or []), None)
            fixed_version = fixed_version or fixed

        # Get references
        references = [ref.get('url') if isinstance(ref, dict) else ref for ref in advisory.get('references') or []]

        # Add GitHub advisory URL
        if ghsa_id:
            references.append(f'https://github.com/advisories/{ghsa_id}')

        # Get published date
        published = advisory.get('published_at') or ''
        modified = advisory.get('updated_at') or ''

        # Get identifiers/aliases
        identifiers = advisory.get('identifiers') or []
        aliases = [i.get('value') for i in identifiers if i.get('type') != 'GHSA']

        return {
            'cve_id': cve_id,
            'ghsa_id': ghsa_id,
            'cvss_score': cvss_score,
            'cvss_vector': cvss_vector,
            'severity': severity,
            'description': description,
            'affected_versions': ' | '.join(dict.fromkeys(affected_versions)) or None,
            'fixed_version': fixed_version,
            'references': references,
            'published_date': published[:10] if published else None,
            'modified_date': modified[:10] if modified else None,
            'aliases': aliases,
            'source': 'GitHub Advisory',
        }
