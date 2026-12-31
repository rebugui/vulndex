#!/usr/bin/env python3
"""
OSV.dev (Google Open Source Vulnerability Database) API Client
"""

from typing import ClassVar, Optional

import requests
from packaging.version import InvalidVersion, Version

from .results import TRUNCATED, SourceError, SourceRecords
from .retry_utils import retry_request


class OSVClient:
    """Client for OSV.dev API"""

    BASE_URL = 'https://api.osv.dev/v1'
    SOURCE_NAME = 'OSV'
    MAX_PAGES = 50
    BATCH_SIZE = 1000

    # Ecosystem name mappings
    ECOSYSTEM_MAP: ClassVar[dict] = {
        'npm': 'npm',
        'pypi': 'PyPI',
        'maven': 'Maven',
        'golang': 'Go',
        'go': 'Go',
        'crates.io': 'crates.io',
        'rubygems': 'RubyGems',
        'packagist': 'Packagist',
        'nuget': 'NuGet',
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
        # PHP/Packagist common mappings
        'laravel/framework': 'laravel',
        'symfony/symfony': 'symfony',
        'guzzlehttp/guzzle': 'guzzle',
        'monolog/monolog': 'monolog',
        'twig/twig': 'twig',
        # RubyGems common mappings
        'activerecord': 'rails',
        'actionpack': 'rails',
        'actionview': 'rails',
        'railties': 'rails',
        'sprockets-rails': 'rails',
        # JavaScript/npm common mappings
        '@angular/core': 'angular',
        '@angular/common': 'angular',
        '@angular/compiler': 'angular',
        '@vue/runtime-dom': 'vue',
        '@vue/runtime-core': 'vue',
        'react-dom': 'react',
    }

    def __init__(self, quiet: bool = False, max_retries: int = 3):
        """
        Initialize OSV client

        Args:
            quiet: Suppress warning messages
            max_retries: Maximum number of retries on failure
        """
        self.quiet = quiet
        self.max_retries = max_retries
        self.session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10)
        self.session.mount('https://', adapter)
        self.session.headers.update({'User-Agent': 'VulnDex/1.0', 'Content-Type': 'application/json'})

    def query(self, package_name: str, version: str, ecosystem: Optional[str] = None) -> list[dict]:
        """
        Query OSV for vulnerabilities affecting a package version

        Phase 3 Improvements:
        - Multi-strategy querying for better recall
        - Ecosystem-specific fallbacks
        - Alias/ID-based searching for packages with poor OSV coverage

        Args:
            package_name: Package name
            version: Package version
            ecosystem: Package ecosystem (npm, PyPI, Maven, etc.)

        Returns:
            List of vulnerability dictionaries
        """
        # Normalize ecosystem name
        osv_ecosystem = self._normalize_ecosystem(ecosystem) if ecosystem else None

        # Get alternative package names to search
        search_names = [package_name]
        if package_name in self.PACKAGE_NAME_MAP:
            mapped_name = self.PACKAGE_NAME_MAP[package_name]
            if mapped_name not in search_names:
                search_names.append(mapped_name)

        # Query all package name variants
        all_vulns = []
        seen_ids = set()
        outcome = SourceRecords()

        # Strategy 1: Exact version match query (highest precision)
        for name in search_names:
            query = {'package': {'name': name}, 'version': version}

            if osv_ecosystem:
                query['package']['ecosystem'] = osv_ecosystem

            vulns = self._do_osv_query(query)
            outcome.absorb(vulns)
            for vuln in vulns:
                vuln_id = vuln.get('id')
                if vuln_id and vuln_id not in seen_ids:
                    seen_ids.add(vuln_id)
                    all_vulns.append(dict(vuln, exact_query=query))

        # Strategy 2: Package-only query (better recall) for ecosystems with poor coverage
        # This helps find CVEs that OSV might have missed with exact version matching
        if osv_ecosystem in ['Packagist', 'RubyGems', 'NuGet', 'Maven']:
            for name in search_names:
                query = {'package': {'name': name}}

                if osv_ecosystem:
                    query['package']['ecosystem'] = osv_ecosystem

                vulns = self._do_osv_query(query)
                outcome.absorb(vulns)
                # Filter by version on client side
                for vuln in vulns:
                    vuln_id = vuln.get('id')
                    if vuln_id and vuln_id not in seen_ids and self._is_version_affected(vuln, version):
                        seen_ids.add(vuln_id)
                        all_vulns.append(vuln)

        outcome.extend(self._parse_vulnerabilities(all_vulns))
        return outcome

    def _post(self, path: str, body: dict, timeout: int) -> Optional[dict]:
        """POST with retries. Returns None when every attempt failed."""

        def _do_request():
            response = self.session.post(f'{self.BASE_URL}/{path}', json=body, timeout=timeout)
            response.raise_for_status()
            return response.json()

        data = retry_request(
            _do_request, max_retries=self.max_retries, base_delay=1.0, quiet=self.quiet, source_name=self.SOURCE_NAME
        )
        if data is not None and not isinstance(data, dict):
            raise SourceError(self.SOURCE_NAME, 'schema_mismatch', 'returned an unexpected document')
        return data

    def _do_osv_query(self, query: dict) -> list[dict]:
        """Execute one OSV query and follow its page tokens.

        A page may be empty and still carry a token, so only a missing token ends the loop.
        """
        records = SourceRecords()
        tokens = []

        while True:
            data = self._post('query', dict(query, page_token=tokens[-1]) if tokens else query, timeout=30)
            if data is None:
                if tokens:
                    records.status, records.detail = TRUNCATED, 'page_failed'
                elif getattr(self, 'raise_on_failure', False):
                    raise SourceError(self.SOURCE_NAME, 'request_failed', 'request failed after retries')
                return records

            records.extend(data.get('vulns') or [])
            token = data.get('next_page_token')
            if not token:
                return records
            if token in tokens or len(tokens) + 1 >= self.MAX_PAGES:
                records.status, records.detail = TRUNCATED, 'page_limit'
                return records
            tokens.append(token)

    def _is_version_affected(self, vuln: dict, version: str) -> bool:
        """
        Check if a version is affected by a vulnerability using OSV affected ranges

        Args:
            vuln: OSV vulnerability dict
            version: Version string to check

        Returns:
            True if version is affected, False otherwise
        """
        from packaging import version as pkg_version

        try:
            v = pkg_version.parse(version)
        except Exception:
            # If we can't parse the version, assume it might be affected
            # to avoid false negatives
            return True

        for affected in vuln.get('affected', []):
            for range_spec in affected.get('ranges', []):
                range_type = range_spec.get('type', '')
                events = range_spec.get('events', [])

                if range_type in ['ECOSYSTEM', 'SEMVER'] and self._check_version_in_range(v, events):
                    return True

        # If no version ranges found, conservative approach: assume affected
        # This favors recall over precision for edge cases
        return len(vuln.get('affected', [])) == 0

    def query_batch(self, queries: list[dict]) -> list[dict]:
        """
        Batch query OSV for multiple packages

        Args:
            queries: List of query dictionaries with 'package' and 'version'

        Returns:
            List of vulnerability dictionaries
        """
        grouped = self.query_batch_grouped(queries)
        all_vulns = []
        for vulns in grouped:
            all_vulns.extend(vulns)
        return all_vulns

    def query_batch_grouped(self, queries: list[dict]) -> list[list[dict]]:
        """
        Batch query OSV and preserve result alignment with the input queries.

        Args:
            queries: List of OSV query dictionaries.

        Returns:
            A list with one parsed vulnerability list per input query.
        """
        grouped = []
        for start in range(0, len(queries), self.BATCH_SIZE):
            grouped.extend(self._query_batch_pages(queries[start : start + self.BATCH_SIZE]))
        return grouped

    def _query_batch_pages(self, queries: list[dict]) -> list[list[dict]]:
        """Run one batch and ask again only for the queries that have another page."""
        raw = [SourceRecords() for _ in queries]
        tokens = [[] for _ in queries]
        pending = list(range(len(queries)))

        while pending:
            body = [dict(queries[i], page_token=tokens[i][-1]) if tokens[i] else queries[i] for i in pending]
            data = self._post('querybatch', {'queries': body}, timeout=60)
            results = (data or {}).get('results') or []

            if len(results) != len(pending):
                if getattr(self, 'raise_on_failure', False) and not any(tokens):
                    if data is None:
                        raise SourceError(self.SOURCE_NAME, 'request_failed', 'request failed after retries')
                    raise ValueError('Incomplete OSV batch response')
                # Without a one-to-one answer the results cannot be assigned to packages safely.
                if data is None or any(tokens):
                    for i in pending:
                        raw[i].status, raw[i].detail = TRUNCATED, 'page_failed'
                    break

            following = []
            for i, result in zip(pending, results):
                raw[i].extend(result.get('vulns') or [])
                token = result.get('next_page_token')
                if not token:
                    continue
                if token in tokens[i] or len(tokens[i]) + 1 >= self.MAX_PAGES:
                    raw[i].status, raw[i].detail = TRUNCATED, 'page_limit'
                    continue
                tokens[i].append(token)
                following.append(i)
            pending = following

        return [SourceRecords(self._parse_vulnerabilities(r), r.status, r.detail) for r in raw]

    def get_vulnerability(self, vuln_id: str) -> Optional[dict]:
        """
        Get detailed information for a specific vulnerability

        Args:
            vuln_id: Vulnerability ID (OSV, CVE, or GHSA)

        Returns:
            Vulnerability details dictionary
        """
        url = f'{self.BASE_URL}/vulns/{vuln_id}'

        def _do_request():
            response = self.session.get(url, timeout=30)
            response.raise_for_status()
            return response.json()

        data = retry_request(
            _do_request, max_retries=self.max_retries, base_delay=1.0, quiet=self.quiet, source_name=self.SOURCE_NAME
        )

        if data is None:
            return None

        return self._parse_vulnerability(data)

    def _normalize_ecosystem(self, ecosystem: str) -> str:
        """Normalize ecosystem name to OSV format"""
        ecosystem_lower = ecosystem.lower()
        return self.ECOSYSTEM_MAP.get(ecosystem_lower, ecosystem)

    def _parse_vulnerabilities(self, vulns: list[dict]) -> list[dict]:
        """Parse list of OSV vulnerabilities"""
        parsed = []

        for vuln in vulns:
            parsed_vuln = self._parse_vulnerability(vuln)
            if parsed_vuln:
                parsed.append(parsed_vuln)

        return parsed

    def _parse_vulnerability(self, vuln: dict) -> dict:
        """Parse single OSV vulnerability into standardized format"""
        # Get CVE ID from aliases
        cve_id = None
        ghsa_id = None
        osv_id = vuln.get('id')

        for alias in vuln.get('aliases', []):
            if alias.startswith('CVE-'):
                cve_id = alias
            elif alias.startswith('GHSA-'):
                ghsa_id = alias

        # Get CVSS score
        cvss_score = None
        cvss_vector = None

        for severity in vuln.get('severity', []):
            kind = severity.get('type')
            if kind == 'CVSS_V3' or (kind == 'CVSS_V2' and cvss_score is None):
                cvss_vector = severity.get('score')
                cvss_score = self._extract_cvss_score(cvss_vector)

        # Get description
        summary = vuln.get('summary', '')
        details = vuln.get('details', '')
        description = summary or details

        # Get affected versions and fixed version
        affected_versions = []
        fixed_version = None

        query = vuln.get('exact_query', {})
        requested = query.get('package', {})
        matching_fixes = []
        for affected in vuln.get('affected', []):
            package = affected.get('package', {})
            if (
                requested
                and package
                and (
                    package.get('name', '').lower() != requested['name'].lower()
                    or requested.get('ecosystem', package.get('ecosystem')) != package.get('ecosystem')
                )
            ):
                continue
            for version_range in affected.get('ranges', []):
                if version_range.get('type') == 'GIT':
                    continue
                start = None
                for event in version_range.get('events', []):
                    if 'introduced' in event:
                        start = event['introduced']
                        continue
                    end = event.get('fixed') or event.get('last_affected') or event.get('limit')
                    if end is None:
                        continue
                    upper = '<=' if 'last_affected' in event else '<'
                    affected_versions.append((f'>={start}, ' if start else '') + upper + end)
                    if 'fixed' in event:
                        fixed_version = fixed_version or end
                        if requested.get('ecosystem') == 'PyPI':
                            try:
                                current = Version(query['version'])
                                if (not start or start == '0' or Version(start) <= current) and current < Version(end):
                                    matching_fixes.append(Version(end))
                            except InvalidVersion:
                                pass
                    start = None
                if start is not None:
                    affected_versions.append(f'>={start}')
        if requested.get('ecosystem') == 'PyPI':
            fixed_version = str(min(matching_fixes)) if matching_fixes else None

        # Get references
        references = []
        for ref in vuln.get('references', []):
            references.append(ref.get('url'))

        # Get published date
        published = vuln.get('published', '')
        modified = vuln.get('modified', '')

        # Deduplicate identical ranges while preserving OSV's OR semantics.
        affected_versions = list(dict.fromkeys(affected_versions))

        return {
            'cve_id': cve_id,
            'osv_id': osv_id,
            'ghsa_id': ghsa_id,
            'aliases': vuln.get('aliases', []),
            'cvss_score': cvss_score,
            'severity': vuln.get('database_specific', {}).get('severity'),
            'cvss_vector': cvss_vector,
            'description': description,
            'affected_versions': ' | '.join(affected_versions) if affected_versions else None,
            'fixed_version': fixed_version,
            'references': references,
            'published_date': published[:10] if published else None,
            'modified_date': modified[:10] if modified else None,
            'source': 'OSV',
            **({'osv_exact_query': query} if query else {}),
        }

    def query_tensorflow(self, version: str) -> list[dict]:
        """
        TensorFlow 특화 쿼리 - 모든 CVE 가져오기 + 클라이언트 측 필터링

        개선된 방식:
        1. OSV에서 특정 버전으로 쿼리 (서버 측 필터링)
        2. 추가로 모든 TensorFlow 관련 ecosystem에서도 검색
        3. 클라이언트 측에서 정확한 버전 범위 매칭

        Args:
            version: TensorFlow 버전

        Returns:
            List of vulnerability dictionaries
        """
        package = {'name': 'tensorflow', 'ecosystem': 'PyPI'}
        outcome = SourceRecords()
        all_vulns = []
        seen_ids = set()

        # 1단계: 특정 버전으로 쿼리, 2단계: 버전 없이 검색 (더 많은 CVE)
        for query in ({'package': package, 'version': version}, {'package': package}):
            vulns = self._do_osv_query(query)
            outcome.absorb(vulns)
            for vuln in vulns:
                if vuln.get('id') not in seen_ids:
                    seen_ids.add(vuln.get('id'))
                    all_vulns.append(vuln)

        # 3단계: 클라이언트 측에서 버전 범위 매칭
        matching_vulns = []
        for vuln in all_vulns:
            if self._tensorflow_version_affected(vuln, version):
                matching_vulns.append(vuln)

        outcome.extend(self._parse_vulnerabilities(matching_vulns))
        return outcome

    def _tensorflow_version_affected(self, vuln: dict, version: str) -> bool:
        """
        TensorFlow 버전이 CVE에 영향을 받는지 확인

        Args:
            vuln: OSV vulnerability dictionary
            version: TensorFlow 버전

        Returns:
            True if affected, False otherwise
        """
        from packaging import version as pkg_version

        v = pkg_version.parse(version)

        # affected 배열에서 tensorflow 패키지 찾기
        for affected in vuln.get('affected', []):
            pkg = affected.get('package', {})
            if pkg.get('name') == 'tensorflow':
                # ranges 배열에서 버전 범위 확인
                for range_spec in affected.get('ranges', []):
                    if range_spec.get('type') in ['ECOSYSTEM', 'SEMVER'] and self._check_version_in_range(
                        v, range_spec.get('events', [])
                    ):
                        return True

        return False

    def _check_version_in_range(self, version, events: list[dict]) -> bool:
        """
        버전이 이벤트 범위에 포함되는지 확인

        Args:
            version: packaging.version 객체
            events: OSV events 리스트

        Returns:
            True if version is in range, False otherwise
        """
        from packaging import version as pkg_version

        in_range = False

        for event in events:
            if 'introduced' in event:
                # 버전 >= introduced
                try:
                    intro_ver = pkg_version.parse(event['introduced'])
                    if version >= intro_ver:
                        in_range = True
                except Exception:
                    pass
            elif 'fixed' in event:
                # 버전 < fixed
                try:
                    fixed_ver = pkg_version.parse(event['fixed'])
                    if version >= fixed_ver:
                        in_range = False
                except Exception:
                    pass
            elif 'last_affected' in event:
                # 버전 <= last_affected
                try:
                    last_ver = pkg_version.parse(event['last_affected'])
                    if version > last_ver:
                        in_range = False
                except Exception:
                    pass

        return in_range

    def _extract_cvss_score(self, cvss_vector: str) -> Optional[float]:
        """Extract CVSS base score from vector string.

        Tries the `cvss` library first (accurate calculation), then falls back
        to a heuristic based on Impact/Exploitability sub-scores derived from
        the vector components.
        """
        if not cvss_vector:
            return None

        # --- Try cvss library (pip install cvss) ---
        try:
            from cvss import CVSS2, CVSS3

            if cvss_vector.startswith('CVSS:3'):
                c = CVSS3(cvss_vector)
                return float(c.base_score)
            elif cvss_vector.startswith('CVSS:2') or not cvss_vector.startswith('CVSS:'):
                c = CVSS2(cvss_vector)
                return float(c.base_score)
        except Exception:
            pass

        if cvss_vector.startswith('CVSS:3'):
            calculated = self._calculate_cvss3_score(cvss_vector)
            if calculated is not None:
                return calculated

        return None

    def _calculate_cvss3_score(self, cvss_vector: str) -> Optional[float]:
        """Calculate CVSS v3.x base score without an optional dependency."""
        import math

        try:
            metrics = {}
            for part in cvss_vector.upper().split('/'):
                if ':' not in part:
                    continue
                key, value = part.split(':', 1)
                metrics[key] = value

            scope = metrics.get('S')
            av = {'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.20}[metrics['AV']]
            ac = {'L': 0.77, 'H': 0.44}[metrics['AC']]
            ui = {'N': 0.85, 'R': 0.62}[metrics['UI']]
            cia = {'H': 0.56, 'L': 0.22, 'N': 0.0}
            c = cia[metrics['C']]
            i = cia[metrics['I']]
            a = cia[metrics['A']]

            if scope == 'C':
                pr = {'N': 0.85, 'L': 0.68, 'H': 0.50}[metrics['PR']]
            else:
                pr = {'N': 0.85, 'L': 0.62, 'H': 0.27}[metrics['PR']]

            exploitability = 8.22 * av * ac * pr * ui
            isc_base = 1 - ((1 - c) * (1 - i) * (1 - a))

            if scope == 'C':
                impact = 7.52 * (isc_base - 0.029) - 3.25 * ((isc_base - 0.02) ** 15)
                raw_score = 1.08 * (impact + exploitability)
            else:
                impact = 6.42 * isc_base
                raw_score = impact + exploitability

            if impact <= 0:
                return 0.0
            return math.ceil(min(raw_score, 10.0) * 10 - 1e-10) / 10
        except Exception:
            return None
