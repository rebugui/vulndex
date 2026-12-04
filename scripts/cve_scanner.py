#!/usr/bin/env python3
"""
CVE Scanner - Open Source Vulnerability Analyzer
"""

from semantic_version import NpmSpec, Version as SemVer
from packaging.specifiers import SpecifierSet
from packaging.version import Version
import argparse
import json
import os
import re
import sys
from contextvars import ContextVar
from datetime import datetime
from typing import List, Dict, Optional, Any
from concurrent.futures import ThreadPoolExecutor, as_completed

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cve_sources.nvd_api import NVDClient
from cve_sources.osv_api import OSVClient
from cve_sources.github_advisory import GitHubAdvisoryClient
from utils.version_compare import VersionComparator
from utils.report_generator import ReportGenerator
from utils.version_filter import filter_cves_by_version
from utils.latest_version import LatestVersionFetcher


_source_status = ContextVar("source_status", default=None)


def record_source(source, status):
    states = _source_status.get()
    if states is not None:
        previous = states.get(source)
        states[source] = status if previous in (None, status) else "partial"


class CVEScanner:
    """Main CVE Scanner class"""

    SEVERITY_LEVELS = {
        'CRITICAL': (9.0, 10.0),
        'HIGH': (7.0, 8.9),
        'MEDIUM': (4.0, 6.9),
        'LOW': (0.1, 3.9),
        'NONE': (0.0, 0.0)
    }

    ECOSYSTEM_MAP = {
        'package.json': 'npm',
        'package-lock.json': 'npm',
        'requirements.txt': 'PyPI',
        'Pipfile.lock': 'PyPI',
        'pom.xml': 'Maven',
        'build.gradle': 'Maven',
        'build.gradle.kts': 'Maven',
        'go.mod': 'Go',
        'go.sum': 'Go',
        'Cargo.lock': 'crates.io',
        'composer.lock': 'Packagist',
        'Gemfile.lock': 'RubyGems'
    }

    def __init__(self, cache_enabled: bool = True, api_keys: Optional[Dict[str, str]] = None,
                 quiet: bool = False, max_retries: int = 3):
        """Initialize CVE Scanner

        Args:
            cache_enabled: Enable result caching
            api_keys: Dictionary of API keys (nvd, github)
            quiet: Suppress warning messages
            max_retries: Maximum number of retries for API calls
        """
        self.cache_enabled = cache_enabled
        self.cache = {} if cache_enabled else None
        self.quiet = quiet
        self.max_retries = max_retries

        api_keys = api_keys or {}
        self.nvd_client = NVDClient(api_key=api_keys.get('nvd'), quiet=quiet, max_retries=max_retries)
        self.osv_client = OSVClient(quiet=quiet, max_retries=max_retries)
        self.github_client = GitHubAdvisoryClient(token=api_keys.get('github'), quiet=quiet, max_retries=max_retries)
        for client in (self.nvd_client, self.osv_client, self.github_client):
            client.raise_on_failure = True
        self.version_comparator = VersionComparator()
        self.report_generator = ReportGenerator()
        self.latest_version_fetcher = LatestVersionFetcher(quiet=quiet, max_retries=max_retries)

    def _log(self, message: str, level: str = 'info'):
        """Log message to stderr if not quiet"""
        if not self.quiet:
            print(f"[{level.upper()}] {message}", file=sys.stderr)

    def detect_ecosystem(self, package_name: str, version: str = None) -> Optional[str]:
        """Auto-detect ecosystem from package name patterns (fast detection)

        Phase 3.5 improvement: Enhanced ecosystem detection with additional aliases

        Uses a multi-layered approach:
        0. Additional aliases (Phase 3.5 - NEW)
        1. Popular packages database
        2. Pattern-based detection
        3. LLM-based detection (Phase 1 improvement)
        4. Returns None if not found (caller should try registry query)
        """
        # 0. Check additional aliases (Phase 3.5 improvement)
        try:
            from utils.additional_aliases import get_ecosystem_from_name
            ecosystem = get_ecosystem_from_name(package_name)
            if ecosystem:
                self._log(f"Detected ecosystem from additional aliases: {ecosystem}")
                return ecosystem
        except ImportError:
            pass

        # 1. Check popular packages database
        try:
            from utils.package_ecosystems import get_ecosystem
            ecosystem = get_ecosystem(package_name)
            if ecosystem:
                return ecosystem
        except ImportError:
            pass

        # 2. Check pattern-based detection
        try:
            from utils.package_ecosystems import detect_ecosystem_by_pattern
            ecosystem = detect_ecosystem_by_pattern(package_name)
            if ecosystem:
                return ecosystem
        except ImportError:
            pass

        # 3. Built-in pattern matching (Phase 3.5 enhanced)
        # Common patterns for different ecosystems
        if '@' in package_name and '/' in package_name:
            return 'npm'  # Scoped npm package

        # Java/Maven patterns
        if ':' in package_name:
            return 'Maven'

        if any(package_name.startswith(p) for p in ['org.', 'com.', 'io.', 'net.']):
            return 'Maven'

        # Go patterns (Phase 3.5 enhanced)
        if any(package_name.startswith(p) for p in ['github.com/', 'golang.org/', 'go.']):
            return 'Go'

        # Go web frameworks (Phase 3.5)
        go_keywords = ['gin', 'echo', 'fiber', 'gorm']
        if any(kw in package_name.lower() for kw in go_keywords):
            return 'Go'

        # Rust frameworks (Phase 3.5)
        rust_keywords = ['actix', 'tokio', 'serde']
        if any(kw in package_name.lower() for kw in rust_keywords):
            return 'crates.io'

        # System software (Phase 3.5)
        system_keywords = [
            'mysql', 'postgres', 'mongodb', 'redis', 'nginx',
            'docker', 'kubernetes', 'k8s', 'kube',
        ]
        if any(kw in package_name.lower() for kw in system_keywords):
            return 'software'

        # Language runtimes (Phase 3.5)
        if package_name.lower() in ['nodejs', 'node', 'node.js', 'node-js']:
            return 'npm'
        if package_name.lower() in ['python3', 'python', 'cpython', 'py', 'py3']:
            return 'PyPI'

        # 4. LLM-based detection (Phase 1 improvement)
        # Only use LLM if rule-based detection failed AND LLM is available
        try:
            from utils.llm_ecosystem_detector import LLMEcosystemDetector

            # Only use LLM for truly unknown packages
            llm_detector = LLMEcosystemDetector(quiet=self.quiet)

            # Try LLM detection
            ecosystem = llm_detector.detect(package_name)

            # Validate LLM response
            if ecosystem and ecosystem in ['npm', 'PyPI', 'Maven', 'Go', 'crates.io', 'RubyGems', 'Packagist', 'NuGet', 'software']:
                self._log(f"LLM detected ecosystem: {ecosystem}")
                return ecosystem
            else:
                self._log(f"LLM detection failed or returned invalid ecosystem", level='warning')
        except Exception as e:
            self._log(f"LLM ecosystem detection failed: {e}", level='warning')

        # Return None - caller should try registry query for unknown packages
        return None

    def _expand_package_name(self, package_name: str) -> list:
        """
        패키지명 확장 (Phase 3 improvement)

        Args:
            package_name: 원본 패키지명

        Returns:
            확장된 패키지명 리스트 (별칭 포함)
        """
        try:
            from utils.package_aliases import expand_package_name
            expanded = expand_package_name(package_name)
            self._log(f"Expanded '{package_name}' to {len(expanded)} variants: {expanded[:3]}...")
            return expanded
        except ImportError:
            # Fallback if package_aliases not available
            return [package_name]

    def _get_vendor_product(self, package_name: str, ecosystem: Optional[str]) -> tuple:
        """
        Get vendor and product names for CPE search (Phase 1 improvement)

        Args:
            package_name: Package name
            ecosystem: Ecosystem

        Returns:
            (vendor, product) tuple or (None, None)
        """
        # Known vendor/product mappings
        VENDOR_PRODUCT_MAP = {
            # Databases
            'redis': ('redis', 'redis'),
            'mysql': ('oracle', 'mysql'),
            'postgresql': ('postgresql', 'postgresql'),
            'mongodb': ('mongodb', 'mongodb'),

            # Web Servers
            'nginx': ('nginx', 'nginx'),
            'apache': ('apache', 'http_server'),
            'httpd': ('apache', 'http_server'),

            # Runtimes
            'node': ('nodejs', 'node.js'),
            'nodejs': ('nodejs', 'node.js'),
            'python': ('python', 'python'),
            'java': ('oracle', 'jdk'),
            'openjdk': ('oracle', 'openjdk'),

            # Containers
            'docker': ('docker', 'docker'),
            'containerd': ('containerd', 'containerd'),
            'kubernetes': ('kubernetes', 'kubernetes'),
            'kubectl': ('kubernetes', 'kubectl'),

            # ML Frameworks
            'tensorflow': ('google', 'tensorflow'),
            'tensorflow-gpu': ('google', 'tensorflow'),
            'pytorch': ('pytorch', 'pytorch'),
            'torch': ('pytorch', 'pytorch'),

            # Security Tools
            'openssl': ('openssl', 'openssl'),
            'gnutls': ('gnu', 'gnutls'),
            'curl': ('haxx', 'curl'),
            'wget': ('gnu', 'wget'),

            # System
            'linux': ('linux', 'linux_kernel'),
            'kernel': ('linux', 'linux_kernel'),

            # Languages
            'ruby': ('ruby-lang', 'ruby'),
            'php': ('php', 'php'),
            'go': ('golang', 'go'),
            'golang': ('golang', 'go'),
            'rust': ('rust', 'rust'),

            # Build Tools
            'maven': ('apache', 'maven'),
            'gradle': ('gradle', 'gradle'),
            'npm': ('npm', 'npm'),
            'yarn': ('yarnpkg', 'yarn'),
            'pip': ('python', 'pip'),

            # Frameworks
            'django': ('djangoproject', 'django'),
            'flask': ('palletsprojects', 'flask'),
            'spring': ('spring', 'spring_framework'),
            'spring-boot': ('spring', 'spring_boot'),
            'express': ('expressjs', 'express'),
            'react': ('facebook', 'react'),

            # Libraries
            'log4j': ('apache', 'log4j'),
            'log4net': ('apache', 'log4net'),
            'jackson': ('fasterxml', 'jackson'),
            'fastjson': ('alibaba', 'fastjson'),

            # Image Processing
            'imagemagick': ('imagemagick', 'imagemagick'),
            'graphicsmagick': ('graphicsmagick', 'graphicsmagick'),
            'pillow': ('python-pillow', 'pillow'),

            # Compression
            'zlib': ('zlib', 'zlib'),
            'libpng': ('libpng', 'libpng'),
            'libjpeg': ('libjpeg-turbo', 'libjpeg-turbo'),

            # Network
            'openssh': ('openbsd', 'openssh'),
            'ssh': ('openbsd', 'openssh'),
            'wget': ('gnu', 'wget'),
        }

        # Direct match
        package_lower = package_name.lower()
        if package_lower in VENDOR_PRODUCT_MAP:
            return VENDOR_PRODUCT_MAP[package_lower]

        # Partial match (for variants like 'tensorflow-gpu')
        for key, (vendor, product) in VENDOR_PRODUCT_MAP.items():
            if key in package_lower or package_lower in key:
                return (vendor, product)

        # Ecosystem-based inference
        if ecosystem == 'Maven' and ':' in package_name:
            # Maven format: groupId:artifactId
            parts = package_name.split(':')
            if len(parts) == 2:
                return (parts[0], parts[1])

        # Fallback: Use package name as product, vendor unknown
        return (None, package_name)

    def detect_ecosystem_by_query(self, package_name: str, timeout: int = 5) -> Optional[str]:
        """Try each ecosystem registry to find the package (with timeout)

        Args:
            package_name: Package name to query
            timeout: Timeout per registry query in seconds (default: 5)

        Returns:
            Ecosystem name if found, None otherwise
        """
        import requests
        from requests.exceptions import Timeout, RequestException

        ecosystems = [
            ('npm', self._get_npm_latest),
            ('PyPI', self._get_pypi_latest),
            ('Maven', self._get_maven_latest),
            ('Go', self._get_go_latest),
            ('crates.io', self._get_crates_latest),
            ('RubyGems', self._get_rubygems_latest),
            ('Packagist', self._get_packagist_latest),
        ]

        for ecosystem, get_latest_func in ecosystems:
            try:
                self._log(f"Trying {ecosystem} registry...")
                latest = get_latest_func(package_name)
                if latest:
                    self._log(f"✓ Package found in {ecosystem} registry")
                    # Auto-add to database for future fast detection
                    self._add_to_database(package_name, ecosystem)
                    return ecosystem
            except (Timeout, RequestException) as e:
                self._log(f"✗ {ecosystem} query timed out or failed", level='warning')
                continue
            except Exception as e:
                self._log(f"✗ {ecosystem} query failed: {e}", level='warning')
                continue

        return None

    def _add_to_database(self, package_name: str, ecosystem: str):
        """Add package to ecosystem database for future fast detection (optional)"""
        try:
            from utils.package_ecosystems import add_package_to_database
            add_package_to_database(package_name, ecosystem)
        except (ImportError, AttributeError):
            # Optional feature - don't fail if not available
            pass

    def _format_ecosystem_error(self, package_name: str, version: str) -> str:
        """Format clear error message when ecosystem cannot be detected"""
        error_lines = [
            f"⚠️  Package '{package_name}' not found in any ecosystem registry",
            "",
            "💡 Use --ecosystem option to specify manually:",
            f"   cve-scanner \"{package_name}\" \"{version}\" --ecosystem <ECOSYSTEM>",
            "",
            "Supported ecosystems:",
            "  • npm (Node.js)",
            "  • PyPI (Python)",
            "  • Maven (Java)",
            "  • Go (Golang)",
            "  • crates.io (Rust)",
            "  • RubyGems (Ruby)",
            "  • Packagist (PHP)"
        ]
        return '\n'.join(error_lines)

    def get_latest_version(self, package_name: str, ecosystem: str) -> Optional[str]:
        """Get latest version from package registry using LatestVersionFetcher"""
        try:
            latest_version = self.latest_version_fetcher.fetch_latest_version(package_name, ecosystem)
            if latest_version:
                self._log(f"Latest version for {package_name}: {latest_version}")
                return latest_version
        except Exception as e:
            self._log(f"Failed to get latest version for {package_name}: {e}", level='warning')

        return None

    def _get_npm_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from npm registry"""
        import requests
        url = f"https://registry.npmjs.org/{package_name}/latest"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json().get('version')
        return None

    def _get_pypi_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from PyPI"""
        import requests
        url = f"https://pypi.org/pypi/{package_name}/json"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json().get('info', {}).get('version')
        return None

    def _get_maven_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from Maven Central"""
        import requests

        # Parse groupId:artifactId
        if ':' in package_name:
            group, artifact = package_name.split(':', 1)
        else:
            group = package_name.split('.')[0] if '.' in package_name else ''
            artifact = package_name

        url = f"https://search.maven.org/solrsearch/select?q=a:{artifact}"
        if group:
            url += f"+g:{group}"

        resp = requests.get(url, timeout=30)  # Increased from 10s to 30s
        if resp.status_code == 200:
            docs = resp.json().get('response', {}).get('docs', [])
            if docs:
                return docs[0].get('latestVersion')
        return None

    def _get_go_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from Go proxy"""
        import requests
        url = f"https://proxy.golang.org/{package_name}/@latest"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json().get('Version', '').lstrip('v')
        return None

    def _get_crates_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from crates.io"""
        import requests
        url = f"https://crates.io/api/v1/crates/{package_name}"
        resp = requests.get(url, timeout=10, headers={'User-Agent': 'CVE-Scanner'})
        if resp.status_code == 200:
            return resp.json().get('crate', {}).get('newest_version')
        return None

    def _get_rubygems_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from RubyGems"""
        import requests
        url = f"https://rubygems.org/api/v1/gems/{package_name}.json"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            return resp.json().get('version')
        return None

    def _get_packagist_latest(self, package_name: str) -> Optional[str]:
        """Get latest version from Packagist"""
        import requests
        url = f"https://repo.packagist.org/p2/{package_name}.json"
        resp = requests.get(url, timeout=10)
        if resp.status_code == 200:
            packages = resp.json().get('packages', {}).get(package_name, [])
            if packages:
                return packages[0].get('version')
        return None

    def fetch_cves(
        self,
        package_name: str,
        version: str,
        ecosystem: Optional[str] = None,
        prefetched_osv_cves: Optional[List[Dict]] = None,
    ) -> List[Dict]:
        if _source_status.get() is not None:
            return self._fetch_cves(package_name, version, ecosystem, prefetched_osv_cves)
        token = _source_status.set({})
        try:
            return self._fetch_cves(package_name, version, ecosystem, prefetched_osv_cves)
        finally:
            _source_status.reset(token)

    def _fetch_cves(
        self,
        package_name: str,
        version: str,
        ecosystem: Optional[str] = None,
        prefetched_osv_cves: Optional[List[Dict]] = None,
    ) -> List[Dict]:
        """Fetch CVEs from all sources in parallel

        Phase 3 Improvements:
        - Package alias expansion for better coverage
        - OSV.dev is prioritized for better accuracy
        - NVD is used with relaxed filtering (aliases support)
        - Graceful degradation if sources fail

        Returns CVEs from successful sources even if some fail.
        """
        # Phase 3: Expand package name with aliases
        expanded_names = self._expand_package_name(package_name)

        all_cves = []
        failed_sources = []

        # Check cache first
        cache_key = f"{package_name}:{version}:{ecosystem}"
        if self.cache_enabled and cache_key in self.cache:
            cached, states = self.cache[cache_key]
            for source, status in states.items():
                record_source(source, status)
            return cached

        # 원래 패키지명을 항상 최우선으로 시도 (확장명 variant보다 먼저)
        # lodash-es 같은 alias가 먼저 매칭되면 lodash의 CVE를 놓칠 수 있음
        ordered_names = [package_name] + [n for n in expanded_names if n != package_name]

        # Try all name variants
        for name_variant in ordered_names:
            self._log(f"Trying package name variant: {name_variant}")

            # Phase 1: Specialized queries for problematic packages
            specialized_query = self._get_specialized_query(name_variant, version, ecosystem)

            if specialized_query is not None:
                # Use specialized query (TensorFlow, Redis, MySQL)
                self._log(f"Using specialized query for {name_variant}")
                all_cves = specialized_query
                break  # Found CVEs with specialized query
            else:
                # Phase 2: OSV.dev prioritized, parallel with CPE-based NVD
                osv_prefetch = prefetched_osv_cves if name_variant == package_name else None
                variant_cves = self._fetch_cves_from_sources(
                    name_variant,
                    version,
                    ecosystem,
                    prefetched_osv_cves=osv_prefetch,
                )

                if variant_cves:
                    # Tag with original package name
                    for cve in variant_cves:
                        cve['original_package_name'] = package_name
                    all_cves.extend(variant_cves)
                    break  # Found CVEs, stop trying other names

        # Merge and deduplicate
        merged_cves = self._merge_cves(all_cves)

        # Cache results
        states = _source_status.get()
        if self.cache_enabled and states and all(v == "complete" for v in states.values()):
            self.cache[cache_key] = merged_cves, states.copy()

        return merged_cves

    def _fetch_cves_from_sources(
        self,
        package_name: str,
        version: str,
        ecosystem: Optional[str] = None,
        prefetched_osv_cves: Optional[List[Dict]] = None,
    ) -> List[Dict]:
        """Fetch CVEs from all sources (extracted helper method)

        Returns raw CVEs from sources (no deduplication).
        """
        all_cves = []
        failed_sources = []

        if prefetched_osv_cves is not None:
            record_source("OSV", "complete")
            for cve in prefetched_osv_cves:
                cve_copy = cve.copy()
                cve_copy['source'] = 'OSV'
                all_cves.append(cve_copy)
            self._log(f"OSV: using {len(prefetched_osv_cves)} prefetched CVEs")

        # Phase 2: OSV.dev prioritized, parallel with CPE-based NVD
        # npm/PyPI/Go/crates.io 생태계는 OSV가 더 정확하므로 NVD는 CPE 기반으로만 제한
        is_ecosystem_osv_reliable = ecosystem in ('npm', 'PyPI', 'Go', 'crates.io') if ecosystem else False
        with ThreadPoolExecutor(max_workers=3) as executor:
                # Priority order: OSV (best version matching) → GitHub → NVD (CPE-based)
                futures = {
                    executor.submit(self.github_client.search_advisories, package_name, ecosystem): 'GitHub',
                }
                if prefetched_osv_cves is None:
                    futures[
                        executor.submit(self.osv_client.query, package_name, version, ecosystem)
                    ] = 'OSV'

                # NVD: CPE 기반 검색만 수행 (키워드 검색 금지 — false positive 과다)
                # npm/PyPI 등 OSV가 잘 커버하는 생태계는 NVD CPE 검색도 건너뜀
                if not is_ecosystem_osv_reliable:
                    vendor, product = self._get_vendor_product(package_name, ecosystem)
                    if vendor and product:
                        self._log(f"Using CPE-based NVD search: {vendor}/{product}")
                        futures[
                            executor.submit(self.nvd_client.search_by_cpe_with_version, vendor, product, version)
                        ] = 'NVD'

                for future in as_completed(futures):
                    source = futures[future]
                    try:
                        cves = future.result(timeout=60)
                        record_source(source, "complete")
                        if cves:
                            for cve in cves:
                                cve['source'] = source
                            all_cves.extend(cves)
                            self._log(f"✓ {source}: {len(cves)} CVEs found")
                    except Exception as e:
                        record_source(source, "failed")
                        failed_sources.append(source)
                        self._log(f"Failed to fetch from {source}: {e}", level='warning')

        # OSV lag 보완: OSV 결과가 없고 비-npm 생태계인 경우에만 NVD fallback
        # npm/PyPI 등 OSV가 신뢰할 수 있는 생태계는 OSV 결과를 신뢰하고 fallback 생략
        osv_count = sum(1 for c in all_cves if c.get('source') == 'OSV')
        if osv_count == 0 and 'OSV' not in failed_sources and not is_ecosystem_osv_reliable:
            self._log(f"OSV returned 0 results for {package_name}, trying NVD keyword fallback")
            try:
                nvd_fallback = self.nvd_client.search_by_keyword(package_name)
                record_source("NVD", "complete")
                if nvd_fallback:
                    # NVD 키워드 결과 필터링: description에 패키지명이 주 소프트웨어로 언급된 것만
                    filtered = self._filter_relevant_nvd_cves(nvd_fallback, package_name)
                    if filtered:
                        for cve in filtered:
                            cve['source'] = 'NVD'
                        all_cves.extend(filtered)
                        self._log(f"NVD keyword fallback: {len(filtered)}/{len(nvd_fallback)} relevant CVEs kept (filtered out {len(nvd_fallback)-len(filtered)})")
                    else:
                        self._log(f"NVD keyword fallback: 0 relevant CVEs after filtering (discarded {len(nvd_fallback)})")
            except Exception as e:
                record_source("NVD", "failed")
                self._log(f"NVD keyword fallback failed for {package_name}: {e}", level='warning')
        elif osv_count == 0 and is_ecosystem_osv_reliable:
            self._log(f"OSV returned 0 results for npm package '{package_name}@{version}' — trusting OSV accuracy, skipping NVD fallback")

        # Log partial success if any source failed
        if failed_sources and all_cves:
            self._log(
                f"Partial results: {len(all_cves)} CVEs found. "
                f"Failed sources: {', '.join(failed_sources)}",
                level='warning'
            )

        # Return raw CVEs (no deduplication or caching here)
        return all_cves

    def _get_specialized_query(self, package_name: str, version: str, ecosystem: Optional[str]) -> Optional[List[Dict]]:
        """
        Get specialized query for problematic packages

        Phase 1 improvements:
        - TensorFlow: OSV with version range matching
        - Redis: Multi-CPE pattern search
        - MySQL: Oracle CPU processing

        Args:
            package_name: Package name
            version: Version
            ecosystem: Ecosystem

        Returns:
            List of CVEs if specialized query available, None otherwise
        """
        package_lower = package_name.lower()

        queries = []
        if package_lower in {'tensorflow', 'tensorflow-gpu', 'tensorflow-cpu'}:
            queries = [
                ('OSV', self.osv_client.query_tensorflow, (version,)),
                ('GitHub', self.github_client.search_advisories, ('tensorflow', 'PyPI')),
                ('NVD', self.nvd_client.search_cves, ('tensorflow', version)),
            ]
        elif package_lower in {'pillow', 'urllib3'} and ecosystem == 'PyPI':
            queries = [
                ('OSV', self.osv_client.query, (package_name, version, ecosystem)),
                ('GitHub', self.github_client.search_advisories, (package_lower, ecosystem)),
            ]
        elif package_lower in {'redis', 'mysql'} and ecosystem == 'software':
            lookup = self.nvd_client.search_redis if package_lower == 'redis' else self.nvd_client.search_mysql
            queries = [('NVD', lookup, (version,)), ('OSV', self.osv_client.query, (package_name, version, None))]
        else:
            return None

        findings = []
        for source, query, args in queries:
            try:
                records = query(*args)
            except Exception as exc:
                record_source(source, 'failed')
                self._log(f"{source} lookup failed: {exc}", level='warning')
                continue
            record_source(source, 'complete')
            findings.extend(dict(record, source=source) for record in records)
        return self._merge_cves(findings)

    def _vulnerability_identifiers(self, cve: Dict) -> List[str]:
        """Collect CVE/GHSA/OSV aliases used to identify the same advisory."""
        identifiers = []
        for key in ('cve_id', 'ghsa_id', 'osv_id', 'id'):
            value = cve.get(key)
            if value:
                identifiers.append(str(value))

        aliases = cve.get('aliases') or []
        if isinstance(aliases, str):
            aliases = [aliases]
        for alias in aliases:
            if alias:
                identifiers.append(str(alias))

        # Preserve order while deduplicating.
        return list(dict.fromkeys(i.strip() for i in identifiers if i and i.strip()))

    def _preferred_identifier(self, identifiers: List[str]) -> Optional[str]:
        """Pick a stable canonical ID, preferring CVE over GHSA over OSV IDs."""
        for prefix in ('CVE-', 'GHSA-'):
            for identifier in identifiers:
                if identifier.startswith(prefix):
                    return identifier
        for identifier in identifiers:
            if identifier:
                return identifier
        return None

    def _condition_sort_key(self, condition: str) -> tuple:
        """Sort version range conditions into a stable lower-bound/upper-bound order."""
        if condition.startswith(('>=', '>')):
            group = 0
        elif condition.startswith(('<=', '<')):
            group = 1
        elif condition.startswith(('=', '==')):
            group = 2
        else:
            group = 3
        return (group, condition)

    def _normalize_affected_versions(self, range_str: Optional[str]) -> Optional[str]:
        """Deduplicate affected version ranges while preserving OR groups."""
        if not range_str or str(range_str) in {'N/A', 'None'}:
            return None

        range_str = str(range_str).strip()
        if range_str == '*':
            return '*'

        groups = []
        for raw_group in re.split(r'\s*\|\s*', range_str):
            raw_group = raw_group.strip()
            if not raw_group:
                continue

            conditions = []
            for raw_condition in raw_group.split(','):
                condition = ' '.join(raw_condition.strip().split())
                condition = re.sub(r'^(>=|<=|>|<|=|==)\s+', r'\1', condition)
                if condition:
                    conditions.append(condition)

            conditions = list(dict.fromkeys(conditions))

            # NOTE: `>=0` / `>=0.0.0` unbounded lower range 제거하지 않음
            # 이유: 이를 제거하면 "<4.17.11"처럼 하한이 없는 범위가 되어
            # `is_version_in_single_range`의 Major-version-jump guard가
            # 잘못 트리거됨 (lodash 1.x → 4.x 수정에서 "다른 제품"으로 오판).
            # 하한이 명시적으로 `>=0`이면 "이 제품의 모든 버전"을 의미하므로 보존해야 함.

            if conditions:
                groups.append(', '.join(sorted(conditions, key=self._condition_sort_key)))

        groups = list(dict.fromkeys(groups))
        if len(groups) > 1:
            filtered_groups = [g for g in groups if g not in {'>=0', '>=0.0.0'}]
            if filtered_groups:
                groups = filtered_groups

            lower_only_groups = {
                g for g in groups
                if re.match(r'^>=?[^,<|]+$', g)
                and any(other != g and other.startswith(f"{g},") for other in groups)
            }
            if lower_only_groups and len(lower_only_groups) < len(groups):
                groups = [g for g in groups if g not in lower_only_groups]

        return ' | '.join(groups) if groups else None

    def _merge_fixed_version(self, existing: Dict, incoming: Dict):
        """Keep the highest fixed version as the minimum safe upgrade target."""
        new_fixed = incoming.get('fixed_version')
        if not new_fixed:
            return

        existing_fixed = existing.get('fixed_version')
        if not existing_fixed:
            existing['fixed_version'] = new_fixed
            return

        try:
            if self.version_comparator.compare(new_fixed, existing_fixed) > 0:
                existing['fixed_version'] = new_fixed
        except Exception:
            # If comparison fails, keep the existing deterministic value.
            pass

    def _merge_cves(self, cves: List[Dict]) -> List[Dict]:
        """Merge advisories from different sources using CVE/GHSA/OSV aliases."""
        from utils.source_reliability import SourceReliabilityScorer
        from utils.version_range_resolver import VersionRangeConflictResolver

        merged = {}
        alias_index = {}
        resolver = VersionRangeConflictResolver()

        for cve in cves:
            identifiers = self._vulnerability_identifiers(cve)
            preferred_id = self._preferred_identifier(identifiers)
            merge_key = next((alias_index[i] for i in identifiers if i in alias_index), None)
            if not merge_key:
                merge_key = preferred_id or f"ADVISORY-{len(merged)}"

            source = cve.get('source', 'NVD')

            pub_date = None
            if 'published_date' in cve and cve.get('published_date'):
                try:
                    pub_date = datetime.fromisoformat(cve['published_date'].replace('Z', '+00:00'))
                except Exception:
                    pass

            reliability = SourceReliabilityScorer.calculate_reliability(
                source,
                ecosystem=None,
                cve_published_date=pub_date,
            )

            range_text = cve.get('affected_versions')
            if source == 'OSV' and range_text:
                range_text = re.sub(r'(?<![^,| ])>=0,\s*(?=<)', '', range_text)
            normalized_range = self._normalize_affected_versions(range_text)

            if merge_key not in merged:
                record = cve.copy()
                record['canonical_id'] = preferred_id or merge_key
                record['aliases'] = sorted(set(identifiers))
                record['sources'] = [source]
                record['reliability'] = reliability
                if normalized_range:
                    record['affected_versions'] = normalized_range
                    record['source_ranges'] = {source: normalized_range}
                merged[merge_key] = record
            else:
                existing = merged[merge_key]

                if cve.get('osv_exact_query'):
                    existing['osv_exact_query'] = cve['osv_exact_query']
                existing_ids = set(existing.get('aliases', []))
                existing_ids.update(identifiers)
                existing['aliases'] = sorted(existing_ids)
                existing['canonical_id'] = self._preferred_identifier(list(existing_ids)) or existing.get('canonical_id')

                for id_field in ('cve_id', 'ghsa_id', 'osv_id'):
                    if not existing.get(id_field) and cve.get(id_field):
                        existing[id_field] = cve.get(id_field)

                existing_cvss = existing.get('cvss_score', 0) or 0
                new_cvss = cve.get('cvss_score', 0) or 0
                if cve.get('cvss_score') is not None and (existing.get('cvss_score') is None or new_cvss > existing_cvss):
                    existing['cvss_score'] = new_cvss
                    existing['cvss_vector'] = cve.get('cvss_vector') or existing.get('cvss_vector')

                if cve.get('description') and (
                    not existing.get('description') or reliability > existing.get('reliability', 0)
                ):
                    existing['description'] = cve.get('description')

                existing['sources'] = sorted(set(existing.get('sources', []) + [source]))

                if reliability > existing.get('reliability', 0):
                    existing['reliability'] = reliability
                    existing['source'] = source

                existing_refs = set(existing.get('references', []))
                existing_refs.update(cve.get('references', []))
                existing['references'] = sorted(ref for ref in existing_refs if ref)

                self._merge_fixed_version(existing, cve)

                if normalized_range:
                    source_ranges = existing.setdefault('source_ranges', {})
                    source_ranges[source] = normalized_range
                    ranges_with_sources = [(r, s) for s, r in source_ranges.items() if r]
                    resolved_range = resolver.resolve(ranges_with_sources)
                    if resolved_range:
                        existing['affected_versions'] = self._normalize_affected_versions(resolved_range)
                    else:
                        existing['affected_versions'] = self._normalize_affected_versions(
                            ' | '.join(r for r, _ in ranges_with_sources)
                        )

            for identifier in identifiers:
                alias_index[identifier] = merge_key

        result = list(merged.values())
        result.sort(key=lambda x: (-(x.get('cvss_score', 0) or 0), -(x.get('reliability', 0))))

        return result

    def filter_by_severity(self, cves: List[Dict], severity_filter: List[str]) -> List[Dict]:
        """Select only explicitly requested severity labels."""
        if not severity_filter or "ALL" in severity_filter:
            return cves
        return [cve for cve in cves if self._finding_severity(cve) in severity_filter]

    def filter_by_version_range(self, cves: List[Dict], current_version: str, latest_version: str = None, package_name=None, ecosystem=None) -> List[Dict]:
        """Filter CVEs that affect the current version

        버전 필터링 강화:
        1. affected_versions가 없으면 제외 (데이터 없음)
        2. 와일드카드 버전(`*`) 처리: 모든 버전에 영향
        3. is_in_range로 정확한 버전 범위 체크
        4. 이미 패치된 CVE 제외 (fixed_version <= current_version)
        """
        filtered = []

        for cve in cves:
            exact = cve.get("osv_exact_query", {})
            if package_name and ecosystem and exact == {
                "package": {"name": package_name, "ecosystem": self.osv_client._normalize_ecosystem(ecosystem)},
                "version": current_version,
            }:
                filtered.append(cve)
                continue
            affected = cve.get('affected_versions') or ''  # None → '' 변환
            fixed_version = cve.get('fixed_version')

            # 1. affected_versions가 없으면 제외
            if not affected or affected in ['N/A', 'None', '']:
                # 데이터가 없는 CVE는 제외 (오탐 방지)
                continue

            # 2. 와일드카드 버전 처리: 모든 버전에 영향
            if affected == '*':
                # CVE affects all versions - include it
                filtered.append(cve)
                continue

            # 3. 정확한 버전 범위 체크 (OR range 지원)
            try:
                from utils.version_filter import is_version_in_range_enhanced
                version_matches = is_version_in_range_enhanced(current_version, affected)
            except Exception:
                version_matches = self.version_comparator.is_in_range(current_version, affected)

            if not version_matches:
                # 현재 버전이 영향 범위 밖이면 제외
                continue

            # 4. 이미 패치된 CVE 제외
            if fixed_version:
                if self.version_comparator.compare(current_version, fixed_version) >= 0:
                    # 현재 버전 >= fixed_version (이미 패치됨)
                    continue
                else:
                    # 아직 패치되지 않음
                    cve['upgrade_fixes'] = fixed_version

            # 모든 조건 통과 → 현재 버전에 영향 주는 CVE
            filtered.append(cve)

        return filtered

    def _finding_severity(self, finding):
        score = finding.get("cvss_score")
        if score is not None:
            return self._get_severity_label(score)
        label = str(finding.get("severity") or "").upper()
        return "MEDIUM" if label == "MODERATE" else label if label in self.SEVERITY_LEVELS else "UNKNOWN"

    def _get_severity_label(self, cvss_score: float) -> str:
        """Get severity label from CVSS score"""
        if cvss_score >= 9.0:
            return 'CRITICAL'
        elif cvss_score >= 7.0:
            return 'HIGH'
        elif cvss_score >= 4.0:
            return 'MEDIUM'
        elif cvss_score > 0:
            return 'LOW'
        return 'NONE'

    def _filter_relevant_nvd_cves(self, cves: List[Dict], package_name: str) -> List[Dict]:
        """NVD 키워드 검색 결과 중 실제 패키지와 관련된 CVE만 필터링

        NVD 키워드 검색은 이름이 부분 일치하는 모든 CVE를 반환하므로
        (예: "jquery" → JQueryForm.com 플러그인 CVE까지 포함)
        description을 분석하여 실제 패키지 자체의 취약점만 남긴다.

        Args:
            cves: NVD 키워드 검색 결과 CVE 목록
            package_name: 대상 패키지명 (소문자)

        Returns:
            필터링된 CVE 목록
        """
        pkg_lower = package_name.lower().strip()
        # jQuery 같은 단축명이 긴 플러그인명에 포함되는 경우 필터링
        # "jquery" → "jquery-ui", "jquery-file-upload", "jqueryform" 등 제외
        filtered = []
        for cve in cves:
            cve_obj = cve.get('cve', cve)
            descs = cve_obj.get('descriptions', [])
            desc_en = ''
            for d in descs:
                if d.get('lang') == 'en':
                    desc_en = d.get('value', '')
                    break
            if not desc_en:
                # description이 없으면 보수적으로 포함
                filtered.append(cve)
                continue

            desc_lower = desc_en.lower()

            # 제외 패턴: package_name이 다른 단어의 일부로만 매칭되는 경우
            # "jquery"가 "jquery-ui", "jquery-file-upload" 등 복합어의 일부인 경우 제외
            if len(pkg_lower) <= 6:  # 짧은 패키지명만 검사 (jquery, axios 등)
                # CPE criteria에서 패키지명이 정확히 매칭되는지 확인
                configs = cve_obj.get('configurations', [])
                exact_match = False
                for config in configs:
                    for node in config.get('nodes', []):
                        for match in node.get('cpeMatch', []):
                            criteria = match.get('criteria', '').lower()
                            parts = criteria.split(':')
                            if len(parts) >= 5:
                                cpe_product = parts[4]
                                if cpe_product == pkg_lower:
                                    exact_match = True
                                    break
                if not exact_match:
                    continue

            # Description에 패키지명이 주체로 언급되었는지 확인
            # "in jquery" / "jquery before X" / "jquery is vulnerable"
            if re.search(rf'(?i)\b{re.escape(pkg_lower)}\b', desc_en[:150]):
                filtered.append(cve)
                continue

            # CPE에 패키지명이 포함된 경우 (위에서 걸러졌지만 혹시 몰라)
            configs = cve_obj.get('configurations', [])
            has_cpe = False
            for config in configs:
                for node in config.get('nodes', []):
                    for match in node.get('cpeMatch', []):
                        if pkg_lower in match.get('criteria', '').lower():
                            has_cpe = True
                            break
            if has_cpe:
                filtered.append(cve)

        return filtered

    def _severity_rank(self, severity: str) -> int:
        """Return rank for severity threshold comparisons."""
        return {
            'NONE': 0,
            'LOW': 1,
            'MEDIUM': 2,
            'HIGH': 3,
            'CRITICAL': 4,
        }.get((severity or 'NONE').upper(), 0)

    def _load_ignore_file(self, ignore_file: str) -> set:
        """Load simple vulnerability suppressions from a line-based ignore file."""
        suppressions = set()
        with open(ignore_file, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#'):
                    continue
                # Strip inline comments: "CVE-123 # reason"
                line = line.split('#', 1)[0].strip()
                if line:
                    suppressions.add(line.lower())
        return suppressions

    def _vuln_matches_suppression(self, package_name: str, vuln: Dict, suppressions: set) -> bool:
        """Return True if a vulnerability matches global or package-scoped suppression."""
        identifiers = set(self._vulnerability_identifiers(vuln))
        if vuln.get('canonical_id'):
            identifiers.add(str(vuln['canonical_id']))

        for identifier in identifiers:
            normalized_id = identifier.lower()
            if normalized_id in suppressions:
                return True
            if f"{package_name.lower()}:{normalized_id}" in suppressions:
                return True
        return False

    def _recalculate_result_summary(self, result: Dict):
        """Recalculate counts after applying suppressions."""
        if result.get("scan_status") == "failed":
            return
        vulns = result.get('vulnerabilities', [])
        severity_summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}
        for vuln in vulns:
            cvss = vuln.get('cvss_score')
            severity = self._finding_severity(vuln)
            severity_summary[severity] = severity_summary.get(severity, 0) + 1

        result['total_cves'] = len(vulns)
        result['severity_summary'] = severity_summary
        result['upgrade_recommendation'] = self._get_upgrade_recommendation(
            vulns,
            result.get('current_version', ''),
            result.get('latest_version'), result.get('ecosystem'),
        )

    def apply_ignore_file(self, results: List[Dict], ignore_file: str) -> List[Dict]:
        """Apply line-based vulnerability suppressions to scan results."""
        suppressions = self._load_ignore_file(ignore_file)
        if not suppressions:
            return results

        for result in results:
            kept = []
            suppressed = []
            package_name = result.get('name', '')
            for vuln in result.get('vulnerabilities', []):
                if self._vuln_matches_suppression(package_name, vuln, suppressions):
                    suppressed.append(vuln)
                else:
                    kept.append(vuln)

            if suppressed:
                result['vulnerabilities'] = kept
                result['suppressed_vulnerabilities'] = suppressed
                self._recalculate_result_summary(result)

        return results

    def policy_failures(self, results: List[Dict], fail_on: Optional[str]) -> List[Dict]:
        """Return vulnerabilities that meet or exceed a fail-on severity threshold."""
        if not fail_on:
            return []
        threshold = self._severity_rank(fail_on)
        failures = []
        for result in results:
            for vuln in result.get('vulnerabilities', []):
                cvss = vuln.get('cvss_score')
                severity = self._finding_severity(vuln)
                if self._severity_rank(severity) >= threshold:
                    failures.append({
                        'package': result.get('name'),
                        'version': result.get('current_version'),
                        'vulnerability': vuln.get('canonical_id') or vuln.get('cve_id') or vuln.get('osv_id') or vuln.get('ghsa_id'),
                        'severity': severity,
                        'cvss_score': cvss,
                    })
        return failures

    def detect_software_type(self, package_name: str) -> Optional[str]:
        """
        Detect if package is independent software or library

        Args:
            package_name: Package name to check

        Returns:
            'software' if independent software, 'package' if library, None if unknown
        """
        # 1. Check independent software database
        try:
            from utils.software_database import is_independent_software
            if is_independent_software(package_name):
                return 'software'
        except ImportError:
            pass

        # 2. Common software name patterns (fallback)
        software_patterns = [
            'docker', 'kubernetes', 'nginx', 'apache', 'redis',
            'postgresql', 'mysql', 'mongodb', 'nodejs', 'python',
            'java', 'ubuntu', 'centos', 'openssl', 'git', 'curl',
            'k8s', 'postgres', 'httpd', 'tomcat', 'jenkins',
            'elasticsearch', 'kafka', 'rabbitmq', 'prometheus',
            'grafana', 'haproxy', 'envoy', 'traefik', 'istio',
            'envoy', 'coredns', 'etcd', 'consul', 'vault',
            'terraform', 'ansible', 'puppet', 'chef'
        ]

        package_lower = package_name.lower()
        if package_lower in software_patterns:
            return 'software'

        # 3. Default: library/package
        return 'package'

    def _enrich_cvss_from_nvd(self, cves: List[Dict], max_lookups: int = 20) -> List[Dict]:
        """Fetch missing CVSS scores from NVD individual CVE endpoint.

        OSV bulk-query responses often omit CVSS vectors.  For CVEs that have a
        CVE-ID but no score, we call NVD GET /cves/2.0?cveId=CVE-XXXX to fill in
        the gap.  Lookups are rate-limited and capped at max_lookups to stay fast.
        """
        import time
        enriched = 0
        for cve in cves:
            if enriched >= max_lookups:
                break
            if cve.get('cvss_score') is not None:
                continue
            cve_id = cve.get('cve_id')
            if not cve_id or not cve_id.startswith('CVE-'):
                continue
            try:
                detail = self.nvd_client.get_cve_details(cve_id)
                if detail and detail.get('cvss_score') is not None:
                    cve['cvss_score'] = detail['cvss_score']
                    cve['cvss_vector'] = detail.get('cvss_vector')
                enriched += 1
                time.sleep(self.nvd_client.min_request_interval)
            except Exception:
                pass
        return cves

    def scan_software(self, software_name: str, version: str, severity_filter: List[str] = None) -> Dict:
        """
        Scan independent software for CVEs using CPE

        Args:
            software_name: Software name (e.g., 'docker', 'nginx')
            version: Current version
            severity_filter: Severity filter list

        Returns:
            Scan result dictionary
        """
        result = {
            'name': software_name,
            'current_version': version,
            'latest_version': None,
            'ecosystem': 'software',
            'type': 'independent_software',
            'total_cves': 0,
            'severity_summary': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0},
            'vulnerabilities': [],
            'upgrade_recommendation': {},
            'errors': []
        }

        try:
            # Get software info from database
            from utils.software_database import get_software_info

            software_info = get_software_info(software_name)

            if not software_info:
                result['errors'].append(
                    f"Software '{software_name}' not found in database. "
                    f"Try using --ecosystem option for packages."
                )
                return result

            # Get vendor and product for CPE
            vendor = software_info['vendor']
            product = software_info['product']
            software_type = software_info.get('type', 'unknown')

            result['vendor'] = vendor
            result['product'] = product
            result['software_type'] = software_type

            self._log(f"Detected as independent software: {software_info.get('description', software_name)}")

            # Fetch latest version for independent software
            try:
                latest_ver = self.latest_version_fetcher.fetch_software_latest_version(software_name)
                if latest_ver:
                    result['latest_version'] = latest_ver
            except Exception as e:
                self._log(f"Failed to fetch latest version for {software_name}: {e}", level='warning')

            # Search CVEs using CPE
            # Use specialized search for software with known CPE quirks
            try:
                _sw_lower = software_name.lower()
                if _sw_lower in ('nexus', 'nexus3'):
                    cves = self.nvd_client.search_nexus(version)
                elif _sw_lower == 'redis':
                    cves = self.nvd_client.search_redis(version)
                elif _sw_lower == 'mysql':
                    cves = self.nvd_client.search_mysql(version)
                else:
                    cves = self.nvd_client.search_by_cpe_with_version(vendor, product, version)

                record_source("NVD", "complete")
            except Exception:
                record_source("NVD", "failed")
                cves = []

            # Add OSV source for completeness
            try:
                osv_cves = self.osv_client.query(software_name, version, None)
                record_source("OSV", "complete")
                if osv_cves:
                    for cve in osv_cves:
                        cve['source'] = 'OSV'
                    cves.extend(osv_cves)
            except Exception as e:
                record_source("OSV", "failed")
                self._log(f"OSV query failed for {software_name}: {e}", level='warning')

            # Add GitHub Advisory source (also covers independent software like Jenkins, GitLab, Grafana)
            try:
                github_cves = self.github_client.search_advisories(software_name, ecosystem=None)
                record_source("GitHub", "complete")
                if github_cves:
                    for cve in github_cves:
                        cve['source'] = 'GitHub'
                    cves.extend(github_cves)
            except Exception as e:
                record_source("GitHub", "failed")
                self._log(f"GitHub query failed for {software_name}: {e}", level='warning')

            # Merge and deduplicate CVEs
            merged_cves = self._merge_cves(cves)

            # 버전 필터링 추가 - 현재 버전에 실제로 영향을 미치는 CVE만 포함
            self._log(f"Total CVEs found: {len(merged_cves)}")
            filtered_cves, filtering_stats = filter_cves_by_version(merged_cves, version, product)
            self._log(f"CVEs affecting version {version}: {len(filtered_cves)}")
            if filtering_stats.get('filtering_details'):
                details = filtering_stats['filtering_details']
                self._log(f"  - Version range mismatch: {details.get('version_range_mismatch', 0)}")
                self._log(f"  - Old CVE excluded (<2020): {details.get('old_cve_excluded', 0)}")
            merged_cves = filtered_cves

            # Enrich CVEs that are missing CVSS scores via individual NVD lookups
            merged_cves = self._enrich_cvss_from_nvd(merged_cves)

            # Store filtering stats in result
            result['filtering_stats'] = filtering_stats

            # Filter by severity
            if severity_filter:
                merged_cves = self.filter_by_severity(merged_cves, severity_filter)

            # Sort by CVSS score descending
            merged_cves.sort(key=lambda x: x.get('cvss_score', 0) or 0, reverse=True)

            # Calculate severity summary
            severity_summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}
            for cve in merged_cves:
                cvss = cve.get('cvss_score')
                severity = self._finding_severity(cve)
                severity_summary[severity] = severity_summary.get(severity, 0) + 1

            # Determine upgrade recommendation
            upgrade_rec = self._get_upgrade_recommendation(merged_cves, version, None)

            result['total_cves'] = len(merged_cves)
            result['severity_summary'] = severity_summary
            result['vulnerabilities'] = merged_cves
            result['upgrade_recommendation'] = upgrade_rec

        except Exception as e:
            result['errors'].append(f"Software scan failed: {e}")
            self._log(f"Software scan failed for {software_name}: {e}", level='error')

        return result

    def scan_package(
        self,
        package_name: str,
        version: str,
        ecosystem: Optional[str] = None,
        severity_filter: List[str] = None,
        prefetched_osv_cves: Optional[List[Dict]] = None,
    ) -> Dict:
        states = {}
        token = _source_status.set(states)
        try:
            result = self._scan_package(package_name, version, ecosystem, severity_filter, prefetched_osv_cves)
        finally:
            _source_status.reset(token)
        failures = [source for source, status in states.items() if status != "complete"]
        result["source_status"] = states
        if result["errors"] or (states and all(v == "failed" for v in states.values())):
            result["scan_status"] = "failed"
            result["total_cves"] = None
            result["upgrade_recommendation"]["urgency"] = None
        elif failures:
            result["scan_status"] = "partial"
        else:
            result["scan_status"] = "complete"
        result["errors"].extend(f"{source} vulnerability lookup failed" for source in failures)
        return result

    def _scan_package(
        self,
        package_name: str,
        version: str,
        ecosystem: Optional[str] = None,
        severity_filter: List[str] = None,
        prefetched_osv_cves: Optional[List[Dict]] = None,
    ) -> Dict:
        """Scan a single package for vulnerabilities

        Uses hybrid ecosystem detection:
        1. Check if independent software (Docker, Nginx, etc.)
        2. Fast detection (database + patterns)
        3. Registry queries (if fast detection fails)
        4. Clear error message (if not found)

        Returns results even if some operations fail (graceful degradation).
        """
        result = {
            'name': package_name,
            'current_version': version,
            'latest_version': None,
            'ecosystem': ecosystem,
            'total_cves': 0,
            'severity_summary': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0},
            'vulnerabilities': [],
            'upgrade_recommendation': {},
            'errors': []
        }

        try:
            # Step 1: Check if independent software
            # Check both auto-detect and explicit software ecosystem
            if ecosystem == 'software' or (not ecosystem and self.detect_software_type(package_name) == 'software'):
                self._log(f"Detected '{package_name}' as independent software")
                return self.scan_software(package_name, version, severity_filter)

            # Step 2: Auto-detect ecosystem if not provided
            if not ecosystem:
                # 1단계: 빠른 감지 (DB + 패턴)
                ecosystem = self.detect_ecosystem(package_name, version)

                # 2단계: 순차적 레지스트리 쿼리 (빠른 감지 실패 시)
                if not ecosystem:
                    self._log(f"Package not in database, trying registries...")
                    ecosystem = self.detect_ecosystem_by_query(package_name, timeout=5)

                # 3단계: 명확한 에러 메시지 (최종 실패 시)
                if not ecosystem:
                    error_msg = self._format_ecosystem_error(package_name, version)
                    result['errors'].append(error_msg)
                    self._log(error_msg, level='error')
                    return result

                result['ecosystem'] = ecosystem

            # Get latest version
            if ecosystem:
                try:
                    latest_version = self.get_latest_version(package_name, ecosystem)
                    result['latest_version'] = latest_version
                except Exception as e:
                    result["latest_version_error"] = str(e)
                    self._log(f"Failed to get latest version for {package_name}: {e}", level='warning')

            # Fetch CVEs
            try:
                cves = self.fetch_cves(
                    package_name,
                    version,
                    ecosystem,
                    prefetched_osv_cves=prefetched_osv_cves,
                )

                # Filter by version range (항상 실행)
                cves = self.filter_by_version_range(cves, version, result.get('latest_version'), package_name, ecosystem)

                # Filter by severity
                if severity_filter:
                    cves = self.filter_by_severity(cves, severity_filter)

                # Sort by CVSS score descending
                cves.sort(key=lambda x: x.get('cvss_score', 0) or 0, reverse=True)

                # Calculate severity summary
                severity_summary = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}
                for cve in cves:
                    cvss = cve.get('cvss_score')
                    severity = self._finding_severity(cve)
                    severity_summary[severity] = severity_summary.get(severity, 0) + 1

                # Determine upgrade recommendation
                upgrade_rec = self._get_upgrade_recommendation(cves, version, result['latest_version'], ecosystem)

                result['total_cves'] = len(cves)
                result['severity_summary'] = severity_summary
                result['vulnerabilities'] = cves
                result['upgrade_recommendation'] = upgrade_rec

            except Exception as e:
                result['errors'].append(f"Failed to fetch CVEs: {e}")
                self._log(f"Failed to fetch CVEs for {package_name}: {e}", level='error')

        except Exception as e:
            result['errors'].append(f"Scan failed: {e}")
            self._log(f"Scan failed for {package_name}: {e}", level='error')

        return result

    def _get_upgrade_recommendation(self, cves: List[Dict], current_version: str,
                                     latest_version: Optional[str], ecosystem: Optional[str] = None) -> Dict:
        """Determine upgrade recommendation"""
        labels = [self._finding_severity(cve) for cve in cves]
        critical_high_cves = [label for label in labels if label in ('CRITICAL', 'HIGH')]

        candidates = {str(v["fixed_version"]) for v in cves if v.get("fixed_version")}
        if latest_version:
            candidates.add(str(latest_version))
        assessments = {}
        safe = []
        for candidate in sorted(candidates):
            groups = {"resolved": [], "remaining": [], "unknown": []}
            for vuln in cves:
                identifier = self._preferred_identifier(self._vulnerability_identifiers(vuln)) or "unknown"
                status = "unknown"
                ranges = vuln.get("affected_versions")
                if ranges:
                    try:
                        parse = SemVer if ecosystem == "npm" else Version
                        parsed = parse(candidate)
                        if ecosystem == "npm":
                            expr = ranges.replace(",", " ").replace("||", "|").replace("|", " || ")
                            affected = parsed in NpmSpec(" ".join(expr.split()))
                        else:
                            clauses = [SpecifierSet(group.strip()) for group in ranges.split("|")]
                            affected = any(clause.contains(parsed, prereleases=True) for clause in clauses)
                        if affected:
                            status = "remaining"
                        elif vuln.get("fixed_version") and parsed >= parse(str(vuln["fixed_version"])):
                            status = "resolved"
                    except ValueError:
                        pass
                groups[status].append(identifier)
            assessments[candidate] = groups
            if cves and not groups["unknown"] and not groups["remaining"]:
                safe.append((parsed, candidate))
        min_safe_version = min(safe)[1] if safe else None

        # Determine urgency
        urgency = next((label for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if label in labels),
                       "UNKNOWN" if "UNKNOWN" in labels else "LOW")

        return {
            'minimum_safe_version': min_safe_version,
            'candidate_assessments': assessments,
            'latest_version': latest_version,
            'urgency': urgency,
            'critical_high_count': len(critical_high_cves)
        }

    def _dependency_key(self, name: str, version: str, ecosystem: Optional[str]) -> tuple:
        """Build a stable key for dependency-level prefetch maps."""
        return (name, version, ecosystem or '')

    def _supports_osv_batch_prefetch(self, ecosystem: Optional[str]) -> bool:
        """Return True for ecosystems where OSV exact-version batch is enough."""
        if not ecosystem:
            return False
        normalized = self.osv_client._normalize_ecosystem(ecosystem)
        # Maven/RubyGems/Packagist/NuGet still use package-only fallback in
        # OSVClient.query(), so keep their existing single-package path.
        return normalized in {'npm', 'PyPI', 'Go', 'crates.io'}

    def _prefetch_osv_for_dependencies(
        self,
        dependencies: List[Dict],
        default_ecosystem: Optional[str],
    ) -> Dict[tuple, List[Dict]]:
        """Prefetch exact-version OSV results for dependency-file scans."""
        queries = []
        owners = []
        prefetched = {}

        for dep in dependencies:
            ecosystem = dep.get('ecosystem', default_ecosystem)
            if not self._supports_osv_batch_prefetch(ecosystem):
                continue

            name = dep['name']
            version = dep['version']
            key = self._dependency_key(name, version, ecosystem)
            prefetched.setdefault(key, [])

            osv_ecosystem = self.osv_client._normalize_ecosystem(ecosystem)
            search_names = [name]
            mapped_name = self.osv_client.PACKAGE_NAME_MAP.get(name)
            if mapped_name and mapped_name not in search_names:
                search_names.append(mapped_name)

            for search_name in search_names:
                queries.append({
                    'package': {
                        'name': search_name,
                        'ecosystem': osv_ecosystem,
                    },
                    'version': version,
                })
                owners.append(key)

        if not queries:
            return {}

        try:
            grouped_results = self.osv_client.query_batch_grouped(queries)
        except Exception as e:
            self._log(f"OSV batch prefetch failed: {e}", level='warning')
            return {}

        # Batch responses may contain only advisory IDs and modification times.
        # Re-query these packages individually to obtain aliases and version ranges.
        incomplete = {key for key, vulns in zip(owners, grouped_results)
                      if any(not v.get('affected_versions') and not v.get('aliases') for v in vulns)}
        for key in incomplete:
            del prefetched[key]
        seen_by_key = {key: set() for key in prefetched}
        for key, query, vulns in zip(owners, queries, grouped_results):
            if key in incomplete:
                continue
            bucket = prefetched.setdefault(key, [])
            seen = seen_by_key.setdefault(key, set())
            for vuln in vulns:
                identifiers = self._vulnerability_identifiers(vuln)
                vuln_key = self._preferred_identifier(identifiers) or vuln.get('osv_id') or vuln.get('id')
                if vuln_key in seen:
                    continue
                seen.add(vuln_key)
                vuln_copy = vuln.copy()
                vuln_copy['source'] = 'OSV'
                vuln_copy['osv_exact_query'] = query
                bucket.append(vuln_copy)

        self._log(f"OSV batch prefetched {sum(len(v) for v in prefetched.values())} CVEs for {len(prefetched)} packages")
        return prefetched

    def scan_file(self, file_path: str, severity_filter: List[str] = None) -> List[Dict]:
        """Scan dependency file for vulnerabilities

        Returns results for successful packages even if some fail (graceful degradation).
        """
        from parsers import get_parser

        # Detect ecosystem from filename
        filename = os.path.basename(file_path)
        ecosystem = self.ECOSYSTEM_MAP.get(filename)

        # Get appropriate parser
        parser = get_parser(filename)
        if not parser:
            raise ValueError(f"Unsupported file format: {filename}")

        # Parse dependencies
        dependencies = parser.parse(file_path)
        osv_prefetch = self._prefetch_osv_for_dependencies([d for d in dependencies if d.get("version")], ecosystem)

        results = []
        failed_packages = []

        for dep in dependencies:
            try:
                if not dep.get("version"):
                    raise ValueError(f"Installed version unresolved for {dep['name']} ({dep.get('constraint') or '*'})")
                dep_ecosystem = dep.get('ecosystem', ecosystem)
                dep_key = self._dependency_key(dep['name'], dep['version'], dep_ecosystem)
                prefetched_osv_cves = osv_prefetch.get(dep_key) if dep_key in osv_prefetch else None
                result = self.scan_package(
                    dep['name'],
                    dep['version'],
                    dep_ecosystem,
                    severity_filter,
                    prefetched_osv_cves=prefetched_osv_cves,
                )
                result['dependency_file'] = file_path
                result['constraint'] = dep.get('constraint')
                result['version_source'] = dep.get('version_source') or filename
                results.append(result)

                # Track if package had errors
                if result.get('errors'):
                    failed_packages.append(dep['name'])

            except Exception as e:
                self._log(f"Failed to scan {dep['name']}: {e}", level='warning')
                results.append({
                    'name': dep['name'],
                    'current_version': dep['version'],
                    'constraint': dep.get('constraint'),
                    'version_source': None,
                    'dependency_file': file_path,
                    'total_cves': None,
                    'scan_status': 'failed',
                    'source_status': {},
                    'upgrade_recommendation': {'urgency': None},
                    'severity_summary': {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0},
                    'vulnerabilities': [],
                    'errors': [str(e)]
                })
                failed_packages.append(dep['name'])

        # Log summary
        if failed_packages:
            self._log(
                f"Scan completed with partial results: "
                f"{len(results) - len(failed_packages)}/{len(results)} packages scanned successfully. "
                f"Failed: {', '.join(failed_packages)}",
                level='warning'
            )

        return results


def main():
    from open_cve_scanner.cli import legacy_main
    return legacy_main()


if __name__ == '__main__':
    main()
