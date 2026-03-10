#!/usr/bin/env python3
"""
NVD (National Vulnerability Database) API Client
"""

import requests
import time
import re
import sys
from typing import List, Dict, Optional
from datetime import datetime

from .retry_utils import retry_request


class NVDClient:
    """Client for NVD API v2.0"""
    
    BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    SOURCE_NAME = "NVD"
    
    def __init__(self, api_key: Optional[str] = None, quiet: bool = False, max_retries: int = 3):
        """
        Initialize NVD client
        
        Args:
            api_key: Optional NVD API key for higher rate limits
            quiet: Suppress warning messages
            max_retries: Maximum number of retries on failure
        """
        self.api_key = api_key
        self.quiet = quiet
        self.max_retries = max_retries
        self.session = requests.Session()
        
        # Set headers
        headers = {'User-Agent': 'CVE-Scanner/1.0'}
        if api_key:
            headers['apiKey'] = api_key
        self.session.headers.update(headers)
        
        # Rate limiting
        self.last_request_time = 0
        self.min_request_interval = 6 if not api_key else 0.6  # seconds
    
    def _rate_limit(self):
        """Apply rate limiting"""
        elapsed = time.time() - self.last_request_time
        if elapsed < self.min_request_interval:
            time.sleep(self.min_request_interval - elapsed)
        self.last_request_time = time.time()
    
    def _make_request(self, params: Dict) -> Optional[Dict]:
        """Make API request with rate limiting, retry logic, and error handling"""
        
        def _do_request():
            self._rate_limit()
            response = self.session.get(self.BASE_URL, params=params, timeout=30)
            response.raise_for_status()
            return response.json()
        
        result = retry_request(
            _do_request,
            max_retries=self.max_retries,
            base_delay=1.0,
            quiet=self.quiet,
            source_name=self.SOURCE_NAME
        )
        
        return result
    
    def search_by_cpe(self, cpe_string: str) -> List[Dict]:
        """
        Search CVEs by CPE string
        
        Args:
            cpe_string: CPE 2.3 string
            
        Returns:
            List of CVE dictionaries
        """
        params = {'cpeName': cpe_string}
        data = self._make_request(params)
        
        if not data:
            return []
        
        return self._parse_response(data)
    
    def search_by_cpe_with_version(self, vendor: str, product: str, version: str = None) -> List[Dict]:
        """
        Search CVEs by CPE components (vendor, product, version)
        
        This is more flexible than search_by_cpe() as it constructs
        the CPE string internally and can search without exact version.
        
        Args:
            vendor: Vendor name (e.g., 'docker', 'nginx')
            product: Product name (e.g., 'docker', 'nginx')
            version: Version string (optional, can be None for all versions)
            
        Returns:
            List of CVE dictionaries
        """
        # Construct CPE string
        # CPE 2.3 format: cpe:2.3:a:vendor:product:version:update:edition:lang:sw_edition:target_sw:target_hw:other
        
        # URL encode special characters in vendor and product
        import urllib.parse
        
        # Escape special characters for CPE
        vendor_encoded = vendor.replace('\\', '\\\\').replace(':', '\\:').replace('/', '\\/')
        product_encoded = product.replace('\\', '\\\\').replace(':', '\\:').replace('/', '\\/')
        
        if version:
            # Escape version string
            version_encoded = version.replace('\\', '\\\\').replace(':', '\\:')
            cpe_string = f"cpe:2.3:a:{vendor_encoded}:{product_encoded}:{version_encoded}:*:*:*:*:*:*:*"
        else:
            # Search all versions
            cpe_string = f"cpe:2.3:a:{vendor_encoded}:{product_encoded}:*:*:*:*:*:*:*:*"
        
        # Try CPE search first
        params = {'cpeName': cpe_string}
        data = self._make_request(params)
        
        if data and data.get('vulnerabilities'):
            # Pass vendor/product for filtering
            return self._parse_response(data, target_vendor=vendor, target_product=product)
        
        # Fallback: Try virtualMatchString for broader search
        # This matches CPEs that contain the pattern
        params = {'virtualMatchString': f"cpe:2.3:a:{vendor_encoded}:{product_encoded}:"}
        data = self._make_request(params)
        
        if data and data.get('vulnerabilities'):
            # Pass vendor/product for filtering
            return self._parse_response(data, target_vendor=vendor, target_product=product)
        
        # Final fallback: Keyword search (still filter by vendor/product)
        cves = self.search_by_keyword(f"{vendor} {product}")
        
        # Apply vendor/product filtering to keyword search results
        if cves:
            filtered_cves = []
            for cve in cves:
                # Re-parse with vendor/product filtering
                # (This is a simplified filter - keyword search results already have affected_versions)
                if cve.get('affected_versions'):
                    filtered_cves.append(cve)
            return filtered_cves
        
        return []
    
    def search_by_keyword(self, keyword: str, results_per_page: int = 100) -> List[Dict]:
        """
        Search CVEs by keyword
        
        Args:
            keyword: Search keyword (e.g., package name)
            results_per_page: Number of results per page
            
        Returns:
            List of CVE dictionaries
        """
        params = {
            'keywordSearch': keyword,
            'resultsPerPage': results_per_page
        }
        data = self._make_request(params)
        
        if not data:
            return []
        
        return self._parse_response(data)
    
    def search_cves(self, package_name: str, version: Optional[str] = None) -> List[Dict]:
        """
        Search CVEs for a package
        
        Args:
            package_name: Package name
            version: Current version (optional)
            
        Returns:
            List of CVE dictionaries
        """
        # Try CPE search first (more accurate)
        cpe = self._construct_cpe(package_name)
        if cpe:
            cves = self.search_by_cpe(cpe)
            if cves:
                return cves
        
        # Fallback to keyword search
        return self.search_by_keyword(package_name)
    
    def _construct_cpe(self, package_name: str, version: str = None) -> Optional[str]:
        """
        Construct CPE string from package name
        
        CPE 2.3 format: cpe:2.3:a:vendor:product:version:...
        """
        # Common vendor mappings
        vendor_mappings = {
            'log4j': 'apache',
            'log4j-core': 'apache',
            'spring-framework': 'pivotal',
            'spring-boot': 'pivotal',
            'openssl': 'openssl',
            'nodejs': 'nodejs',
            'jquery': 'jquery',
            'react': 'facebook',
            'vue': 'vuejs',
            'angular': 'google',
            'django': 'djangoproject',
            'flask': 'palletsprojects',
            'numpy': 'numpy',
            'pandas': 'pandas',
            'requests': 'python-requests',
            'tensorflow': 'google',
            'tensorflow-gpu': 'google',
            'tensorflow-cpu': 'google',
            # MySQL variants
            'mysql': 'oracle',
            'mysql-connector-python': 'oracle',
            'mysql-connector': 'oracle',
            'mysqlclient': 'oracle',
            'mariadb': 'mariadb',
        }
        
        # Normalize package name
        normalized = package_name.lower().replace('-', '_').replace('.', '_')
        
        # Get vendor
        vendor = vendor_mappings.get(normalized, '*')
        if vendor == '*':
            vendor = vendor_mappings.get(package_name.lower(), '*')
        
        # If vendor is unknown (*), return None to use keyword search
        if vendor == '*':
            return None
        
        # Construct CPE
        product = package_name.lower().replace(':', '\\:')
        if version:
            return f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        else:
            return f"cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*"
    
    def _parse_response(self, data: Dict, target_vendor: str = None, target_product: str = None) -> List[Dict]:
        """Parse NVD API response into standardized format
        
        Args:
            data: NVD API response data
            target_vendor: Optional vendor to filter CPEs
            target_product: Optional product to filter CPEs
        """
        cves = []
        
        vulnerabilities = data.get('vulnerabilities', [])
        
        for vuln in vulnerabilities:
            cve_item = vuln.get('cve', {})
            cve_id = cve_item.get('id')
            
            # Get CVSS metrics
            cvss_score = None
            cvss_vector = None
            metrics = cve_item.get('metrics', {})
            
            if 'cvssMetricV31' in metrics:
                cvss_data = metrics['cvssMetricV31'][0].get('cvssData', {})
                cvss_score = cvss_data.get('baseScore')
                cvss_vector = cvss_data.get('vectorString')
            elif 'cvssMetricV30' in metrics:
                cvss_data = metrics['cvssMetricV30'][0].get('cvssData', {})
                cvss_score = cvss_data.get('baseScore')
                cvss_vector = cvss_data.get('vectorString')
            elif 'cvssMetricV2' in metrics:
                cvss_data = metrics['cvssMetricV2'][0].get('cvssData', {})
                cvss_score = cvss_data.get('baseScore')
                cvss_vector = cvss_data.get('vectorString')
            
            # Get description
            descriptions = cve_item.get('descriptions', [])
            description = ''
            for desc in descriptions:
                if desc.get('lang') == 'en':
                    description = desc.get('value', '')
                    break
            
            # Get affected versions from configurations
            affected_versions, fixed_version = self._parse_configurations(
                cve_item.get('configurations', []),
                target_vendor=target_vendor,
                target_product=target_product
            )
            
            # Skip CVE if no matching CPEs found (when filtering is active)
            if target_vendor and target_product and not affected_versions:
                continue
            
            # Get references
            references = []
            for ref in cve_item.get('references', []):
                references.append(ref.get('url'))
            
            # Get published date
            published = cve_item.get('published', '')
            
            cves.append({
                'cve_id': cve_id,
                'cvss_score': cvss_score,
                'cvss_vector': cvss_vector,
                'description': description,
                'affected_versions': affected_versions,
                'fixed_version': fixed_version,
                'references': references,
                'published_date': published[:10] if published else None,
                'source': 'NVD'
            })
        
        return cves
    
    def _parse_configurations(self, configurations: List[Dict], target_vendor: str = None, target_product: str = None) -> tuple:
        """
        Parse CPE configurations to extract version ranges
        
        Enhanced to extract versions from CPE 2.3 strings when version range fields are absent.
        
        CPE 2.3 format: cpe:2.3:<part>:<vendor>:<product>:<version>:<update>:...
        - part: a (application), o (OS), h (hardware)
        - vendor: vendor name
        - product: product name
        - version: specific version or * (any) or - (NA)
        
        Args:
            configurations: NVD configurations data
            target_vendor: Optional vendor to filter (e.g., 'docker')
            target_product: Optional product to filter (e.g., 'docker')
        
        Returns:
            Tuple of (affected_versions_string, fixed_version)
        """
        affected = []
        fixed_version = None
        
        # Normalize target vendor/product for comparison
        target_vendor_norm = target_vendor.lower().replace('_', '-') if target_vendor else None
        target_product_norm = target_product.lower().replace('_', '-') if target_product else None
        
        for config in configurations:
            for node in config.get('nodes', []):
                for cpe_match in node.get('cpeMatch', []):
                    if not cpe_match.get('vulnerable', True):
                        continue
                    
                    criteria = cpe_match.get('criteria', '')
                    
                    # Extract vendor/product from CPE string for filtering
                    cpe_vendor = None
                    cpe_product = None
                    cpe_version = None
                    
                    if criteria.startswith('cpe:2.3:'):
                        parts = criteria.split(':')
                        if len(parts) >= 6:
                            cpe_vendor = parts[3].lower().replace('_', '-')
                            cpe_product = parts[4].lower().replace('_', '-')
                            cpe_version = parts[5]
                    
                    # Filter by target vendor/product if specified
                    if target_vendor_norm and target_product_norm:
                        # Both vendor AND product must match
                        if cpe_vendor and cpe_product:
                            vendor_match = (cpe_vendor == target_vendor_norm or 
                                          target_vendor_norm in cpe_vendor or 
                                          cpe_vendor in target_vendor_norm)
                            product_match = (cpe_product == target_product_norm or 
                                           target_product_norm in cpe_product or 
                                           cpe_product in target_product_norm)
                            
                            if not (vendor_match and product_match):
                                # Skip this CPE - doesn't match target
                                continue
                    
                    # 1. First check version range fields (preferred)
                    version_start = cpe_match.get('versionStartIncluding')
                    version_end = cpe_match.get('versionEndExcluding')
                    version_end_incl = cpe_match.get('versionEndIncluding')
                    version_start_excl = cpe_match.get('versionStartExcluding')
                    
                    # Build version range string from range fields
                    if version_start and version_end:
                        affected.append(f">={version_start}, <{version_end}")
                        if not fixed_version:
                            fixed_version = version_end
                    elif version_start and version_end_incl:
                        affected.append(f">={version_start}, <={version_end_incl}")
                    elif version_start_excl and version_end:
                        affected.append(f">{version_start_excl}, <{version_end}")
                        if not fixed_version:
                            fixed_version = version_end
                    elif version_start_excl and version_end_incl:
                        affected.append(f">{version_start_excl}, <={version_end_incl}")
                    elif version_end:
                        affected.append(f"<{version_end}")
                        if not fixed_version:
                            fixed_version = version_end
                    elif version_end_incl:
                        affected.append(f"<={version_end_incl}")
                    elif version_start:
                        affected.append(f">={version_start}")
                    elif version_start_excl:
                        affected.append(f">{version_start_excl}")
                    elif cpe_version and cpe_version not in ['*', '-', '']:
                        # 2. Fallback: Use version from CPE string
                        affected.append(f"={cpe_version}")
        
        return ', '.join(affected) if affected else None, fixed_version
    
    def get_cve_details(self, cve_id: str) -> Optional[Dict]:
        """
        Get detailed information for a specific CVE
        
        Args:
            cve_id: CVE identifier (e.g., CVE-2021-44228)
            
        Returns:
            CVE details dictionary
        """
        params = {'cveId': cve_id}
        data = self._make_request(params)
        
        if not data or not data.get('vulnerabilities'):
            return None
        
        cves = self._parse_response(data)
        return cves[0] if cves else None
    
    def search_redis(self, version: str) -> List[Dict]:
        """
        Redis 특화 쿼리 - 여러 CPE 패턴 시도
        
        NVD에서 Redis CVE가 여러 벤더명으로 등록됨:
        - redis:redis
        - redislabs:redis
        - redis:redis-server
        
        Args:
            version: Redis 버전
            
        Returns:
            List of CVE dictionaries
        """
        all_cves = []
        
        # 1. 정확한 버전으로 여러 CPE 패턴 시도
        redis_cpes = [
            f'cpe:2.3:a:redis:redis:{version}:*:*:*:*:*:*:*',
            f'cpe:2.3:a:redislabs:redis:{version}:*:*:*:*:*:*:*',
            f'cpe:2.3:a:redis:redis-server:{version}:*:*:*:*:*:*:*',
        ]
        
        for cpe in redis_cpes:
            try:
                cves = self.search_by_cpe(cpe)
                all_cves.extend(cves)
            except Exception:
                continue
        
        # 2. virtualMatchString으로 광범위 검색
        try:
            params = {'virtualMatchString': 'cpe:2.3:a:redis:redis:'}
            data = self._make_request(params)
            
            if data and data.get('vulnerabilities'):
                virtual_cves = self._parse_response(data)
                all_cves.extend(virtual_cves)
        except Exception:
            pass
        
        # 3. 키워드 검색 (fallback)
        try:
            keyword_cves = self.search_by_keyword('redis server')
            all_cves.extend(keyword_cves)
        except Exception:
            pass
        
        # 중복 제거
        seen = set()
        unique_cves = []
        for cve in all_cves:
            cve_id = cve.get('cve_id')
            if cve_id and cve_id not in seen:
                seen.add(cve_id)
                unique_cves.append(cve)
        
        return unique_cves
    
    def search_mysql(self, version: str) -> List[Dict]:
        """
        MySQL 특화 쿼리 - Oracle CPU (Critical Patch Update) 고려
        
        MySQL은 Oracle CPU로 다수 CVE 발표
        예: MySQL 8.0.30 → 8.0.0 ~ 8.0.30 범위 검색
        
        Args:
            version: MySQL 버전 (예: "8.0.30")
            
        Returns:
            List of CVE dictionaries
        """
        # 메이저 버전 추출 (예: "8.0")
        version_parts = version.split('.')
        if len(version_parts) >= 2:
            major_version = f"{version_parts[0]}.{version_parts[1]}"
        else:
            major_version = version
        
        # Oracle MySQL CPE 패턴으로 검색
        # 예: cpe:2.3:a:oracle:mysql:8.0.*:*
        cpe_pattern = f"cpe:2.3:a:oracle:mysql:{major_version}.*:*:*:*:*:*:*:*"
        
        all_cves = []
        
        # 1. 메이저 버전의 모든 CVE 조회
        try:
            params = {'virtualMatchString': cpe_pattern}
            data = self._make_request(params)
            
            if data and data.get('vulnerabilities'):
                all_cves = self._parse_response(data)
        except Exception:
            pass
        
        # 2. 정확한 버전으로도 검색
        try:
            exact_cpe = f"cpe:2.3:a:oracle:mysql:{version}:*:*:*:*:*:*:*"
            exact_cves = self.search_by_cpe(exact_cpe)
            all_cves.extend(exact_cves)
        except Exception:
            pass
        
        # 중복 제거
        seen = set()
        unique_cves = []
        for cve in all_cves:
            cve_id = cve.get('cve_id')
            if cve_id and cve_id not in seen:
                seen.add(cve_id)
                unique_cves.append(cve)
        
        return unique_cves
