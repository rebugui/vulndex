#!/usr/bin/env python3
"""
OSV.dev (Google Open Source Vulnerability Database) API Client
"""

import requests
import sys
from typing import List, Dict, Optional

from .retry_utils import retry_request


class OSVClient:
    """Client for OSV.dev API"""
    
    BASE_URL = "https://api.osv.dev/v1"
    SOURCE_NAME = "OSV"
    
    # Ecosystem name mappings
    ECOSYSTEM_MAP = {
        'npm': 'npm',
        'pypi': 'PyPI',
        'maven': 'Maven',
        'golang': 'Go',
        'go': 'Go',
        'crates.io': 'crates.io',
        'rubygems': 'RubyGems',
        'packagist': 'Packagist',
        'nuget': 'NuGet'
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
        self.session.headers.update({
            'User-Agent': 'CVE-Scanner/1.0',
            'Content-Type': 'application/json'
        })
    
    def query(self, package_name: str, version: str, ecosystem: Optional[str] = None) -> List[Dict]:
        """
        Query OSV for vulnerabilities affecting a package version
        
        Args:
            package_name: Package name
            version: Package version
            ecosystem: Package ecosystem (npm, PyPI, Maven, etc.)
            
        Returns:
            List of vulnerability dictionaries
        """
        # Normalize ecosystem name
        osv_ecosystem = self._normalize_ecosystem(ecosystem) if ecosystem else None
        
        # Build query
        query = {
            'package': {'name': package_name},
            'version': version
        }
        
        if osv_ecosystem:
            query['package']['ecosystem'] = osv_ecosystem
        
        # Make request with retry logic
        url = f"{self.BASE_URL}/query"
        
        def _do_request():
            response = self.session.post(url, json=query, timeout=30)
            response.raise_for_status()
            return response.json()
        
        data = retry_request(
            _do_request,
            max_retries=self.max_retries,
            base_delay=1.0,
            quiet=self.quiet,
            source_name=self.SOURCE_NAME
        )
        
        if data is None:
            return []
        
        return self._parse_vulnerabilities(data.get('vulns', []))
    
    def query_batch(self, queries: List[Dict]) -> List[Dict]:
        """
        Batch query OSV for multiple packages
        
        Args:
            queries: List of query dictionaries with 'package' and 'version'
            
        Returns:
            List of vulnerability dictionaries
        """
        url = f"{self.BASE_URL}/querybatch"
        
        def _do_request():
            response = self.session.post(url, json={'queries': queries}, timeout=60)
            response.raise_for_status()
            return response.json()
        
        data = retry_request(
            _do_request,
            max_retries=self.max_retries,
            base_delay=1.0,
            quiet=self.quiet,
            source_name=self.SOURCE_NAME
        )
        
        if data is None:
            return []
        
        all_vulns = []
        for result in data.get('results', []):
            vulns = self._parse_vulnerabilities(result.get('vulns', []))
            all_vulns.extend(vulns)
        
        return all_vulns
    
    def get_vulnerability(self, vuln_id: str) -> Optional[Dict]:
        """
        Get detailed information for a specific vulnerability
        
        Args:
            vuln_id: Vulnerability ID (OSV, CVE, or GHSA)
            
        Returns:
            Vulnerability details dictionary
        """
        url = f"{self.BASE_URL}/vulns/{vuln_id}"
        
        def _do_request():
            response = self.session.get(url, timeout=30)
            response.raise_for_status()
            return response.json()
        
        data = retry_request(
            _do_request,
            max_retries=self.max_retries,
            base_delay=1.0,
            quiet=self.quiet,
            source_name=self.SOURCE_NAME
        )
        
        if data is None:
            return None
        
        return self._parse_vulnerability(data)
    
    def _normalize_ecosystem(self, ecosystem: str) -> str:
        """Normalize ecosystem name to OSV format"""
        ecosystem_lower = ecosystem.lower()
        return self.ECOSYSTEM_MAP.get(ecosystem_lower, ecosystem)
    
    def _parse_vulnerabilities(self, vulns: List[Dict]) -> List[Dict]:
        """Parse list of OSV vulnerabilities"""
        parsed = []
        
        for vuln in vulns:
            parsed_vuln = self._parse_vulnerability(vuln)
            if parsed_vuln:
                parsed.append(parsed_vuln)
        
        return parsed
    
    def _parse_vulnerability(self, vuln: Dict) -> Dict:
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
            if severity.get('type') == 'CVSS_V3':
                cvss_vector = severity.get('score')
                # Extract base score from vector
                cvss_score = self._extract_cvss_score(cvss_vector)
            elif severity.get('type') == 'CVSS_V2' and not cvss_score:
                cvss_vector = severity.get('score')
                cvss_score = self._extract_cvss_score(cvss_vector)
        
        # Get description
        summary = vuln.get('summary', '')
        details = vuln.get('details', '')
        description = summary or details
        
        # Get affected versions and fixed version
        affected_versions = []
        fixed_version = None
        
        for affected in vuln.get('affected', []):
            for version_range in affected.get('ranges', []):
                events = version_range.get('events', [])
                introduced = None
                fixed = None
                
                for event in events:
                    if 'introduced' in event:
                        introduced = event['introduced']
                    elif 'fixed' in event:
                        fixed = event['fixed']
                        if not fixed_version:
                            fixed_version = fixed
                
                if introduced and fixed:
                    affected_versions.append(f">={introduced}, <{fixed}")
                elif fixed and not introduced:
                    affected_versions.append(f"<{fixed}")
                elif introduced and not fixed:
                    affected_versions.append(f">={introduced}")
        
        # Get references
        references = []
        for ref in vuln.get('references', []):
            references.append(ref.get('url'))
        
        # Get published date
        published = vuln.get('published', '')
        modified = vuln.get('modified', '')
        
        return {
            'cve_id': cve_id,
            'osv_id': osv_id,
            'ghsa_id': ghsa_id,
            'cvss_score': cvss_score,
            'cvss_vector': cvss_vector,
            'description': description,
            'affected_versions': ', '.join(affected_versions) if affected_versions else None,
            'fixed_version': fixed_version,
            'references': references,
            'published_date': published[:10] if published else None,
            'modified_date': modified[:10] if modified else None,
            'source': 'OSV'
        }
    
    def query_tensorflow(self, version: str) -> List[Dict]:
        """
        TensorFlow 특화 쿼리 - 버전 범위 매칭 개선
        
        TensorFlow는 CVE가 버전 범위로 등록됨 (예: "2.0.0-2.10.0")
        이를 정확하게 처리하기 위한 특화 로직
        
        Args:
            version: TensorFlow 버전
            
        Returns:
            List of vulnerability dictionaries
        """
        # OSV에서 TensorFlow CVE 조회 (버전 없이 모든 CVE 가져오기)
        # /query 엔드포인트는 특정 버전에 영향을 미치는 CVE만 반환하므로,
        # 모든 CVE를 가져오려면 패키지만으로 검색해야 함
        
        # 1단계: 특정 버전으로 쿼리 (OSV가 자동으로 필터링)
        query1 = {
            'package': {
                'name': 'tensorflow',
                'ecosystem': 'PyPI'
            },
            'version': version
        }
        
        url = f"{self.BASE_URL}/query"
        
        def _do_request1():
            response = self.session.post(url, json=query1, timeout=30)
            response.raise_for_status()
            return response.json()
        
        data1 = retry_request(
            _do_request1,
            max_retries=self.max_retries,
            base_delay=1.0,
            quiet=self.quiet,
            source_name=self.SOURCE_NAME
        )
        
        cves_from_version_query = []
        if data1:
            cves_from_version_query = data1.get('vulns', [])
        
        # 2단계: 추가로 GitHub Advisory에서도 TensorFlow CVE 조회
        # (GitHub Advisory가 TensorFlow CVE를 더 잘 커버하는 경우가 많음)
        # 이 부분은 cve-scanner.py에서 GitHub 클라이언트로 처리됨
        
        # 3단계: NVD에서도 TensorFlow CVE 조회
        # 이 부분도 cve-scanner.py에서 처리됨
        
        # 버전 범위 매칭을 클라이언트 측에서 수행
        matching_vulns = []
        for vuln in cves_from_version_query:
            if self._tensorflow_version_affected(vuln, version):
                matching_vulns.append(vuln)
        
        return self._parse_vulnerabilities(matching_vulns)
    
    def _tensorflow_version_affected(self, vuln: Dict, version: str) -> bool:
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
                    if range_spec.get('type') in ['ECOSYSTEM', 'SEMVER']:
                        if self._check_version_in_range(v, range_spec.get('events', [])):
                            return True
        
        return False
    
    def _check_version_in_range(self, version, events: List[Dict]) -> bool:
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
                except:
                    pass
            elif 'fixed' in event:
                # 버전 < fixed
                try:
                    fixed_ver = pkg_version.parse(event['fixed'])
                    if version >= fixed_ver:
                        in_range = False
                except:
                    pass
            elif 'last_affected' in event:
                # 버전 <= last_affected
                try:
                    last_ver = pkg_version.parse(event['last_affected'])
                    if version > last_ver:
                        in_range = False
                except:
                    pass
        
        return in_range
    
    def _extract_cvss_score(self, cvss_vector: str) -> Optional[float]:
        """Extract CVSS base score from vector string"""
        if not cvss_vector:
            return None
        
        # CVSS vector format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
        # We need to calculate the score from the vector
        # For simplicity, we'll use a lookup table for common vectors
        # In a real implementation, you'd use the full CVSS calculator
        
        # Common CVSS v3.1 vector to score mappings
        vector_scores = {
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H': 10.0,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H': 9.8,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H': 8.8,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N': 7.5,
            'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H': 8.2,
        }
        
        return vector_scores.get(cvss_vector)
