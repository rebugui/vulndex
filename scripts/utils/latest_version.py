#!/usr/bin/env python3
"""
Latest Version Fetcher - Fetch latest version from package registries
"""

import requests
import re
from typing import Optional, Dict
import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from cve_sources.retry_utils import retry_request


class LatestVersionFetcher:
    """Fetch latest version from various package registries"""
    
    def __init__(self, quiet: bool = False, max_retries: int = 3):
        self.quiet = quiet
        self.max_retries = max_retries
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'CVE-Scanner/1.0'
        })
    
    def _log(self, message: str):
        """Log message if not quiet"""
        if not self.quiet:
            print(f"[INFO] {message}", file=__import__('sys').stderr)
    
    def fetch_latest_version(self, package_name: str, ecosystem: str) -> Optional[str]:
        """Fetch latest version from appropriate registry
        
        Args:
            package_name: Package name
            ecosystem: Package ecosystem (PyPI, npm, Maven, Go, etc.)
            
        Returns:
            Latest version string or None if not found
        """
        fetchers = {
            'PyPI': self._fetch_pypi,
            'npm': self._fetch_npm,
            'Maven': self._fetch_maven,
            'Go': self._fetch_go,
            'crates.io': self._fetch_crates,
            'Packagist': self._fetch_packagist,
            'RubyGems': self._fetch_rubygems,
            'software': self._fetch_github_release,
        }
        
        fetcher = fetchers.get(ecosystem)
        if fetcher:
            try:
                return fetcher(package_name)
            except Exception as e:
                if not self.quiet:
                    self._log(f"Failed to fetch latest version for {package_name}: {e}")
                return None
        
        return None
    
    def _fetch_pypi(self, package_name: str) -> Optional[str]:
        """Fetch latest version from PyPI"""
        url = f"https://pypi.org/pypi/{package_name}/json"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            return data.get('info', {}).get('version')
        
        return None
    
    def _fetch_npm(self, package_name: str) -> Optional[str]:
        """Fetch latest version from npm registry"""
        url = f"https://registry.npmjs.org/{package_name}/latest"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            return data.get('version')
        
        return None
    
    def _fetch_maven(self, package_name: str) -> Optional[str]:
        """Fetch latest version from Maven Central"""
        # Maven uses groupId:artifactId format
        if ':' in package_name:
            group_id, artifact_id = package_name.split(':', 1)
        else:
            # Try common pattern
            group_id = f"org.{package_name.lower()}"
            artifact_id = package_name.lower()
        
        # Maven Central Search API
        url = f"https://search.maven.org/solrsearch/select"
        params = {
            'q': f'g:"{group_id}" AND a:"{artifact_id}"',
            'rows': 1,
            'wt': 'json',
            'core': 'gav'
        }
        
        response = retry_request(
            lambda: self.session.get(url, params=params, timeout=30),  # Increased for Maven
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            docs = data.get('response', {}).get('docs', [])
            if docs:
                return docs[0].get('v')
        
        return None
    
    def _fetch_go(self, package_name: str) -> Optional[str]:
        """Fetch latest version from Go proxy"""
        # Go uses module paths like github.com/user/repo
        url = f"https://proxy.golang.org/{package_name}/@latest"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            return data.get('Version')
        
        return None
    
    def _fetch_crates(self, package_name: str) -> Optional[str]:
        """Fetch latest version from crates.io (Rust)"""
        url = f"https://crates.io/api/v1/crates/{package_name}"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            return data.get('crate', {}).get('newest_version')
        
        return None
    
    def _fetch_packagist(self, package_name: str) -> Optional[str]:
        """Fetch latest version from Packagist (PHP)"""
        url = f"https://repo.packagist.org/p/{package_name}.json"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            packages = data.get('packages', {})
            if packages:
                # Get first package (there should be only one)
                for pkg_data in packages.values():
                    if pkg_data:
                        # Get latest version
                        versions = list(pkg_data.keys())
                        # Filter out dev versions
                        stable_versions = [v for v in versions if not v.startswith('dev-')]
                        if stable_versions:
                            # Sort by version number (simplified)
                            return stable_versions[-1].lstrip('v')
        
        return None
    
    def _fetch_rubygems(self, package_name: str) -> Optional[str]:
        """Fetch latest version from RubyGems"""
        url = f"https://rubygems.org/api/v1/gems/{package_name}.json"
        
        response = retry_request(
            lambda: self.session.get(url, timeout=10),
            max_retries=self.max_retries
        )
        
        if response and response.status_code == 200:
            data = response.json()
            return data.get('version')
        
        return None
    
    def _fetch_github_release(self, package_name: str) -> Optional[str]:
        """Fetch latest release from GitHub"""
        # For independent software, try GitHub releases
        # Assume package_name might be a GitHub repo
        
        # Try common GitHub repo patterns
        possible_repos = [
            package_name,
            f"{package_name}/{package_name}",
            f"{package_name.lower()}/{package_name.lower()}",
        ]
        
        for repo in possible_repos:
            # Check if it looks like a GitHub repo
            if '/' in repo:
                url = f"https://api.github.com/repos/{repo}/releases/latest"
                
                response = retry_request(
                    lambda: self.session.get(url, timeout=10),
                    max_retries=self.max_retries
                )
                
                if response and response.status_code == 200:
                    data = response.json()
                    tag = data.get('tag_name', '')
                    # Remove 'v' prefix if present
                    if tag.startswith('v'):
                        tag = tag[1:]
                    return tag
        
        return None
