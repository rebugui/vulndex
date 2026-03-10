#!/usr/bin/env python3
"""
Hybrid Version Matching System
3-stage fallback: Rules (90%) + Regex (8%) + ML (2%)
"""

import re
from typing import Optional, Dict
import os
import sys

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from version_compare import VersionComparator


class HybridVersionMatcher:
    """
    Hybrid version matching system
    
    Strategy:
    1. Rule-based matching (fast, 90% coverage)
    2. Regex-based matching (fast, 8% coverage)
    3. ML-based matching (slow, 2% coverage)
    """
    
    def __init__(self, use_ml: bool = True, ml_model_path: Optional[str] = None):
        """
        Initialize hybrid version matcher
        
        Args:
            use_ml: Enable ML-based matching (default: True)
            ml_model_path: Path to ML model (optional)
        """
        self.use_ml = use_ml
        self.ml_matcher = None
        self.version_comparator = VersionComparator()
        
        # Load ML matcher if enabled
        if use_ml:
            try:
                from ml_version_matcher import MLVersionMatcher
                self.ml_matcher = MLVersionMatcher(model_path=ml_model_path)
                if not self.ml_matcher.is_available():
                    print("[WARNING] ML matcher not available, using rules + regex only")
                    self.ml_matcher = None
            except Exception as e:
                print(f"[WARNING] Failed to load ML matcher: {e}")
                self.ml_matcher = None
    
    def extract_version_range(self, cve: Dict) -> Optional[str]:
        """
        Extract version range from CVE using hybrid approach
        
        Args:
            cve: CVE dictionary with 'affected_versions' and 'description' fields
            
        Returns:
            Version range string (e.g., ">=2.0.0,<2.10.0") or None
        """
        # Stage 1: Rule-based (90% coverage, 0.001s)
        range_str = cve.get('affected_versions', '')
        if range_str and range_str != 'N/A':
            return range_str
        
        # Stage 2: Regex-based (8% coverage, 0.01s)
        description = cve.get('description', '')
        if description:
            range_str = self._extract_with_regex(description)
            if range_str:
                return range_str
        
        # Stage 3: ML-based (2% coverage, 0.2s)
        if self.use_ml and self.ml_matcher and description:
            range_str = self.ml_matcher.extract_version_range(description)
            if range_str:
                return range_str
        
        return None
    
    def _extract_with_regex(self, description: str) -> Optional[str]:
        """
        Extract version range using regex patterns
        
        Args:
            description: CVE description text
            
        Returns:
            Version range string or None
        """
        # Pattern 1: "before X.Y.Z"
        match = re.search(r'before\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"<{match.group(1)}"
        
        # Pattern 2: "through X.Y.Z" (inclusive)
        match = re.search(r'through\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"<={match.group(1)}"
        
        # Pattern 3: "X.Y.Z and earlier/below/older"
        match = re.search(r'(\d+\.\d+(?:\.\d+)?)\s+and\s+(?:earlier|below|older)', description, re.IGNORECASE)
        if match:
            return f"<={match.group(1)}"

        # Pattern 3b: "below X.Y.Z"
        match = re.search(r'below\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"<{match.group(1)}"

        # Pattern 4: "X.Y.Z to A.B.C"
        match = re.search(r'(\d+\.\d+(?:\.\d+)?)\s+to\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f">={match.group(1)},<={match.group(2)}"
        
        # Pattern 5: "versions prior to X.Y.Z"
        match = re.search(r'versions?\s+prior\s+to\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"<{match.group(1)}"
        
        # Pattern 6: "versions X.Y.Z through A.B.C"
        match = re.search(r'versions?\s+(\d+\.\d+(?:\.\d+)?)\s+through\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f">={match.group(1)},<={match.group(2)}"
        
        # Pattern 7: "X.Y.Z - A.B.C" (hyphen)
        match = re.search(r'(\d+\.\d+(?:\.\d+)?)\s*-\s*(\d+\.\d+(?:\.\d+)?)', description)
        if match:
            return f">={match.group(1)},<={match.group(2)}"
        
        # Pattern 8: "affects X.Y.Z"
        match = re.search(r'affects?\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"={match.group(1)}"

        # Pattern 9: "confirmed for X.Y.Z" or "version X.Y.Z contains"
        match = re.search(r'confirmed\s+for\s+(\d+\.\d+(?:\.\d+)?)', description, re.IGNORECASE)
        if match:
            return f"={match.group(1)}"

        return None
    
    def is_affected(self, cve: Dict, current_version: str) -> bool:
        """
        Check if current version is affected by CVE using hybrid matching
        
        Args:
            cve: CVE dictionary
            current_version: Current version string
            
        Returns:
            True if affected, False otherwise
        """
        # Extract version range
        range_str = self.extract_version_range(cve)
        
        if not range_str:
            # No version info, use conservative approach
            # Check CVE year
            cve_id = cve.get('cve_id', '')
            if cve_id:
                match = re.match(r'CVE-(\d{4})-', cve_id)
                if match:
                    cve_year = int(match.group(1))
                    # Exclude old CVEs (before 2020)
                    if cve_year < 2020:
                        return False
            
            # Include by default
            return True
        
        # Major-version-jump guard:
        # If the extracted range is an upper-only bound (e.g. "<3.21.2") and the
        # current version's major is strictly less than the upper bound's major,
        # the CVE is for a different product generation – treat as NOT affected.
        if range_str and range_str.startswith('<') and not range_str.startswith('<='):
            try:
                from packaging import version as pkg_version
                upper_ver_str = range_str[1:].strip()
                upper_ver = pkg_version.parse(upper_ver_str)
                cur_ver = pkg_version.parse(current_version)
                if cur_ver.major < upper_ver.major:
                    return False
            except Exception:
                pass

        # Check if version is in range
        return self.version_comparator.is_in_range(current_version, range_str)
    
    def get_stats(self) -> Dict:
        """Get matching statistics"""
        return {
            'ml_enabled': self.use_ml,
            'ml_available': self.ml_matcher is not None,
            'strategy': 'hybrid' if self.ml_matcher else 'rules+regex'
        }


# Convenience function
def create_matcher(use_ml: bool = True) -> HybridVersionMatcher:
    """Create a hybrid version matcher"""
    return HybridVersionMatcher(use_ml=use_ml)
