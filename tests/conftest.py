"""Shared fixtures for CVE scanner tests."""

import os
import sys
import pytest

# Add scripts directory to path so we can import modules
PROJECT_ROOT = os.path.dirname(os.path.dirname(__file__))
SCRIPTS_DIR = os.path.join(PROJECT_ROOT, 'scripts')
UTILS_DIR = os.path.join(SCRIPTS_DIR, 'utils')
SOURCES_DIR = os.path.join(SCRIPTS_DIR, 'cve_sources')

# Only add scripts/ to path — cve_sources is a proper package with __init__.py
if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)
if UTILS_DIR not in sys.path:
    sys.path.insert(0, UTILS_DIR)

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), 'fixtures')


@pytest.fixture
def fixtures_dir():
    return FIXTURES_DIR


@pytest.fixture
def sample_cve_lodash():
    """Sample CVE data for lodash 4.17.15."""
    return [
        {
            'cve_id': 'CVE-2021-23369',
            'cvss_score': 7.5,
            'affected_versions': '<4.17.21',
            'fixed_version': '4.17.21',
            'description': 'Prototype pollution in lodash merge',
            'sources': ['OSV', 'GitHub'],
            'published_date': '2021-02-15',
        },
        {
            'cve_id': 'CVE-2020-28500',
            'cvss_score': 5.3,
            'affected_versions': '<4.17.21',
            'fixed_version': '4.17.21',
            'description': 'ReDoS vulnerability in lodash trim',
            'sources': ['NVD'],
            'published_date': '2021-02-15',
        },
    ]


@pytest.fixture
def sample_scan_results():
    """Sample scan results for report generator testing."""
    return [
        {
            'name': 'lodash',
            'current_version': '4.17.15',
            'latest_version': '4.17.21',
            'ecosystem': 'npm',
            'total_cves': 2,
            'severity_summary': {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 1, 'LOW': 0, 'NONE': 0},
            'vulnerabilities': [
                {
                    'cve_id': 'CVE-2021-23369',
                    'cvss_score': 7.5,
                    'affected_versions': '<4.17.21',
                    'fixed_version': '4.17.21',
                    'description': 'Prototype pollution in lodash merge and mergeWith',
                    'sources': ['OSV', 'GitHub'],
                    'published_date': '2021-02-15',
                },
                {
                    'cve_id': 'CVE-2020-28500',
                    'cvss_score': 5.3,
                    'affected_versions': '<4.17.21',
                    'fixed_version': '4.17.21',
                    'description': 'ReDoS vulnerability in lodash trim and trimStart',
                    'sources': ['NVD'],
                    'published_date': '2021-02-15',
                },
            ],
            'upgrade_recommendation': {
                'urgency': 'HIGH',
                'minimum_safe_version': '4.17.21',
                'latest_version': '4.17.21',
                'critical_high_count': 1,
            },
        }
    ]
