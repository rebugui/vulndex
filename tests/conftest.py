"""Shared fixtures for CVE scanner tests."""

import os
import socket

import pytest

FIXTURES_DIR = os.path.join(os.path.dirname(__file__), 'fixtures')


@pytest.fixture(autouse=True)
def isolated(monkeypatch, tmp_path_factory):
    """No test reaches the network, the user's cache or the user's API keys."""

    def refuse(*args, **kwargs):
        raise OSError('network access is blocked in tests')

    monkeypatch.setattr(socket.socket, 'connect', refuse)
    monkeypatch.setattr(socket, 'getaddrinfo', refuse)
    monkeypatch.setenv('VULNDEX_CACHE_DIR', str(tmp_path_factory.mktemp('cache')))
    monkeypatch.setenv('VULNDEX_DATA_DIR', str(tmp_path_factory.mktemp('data')))
    for name in ('NVD_API_KEY', 'GITHUB_TOKEN'):
        monkeypatch.delenv(name, raising=False)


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
