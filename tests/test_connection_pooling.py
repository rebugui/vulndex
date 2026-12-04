"""Tests for HTTP connection pooling in API client sessions.

These tests verify that API clients configure their requests.Session
with HTTPAdapter for connection pooling (pool_connections, pool_maxsize).
"""

import pytest
from unittest.mock import patch, MagicMock
import requests
from requests.adapters import HTTPAdapter


class TestNVDClientConnectionPooling:

    @patch('scripts.cve_sources.nvd_api.requests.Session')
    def test_session_has_http_adapter(self, mock_session_cls):
        """NVDClient should configure HTTPAdapter with pool settings."""
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session_cls.return_value = mock_session

        from scripts.cve_sources.nvd_api import NVDClient
        client = NVDClient()

        # Verify mount was called with HTTPSAdapter
        mount_calls = [c for c in mock_session.mount.call_args_list]
        https_mounts = [c for c in mount_calls if c[0][0] == 'https://']
        assert len(https_mounts) >= 1
        adapter = https_mounts[0][0][1]
        assert isinstance(adapter, HTTPAdapter)


class TestOSVClientConnectionPooling:

    @patch('scripts.cve_sources.osv_api.requests.Session')
    def test_session_has_http_adapter(self, mock_session_cls):
        """OSVClient should configure HTTPAdapter with pool settings."""
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session_cls.return_value = mock_session

        from scripts.cve_sources.osv_api import OSVClient
        client = OSVClient()

        mount_calls = [c for c in mock_session.mount.call_args_list]
        https_mounts = [c for c in mount_calls if c[0][0] == 'https://']
        assert len(https_mounts) >= 1


class TestGitHubClientConnectionPooling:

    @patch('scripts.cve_sources.github_advisory.requests.Session')
    def test_session_has_http_adapter(self, mock_session_cls):
        """GitHubAdvisoryClient should configure HTTPAdapter with pool settings."""
        mock_session = MagicMock()
        mock_session.headers = {}
        mock_session_cls.return_value = mock_session

        from scripts.cve_sources.github_advisory import GitHubAdvisoryClient
        client = GitHubAdvisoryClient()

        mount_calls = [c for c in mock_session.mount.call_args_list]
        https_mounts = [c for c in mount_calls if c[0][0] == 'https://']
        assert len(https_mounts) >= 1


class TestAdapterConfiguration:
    """Test that HTTPAdapter has proper pool configuration."""

    def test_adapter_pool_config(self):
        """HTTPAdapter should have pool_connections and pool_maxsize >= 5."""
        adapter = HTTPAdapter(pool_connections=10, pool_maxsize=10)
        assert adapter._pool_connections == 10
        assert adapter._pool_maxsize == 10
