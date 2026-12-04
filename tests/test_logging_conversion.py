"""Tests for logging conversion in retry_utils.

Validates that retry_utils uses Python logging module instead of print to stderr.
"""

import logging
import sys
from unittest.mock import patch, MagicMock, call
import pytest
import requests

from scripts.cve_sources.retry_utils import retry_request


class TestRetryRequestLogging:

    def test_uses_logging_not_print(self, caplog):
        """retry_request should use logging module, not print to stderr."""
        call_count = 0

        def fail_twice():
            nonlocal call_count
            call_count += 1
            if call_count <= 2:
                raise requests.exceptions.ConnectionError("conn error")
            return "ok"

        with caplog.at_level(logging.WARNING):
            result = retry_request(fail_twice, max_retries=3, base_delay=0.001)

        assert result == "ok"
        # Should have logged warnings via logging module
        assert any("failed" in record.message.lower() for record in caplog.records)

    def test_no_print_to_stderr(self, capsys):
        """retry_request should not print directly to stderr."""
        call_count = 0

        def fail_once():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise requests.exceptions.Timeout("timeout")
            return "ok"

        retry_request(fail_once, max_retries=3, base_delay=0.001)
        captured = capsys.readouterr()
        # No print output to stderr
        assert "Attempt" not in captured.err

    def test_failure_logs_error(self, caplog):
        """When all retries fail, should log at ERROR level."""
        def always_fail():
            raise requests.exceptions.ConnectionError("fail")

        with caplog.at_level(logging.ERROR):
            retry_request(always_fail, max_retries=1, base_delay=0.001)

        assert any(record.levelno >= logging.ERROR for record in caplog.records)


class TestRetryUtilsLogger:
    """Verify the module-level logger exists."""

    def test_module_has_logger(self):
        """retry_utils should define a module-level logger."""
        import cve_sources.retry_utils
        assert hasattr(cve_sources.retry_utils, 'logger')
        assert isinstance(cve_sources.retry_utils.logger, logging.Logger)
        assert cve_sources.retry_utils.logger.name.endswith('retry_utils')
