"""Tests for retry_utils module."""

import time
from unittest.mock import patch, MagicMock
import pytest
import requests

from scripts.cve_sources.retry_utils import RetryConfig, retry_with_backoff, retry_request, APIError


class TestRetryConfig:

    def test_defaults(self):
        config = RetryConfig()
        assert config.max_retries == 3
        assert config.base_delay == 1.0
        assert config.max_delay == 30.0
        assert config.exponential_base == 2.0
        assert requests.exceptions.Timeout in config.retryable_exceptions

    def test_custom_values(self):
        config = RetryConfig(max_retries=5, base_delay=0.5, max_delay=10.0)
        assert config.max_retries == 5
        assert config.base_delay == 0.5
        assert config.max_delay == 10.0


class TestRetryWithBackoff:

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_success_first_try(self, mock_sleep):
        """Function succeeds on first attempt - no retries."""
        @retry_with_backoff()
        def succeed():
            return "ok"

        assert succeed() == "ok"
        mock_sleep.assert_not_called()

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_success_after_retry(self, mock_sleep):
        """Function fails once then succeeds."""
        call_count = 0

        @retry_with_backoff(RetryConfig(max_retries=3, base_delay=0.01))
        def fail_once():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise requests.exceptions.Timeout("timeout")
            return "ok"

        result = fail_once()
        assert result == "ok"
        assert call_count == 2
        assert mock_sleep.call_count == 1

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_all_retries_exhausted(self, mock_sleep):
        """All retries fail - raises the last exception."""
        @retry_with_backoff(RetryConfig(max_retries=2, base_delay=0.01))
        def always_fail():
            raise requests.exceptions.ConnectionError("conn error")

        with pytest.raises(requests.exceptions.ConnectionError):
            always_fail()
        assert mock_sleep.call_count == 2  # 2 retries

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_non_retryable_exception_not_retried(self, mock_sleep):
        """Non-retryable exceptions propagate immediately."""
        @retry_with_backoff()
        def raise_value_error():
            raise ValueError("not retryable")

        with pytest.raises(ValueError):
            raise_value_error()
        mock_sleep.assert_not_called()

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_exponential_backoff_timing(self, mock_sleep):
        """Verify exponential backoff delay calculation."""
        delays = []
        original_sleep = time.sleep

        def capture_delay(d):
            delays.append(d)

        mock_sleep.side_effect = capture_delay

        @retry_with_backoff(RetryConfig(max_retries=3, base_delay=1.0, exponential_base=2.0))
        def always_timeout():
            raise requests.exceptions.Timeout("timeout")

        with pytest.raises(requests.exceptions.Timeout):
            always_timeout()

        # Delays: 1.0*2^0=1.0, 1.0*2^1=2.0, 1.0*2^2=4.0
        assert len(delays) == 3
        assert delays[0] == 1.0
        assert delays[1] == 2.0
        assert delays[2] == 4.0

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_max_delay_cap(self, mock_sleep):
        """Delay should not exceed max_delay."""
        delays = []
        mock_sleep.side_effect = lambda d: delays.append(d)

        config = RetryConfig(max_retries=5, base_delay=1.0, max_delay=3.0, exponential_base=2.0)

        @retry_with_backoff(config)
        def always_fail():
            raise requests.exceptions.Timeout("timeout")

        with pytest.raises(requests.exceptions.Timeout):
            always_fail()

        for delay in delays:
            assert delay <= 3.0

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_quiet_mode(self, mock_sleep):
        """Quiet mode suppresses logging but still retries."""
        call_count = 0

        @retry_with_backoff(RetryConfig(max_retries=2, base_delay=0.01), quiet=True)
        def fail_twice():
            nonlocal call_count
            call_count += 1
            if call_count <= 2:
                raise requests.exceptions.Timeout("timeout")
            return "ok"

        result = fail_twice()
        assert result == "ok"
        assert call_count == 3

    def test_preserves_function_metadata(self):
        """Decorator preserves function name and docstring."""
        @retry_with_backoff()
        def my_function():
            """My docstring."""
            pass

        assert my_function.__name__ == "my_function"
        assert my_function.__doc__ == "My docstring."


class TestRetryRequest:

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_success_immediately(self, mock_sleep):
        """Request succeeds on first call."""
        result = retry_request(lambda: 42, max_retries=3)
        assert result == 42
        mock_sleep.assert_not_called()

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_success_after_failure(self, mock_sleep):
        """Request fails once, then succeeds."""
        call_count = 0

        def flaky():
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                raise requests.exceptions.ConnectionError("conn error")
            return "data"

        result = retry_request(flaky, max_retries=3, base_delay=0.01)
        assert result == "data"
        assert call_count == 2

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_returns_none_on_exhaustion(self, mock_sleep):
        """Returns None when all retries fail."""
        def always_fail():
            raise requests.exceptions.ConnectionError("fail")

        result = retry_request(always_fail, max_retries=2, base_delay=0.01)
        assert result is None
        assert mock_sleep.call_count == 2

    @patch('scripts.cve_sources.retry_utils.time.sleep')
    def test_non_request_exception_propagates(self, mock_sleep):
        """Non-RequestException propagates immediately (not caught)."""
        def raise_other():
            raise RuntimeError("unexpected")

        with pytest.raises(RuntimeError):
            retry_request(raise_other, max_retries=2, base_delay=0.01)
        mock_sleep.assert_not_called()


class TestAPIError:

    def test_creation(self):
        err = APIError("test error", source="NVD", original_exception=ValueError("bad"))
        assert str(err) == "test error"
        assert err.source == "NVD"
        assert isinstance(err.original_exception, ValueError)

    def test_minimal(self):
        err = APIError("test error", source="OSV")
        assert err.source == "OSV"
        assert err.original_exception is None
