"""HTTP access shared by every source: retries, rate limits, size limits and a deadline."""

import json
import random
import threading
import time
from collections import deque
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Callable, NamedTuple, Optional

import requests

from .metadata import tool_version

RETRY_STATUS = {500, 502, 503, 504}
MAX_BYTES = 64 * 1024 * 1024
MAX_WAIT = 60.0


class SourceError(RuntimeError):
    """A source could not answer. ``code`` is a stable, machine-readable reason."""

    def __init__(self, source: str, code: str, message: str = ''):
        super().__init__(f'{source}: {message or code}')
        self.source = source
        self.code = code


class Reply(NamedTuple):
    data: Any
    headers: dict[str, str]
    next_url: Optional[str] = None


class RateLimiter:
    """Allows ``limit`` calls in any window of ``seconds``."""

    def __init__(self, limit: int, seconds: float, clock=time.monotonic, sleep=time.sleep):
        self.limit, self.seconds, self.clock, self.sleep = limit, seconds, clock, sleep
        self.calls = deque()
        self.lock = threading.Lock()

    def wait(self) -> None:
        with self.lock:
            now = self.clock()
            while self.calls and now - self.calls[0] >= self.seconds:
                self.calls.popleft()
            if len(self.calls) >= self.limit:
                self.sleep(max(0.0, self.calls[0] + self.seconds - now))
                self.calls.popleft()
            self.calls.append(self.clock())


class HttpClient:
    """JSON over HTTPS. Never returns an empty value for a failure: it raises SourceError."""

    def __init__(
        self,
        max_retries: int = 3,
        time_limit: Optional[float] = None,
        offline: bool = False,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.max_retries = max_retries
        self.offline = offline
        self.sleep = sleep
        self.clock = clock
        self.deadline = clock() + time_limit if time_limit else None
        self.session = requests.Session()
        self.session.mount('https://', requests.adapters.HTTPAdapter(pool_connections=10, pool_maxsize=10))
        self.session.headers['User-Agent'] = f'VulnDex/{tool_version()}'

    def get(self, source: str, url: str, **options) -> Reply:
        return self.request(source, 'GET', url, **options)

    def post(self, source: str, url: str, body: dict, **options) -> Reply:
        return self.request(source, 'POST', url, json=body, **options)

    def request(
        self,
        source: str,
        method: str,
        url: str,
        params: Optional[dict] = None,
        json: Optional[dict] = None,
        headers: Optional[dict[str, str]] = None,
        timeout: float = 30,
        limiter: Optional[RateLimiter] = None,
        binary: bool = False,
    ) -> Reply:
        if self.offline:
            raise SourceError(source, 'offline', 'network access is disabled')

        attempt = 0
        while True:
            if self.deadline is not None and self.clock() >= self.deadline:
                raise SourceError(source, 'deadline_exceeded', 'the time limit of the scan was reached')
            if limiter:
                limiter.wait()
            failure, delay = None, None
            try:
                with self.session.request(
                    method,
                    url,
                    params=params,
                    json=json,
                    headers=headers,
                    timeout=timeout,
                    stream=True,
                    # Credentials in custom headers would survive a redirect to another host.
                    allow_redirects=not headers,
                ) as response:
                    status = response.status_code
                    if status == 200:
                        return Reply(
                            self._decode(source, response, binary),
                            dict(response.headers),
                            response.links.get('next', {}).get('url'),
                        )
                    if status in RETRY_STATUS:
                        failure = SourceError(source, f'http_{status}', f'HTTP {status}')
                    elif status == 429 or (status == 403 and self._limit_reached(response.headers)):
                        failure = SourceError(source, 'rate_limited', 'rate limit reached')
                        delay = self._requested_delay(response.headers)
                    else:
                        raise SourceError(source, f'http_{status}', f'HTTP {status}')
            except requests.exceptions.RequestException as error:
                # The exception text may contain the full URL, so only its type is kept.
                failure = SourceError(source, 'connection_failed', type(error).__name__)

            if attempt >= self.max_retries or (delay is not None and delay > MAX_WAIT):
                raise failure
            if delay is None:
                delay = min(2.0**attempt, 30.0) * random.uniform(0.75, 1.25)
            if self.deadline is not None and self.clock() + delay >= self.deadline:
                raise failure
            self.sleep(delay)
            attempt += 1

    @staticmethod
    def _decode(source: str, response, binary: bool = False) -> Any:
        chunks, size = [], 0
        for chunk in response.iter_content(65536):
            size += len(chunk)
            if size > MAX_BYTES:
                raise SourceError(source, 'response_too_large', f'response exceeds {MAX_BYTES} bytes')
            chunks.append(chunk)
        if binary:
            return b''.join(chunks)
        try:
            return json.loads(b''.join(chunks))
        except (ValueError, RecursionError) as error:
            raise SourceError(source, 'schema_mismatch', 'response is not valid JSON') from error

    @staticmethod
    def _limit_reached(headers) -> bool:
        return headers.get('X-RateLimit-Remaining') == '0' or 'Retry-After' in headers

    @staticmethod
    def _requested_delay(headers) -> Optional[float]:
        """Seconds the server asked us to wait, or None when it did not say."""
        value = headers.get('Retry-After')
        now = datetime.now(timezone.utc)
        try:
            if value and value.strip().isdigit():
                return float(value)
            if value:
                return max(0.0, (parsedate_to_datetime(value) - now).total_seconds())
            if headers.get('X-RateLimit-Remaining') == '0' and headers.get('X-RateLimit-Reset'):
                return max(0.0, float(headers['X-RateLimit-Reset']) - now.timestamp())
        except (TypeError, ValueError, OverflowError):
            pass
        return None
