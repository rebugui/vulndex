"""HTTP failures, retries and limits (A17), the disk cache (A21) and CVSS scores."""

import json
import os
import stat

import pytest
import requests

from vulndex import cvss
from vulndex.cache import DiskCache
from vulndex.http import HttpClient, RateLimiter, SourceError


class Response:
    def __init__(self, status=200, body=b'{}', headers=None):
        self.status_code, self.body, self.headers, self.links = status, body, headers or {}, {}

    def iter_content(self, size):
        yield self.body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def client(monkeypatch, *answers, **options):
    waits = []
    http = HttpClient(sleep=waits.append, **{'max_retries': 3, **options})
    calls = []

    def request(method, url, **kwargs):
        calls.append(kwargs)
        answer = answers[min(len(calls), len(answers)) - 1]
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(http.session, 'request', request)
    return http, calls, waits


@pytest.mark.parametrize(
    'answer, code, calls',
    [
        (Response(500), 'http_500', 4),
        (Response(404), 'http_404', 1),
        (Response(401), 'http_401', 1),
        (Response(200, b'<html>'), 'schema_mismatch', 1),
        (requests.ConnectionError('https://x?key=1'), 'connection_failed', 4),
        (Response(429, headers={'Retry-After': '99999'}), 'rate_limited', 1),
    ],
)
def test_failures(monkeypatch, answer, code, calls):
    http, made, _ = client(monkeypatch, answer)
    with pytest.raises(SourceError) as error:
        http.get('X', 'https://example.invalid')
    assert (error.value.code, len(made)) == (code, calls)
    assert 'key=1' not in str(error.value)


def test_retry_after_is_respected(monkeypatch):
    http, _, waits = client(monkeypatch, Response(429, headers={'Retry-After': '7'}), Response(503), Response())
    assert http.get('X', 'https://example.invalid').data == {}
    assert waits[0] == 7.0 and 0.5 < waits[1] < 5


def test_credentials_are_never_redirected(monkeypatch):
    http, calls, _ = client(monkeypatch, Response())
    http.get('X', 'https://example.invalid', headers={'Authorization': 'secret'})
    http.get('X', 'https://example.invalid')
    assert [c['allow_redirects'] for c in calls] == [False, True]


def test_time_limit_offline_and_size(monkeypatch):
    now = [0.0]
    http, calls, _ = client(monkeypatch, Response(500), time_limit=1, clock=lambda: now[0])
    now[0] = 2.0
    with pytest.raises(SourceError, match='time limit'):
        http.get('X', 'https://example.invalid')
    http, calls2, _ = client(monkeypatch, Response(), offline=True)
    with pytest.raises(SourceError):
        http.get('X', 'https://example.invalid')
    assert calls == calls2 == []
    monkeypatch.setattr('vulndex.http.MAX_BYTES', 10)
    http, _, _ = client(monkeypatch, Response(200, b'"' + b'x' * 20 + b'"'))
    with pytest.raises(SourceError) as error:
        http.get('X', 'https://example.invalid')
    assert error.value.code == 'response_too_large'


def test_rate_limiter_counts_a_sliding_window():
    now, waits = [0.0], []

    def sleep(seconds):
        waits.append(seconds)
        now[0] += seconds

    limiter = RateLimiter(5, 30.0, sleep=sleep, clock=lambda: now[0])
    for _ in range(6):
        limiter.wait()
    assert sum(waits) == pytest.approx(30, abs=1)


class TestCache:
    def test_expiry_permissions_and_original_time(self, tmp_path):
        now = [1000.0]
        cache = DiskCache(tmp_path, clock=lambda: now[0])
        cache.put(['a'], {'x': 1}, '2050-01-01T00:00:00Z')
        assert cache.get(['a'], 60) == ({'x': 1}, '2050-01-01T00:00:00Z')
        now[0] += 61
        assert cache.get(['a'], 60) is None and cache.get(['a'], None)
        assert cache.get(['b'], 60) is None
        [path] = tmp_path.rglob('*.json')
        if os.name == 'posix':
            assert stat.S_IMODE(path.stat().st_mode) == 0o600

    @pytest.mark.parametrize('content', ['', '{', '[]', '{"key": "other"}', 'null'])
    def test_damaged_entries_are_missing(self, tmp_path, content):
        cache = DiskCache(tmp_path)
        cache.put(['a'], 1)
        [path] = tmp_path.rglob('*.json')
        path.write_text(content)
        assert cache.get(['a'], None) is None

    def test_unwritable_directory_does_not_fail(self, tmp_path):
        (tmp_path / 'file').write_text('')
        cache = DiskCache(tmp_path / 'file')
        cache.put(['a'], json.loads('1'))
        assert cache.get(['a'], None) is None


@pytest.mark.parametrize(
    'vector, score, label',
    [
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H', 10.0, 'CRITICAL'),
        ('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', 9.8, 'CRITICAL'),
        ('CVSS:3.0/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N', 6.1, 'MEDIUM'),
        ('CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N', 0.0, 'NONE'),
        ('AV:N/AC:L/Au:N/C:P/I:P/A:P', 7.5, 'HIGH'),
        ('CVSS:3.1/AV:N', None, 'UNKNOWN'),
        ('nonsense', None, 'UNKNOWN'),
    ],
)
def test_scores(vector, score, label):
    assert cvss.score(vector) == score and cvss.label(score) == label
