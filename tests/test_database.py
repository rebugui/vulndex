"""Offline databases: updates, failures and scans without a network (A23, A24, A26)."""

import io
import json
import os
import shutil
import sys
import zipfile

import pytest

from tests.fakes import FakeHttp, osv_record, osv_server, scanner
from vulndex import cli, database
from vulndex.database import Database, DatabaseError, Downloader, update
from vulndex.http import SourceError

NOW = 2_000_000_000.0


def archive(records):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as file:
        for record in records:
            file.writestr(f'{record["id"]}.json', json.dumps(record))
    return buffer.getvalue()


class Bucket(Downloader):
    """``records`` maps identifiers to (modification time, record)."""

    def __init__(self, records):
        self.records, self.archives, self.damage = records, 0, None

    def archive(self, ecosystem, target):
        self.archives += 1
        data = archive([r for _, r in self.records.values() if r])
        target.write(data if self.damage is None else self.damage(data))

    def changes(self, ecosystem, since):
        return [i for i, (when, _) in sorted(self.records.items(), key=lambda x: -x[1][0]) if when > since]

    def record(self, ecosystem, identifier):
        record = self.records[identifier][1]
        if record == 'broken':
            raise SourceError('OSV', 'http_500')
        return record


@pytest.fixture
def store(tmp_path):
    now = [NOW]
    result = Database(tmp_path / 'data', clock=lambda: now[0])
    result.now = now
    return result


def contents(store):
    return store.records('npm', ['demo', 'other'])


def test_incremental_update_equals_full_download(store, tmp_path):
    bucket = Bucket({'A': (1, osv_record('A')), 'B': (1, osv_record('B')), 'C': (1, osv_record('C', 'other'))})
    assert update(store, 'npm', bucket)[:3] == ('npm', 'downloaded', 3)
    assert update(store, 'npm', bucket).result == 'unchanged'
    store.now[0] += 90000
    bucket.records.update(A=(NOW + 10, osv_record('A', 'other')), B=(NOW + 10, None), D=(NOW + 20, osv_record('D')))
    bucket.records['C'] = (NOW + 5, osv_record('C', 'other', withdrawn='2050-01-01T00:00:00Z'))
    result = update(store, 'npm', bucket)
    assert (result.result, result.records, result.changed, bucket.archives) == ('updated', 3, 4, 1)
    fresh = Database(tmp_path / 'fresh', clock=store.clock)
    update(fresh, 'npm', bucket)
    assert contents(store) == contents(fresh)
    assert [r['id'] for r in contents(store)['demo']] == ['D']


@pytest.mark.parametrize(
    'damage',
    [
        lambda data: data[: len(data) // 2],
        lambda data: b'',
        lambda data: archive([]),
        lambda data: archive([{'id': ''}]),
    ],
)
def test_failed_update_keeps_the_previous_data(store, damage):
    bucket = Bucket({'A': (1, osv_record('A'))})
    update(store, 'npm', bucket)
    before = contents(store)
    bucket.damage = damage
    assert update(store, 'npm', bucket, full=True).result == 'failed'
    assert contents(store) == before
    bucket.records['A'] = (NOW + 1, 'broken')
    assert update(store, 'npm', bucket).error.startswith('http_500')
    assert contents(store) == before
    assert [p.name for p in store.directory.iterdir()] == ['npm.sqlite']


def test_size_limits(store, monkeypatch):
    monkeypatch.setattr(database, 'MAX_RECORD', 50)
    assert 'download_too_large' in update(store, 'npm', Bucket({'A': (1, osv_record('A'))})).error
    assert store.status('npm').state == 'missing'


def test_changed_identifiers_stop_at_the_last_update(monkeypatch):
    class Response:
        status_code = 200

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def iter_lines(self, decode_unicode):
            yield '2050-01-02T00:00:00.123456789Z,GHSA-2'
            yield '2050-01-01T12:00:00Z,GHSA-1'
            yield '2049-12-31T00:00:00Z,GHSA-0'
            pytest.fail('read too far')

    downloader = Downloader(FakeHttp())
    monkeypatch.setattr(downloader, '_stream', lambda *a: Response())
    assert downloader.changes('npm', database._timestamp('2050-01-01T00:00:00Z')) == ['GHSA-2', 'GHSA-1']


class TestOfflineScan:
    @pytest.fixture
    def installed(self, tmp_path, monkeypatch):
        monkeypatch.setenv('VULNDEX_DATA_DIR', str(tmp_path / 'data'))
        records = [
            osv_record('GHSA-1'),
            osv_record('GHSA-2', withdrawn='2050-01-01T00:00:00Z'),
            osv_record('GHSA-3', events=(('introduced', '5.0.0'),)),
        ]
        store = Database()
        store.replace('npm', records, store.clock())
        return store, records

    def test_same_answer_as_online_without_requests(self, installed):
        _, records = installed
        http = FakeHttp()
        http.offline = True
        offline = scanner(http, offline=True).scan_package('demo', '1.0.0', 'npm')
        online = scanner(FakeHttp(osv=osv_server({'demo': records[:2]}))).scan_package('demo', '1.0.0', 'npm')
        assert http.requests == []
        assert offline['scan_status'] == 'complete' and offline['source_status'] == {'OSV': 'complete'}
        for field in ('total_cves', 'excluded_records', 'severity_summary'):
            assert offline[field] == online[field]
        assert [v['osv_id'] for v in offline['vulnerabilities']] == ['GHSA-1']

    @pytest.mark.parametrize(
        'fixture, name',
        [
            ('go.mod', 'go.mod'),
            ('Cargo.lock', 'Cargo.lock'),
            ('composer.lock', 'composer.lock'),
            ('Gemfile.lock', 'Gemfile.lock'),
            ('test_req.txt', 'requirements.txt'),
            ('test_pkg.json', 'package.json'),
            ('test_lock.json', 'package-lock.json'),
            ('test_pipfile.lock', 'Pipfile.lock'),
        ],
    )
    def test_file_scans_send_nothing(self, installed, fixtures_dir, tmp_path, fixture, name):
        target = tmp_path / name
        shutil.copy(os.path.join(fixtures_dir, fixture), target)
        http = FakeHttp()
        http.offline = True
        results = scanner(http, offline=True).scan_file(str(target))
        assert results and http.requests == []
        assert {r['scan_status'] for r in results if r['ecosystem'] != 'npm'} <= {'failed'}

    @pytest.mark.parametrize(
        'days, max_age, status, code',
        [
            (0.5, None, 'complete', []),
            (3, None, 'complete', []),
            (6, None, 'failed', ['database_stale']),
            (6, 10, 'complete', []),
        ],
    )
    def test_age(self, installed, capsys, days, max_age, status, code):
        store, records = installed
        store.replace('npm', records, store.clock() - days * 86400)
        result = scanner(None, offline=True, quiet=False, max_database_age=max_age).scan_package('demo', '1.0.0', 'npm')
        assert (result['scan_status'], result['error_codes']) == (status, code)
        assert ('database' in capsys.readouterr().err) == (days > 1)

    @pytest.mark.parametrize(
        'name, ecosystem, code',
        [
            ('demo', 'PyPI', 'database_missing'),
            ('demo', 'NuGet', 'database_missing'),
            ('redis', None, 'offline_unsupported'),
            ('demo', None, 'ecosystem_required'),
        ],
    )
    def test_nothing_is_reported_as_safe_without_data(self, name, ecosystem, code):
        result = scanner(None, offline=True).scan_package(name, '1.0.0', ecosystem)
        assert (result['scan_status'], result['total_cves'], result['error_codes']) == ('failed', None, [code])

    def test_damaged_file(self, installed):
        store, _ = installed
        store.path('npm').write_bytes(b'not a database')
        result = scanner(None, offline=True).scan_package('demo', '1.0.0', 'npm')
        assert result['error_codes'] == ['database_damaged']


class TestCommand:
    def run(self, monkeypatch, capsys, *arguments):
        monkeypatch.setattr(sys, 'argv', ['vulndex', 'db', *arguments])
        with pytest.raises(SystemExit) as error:
            cli.main()
        captured = capsys.readouterr()
        return error.value.code, captured.out, captured.err

    def test_update_and_status(self, monkeypatch, capsys):
        bucket = Bucket({'A': (1, osv_record('A'))})
        monkeypatch.setattr('vulndex.db_command.Downloader', lambda: bucket)
        assert self.run(monkeypatch, capsys, 'status')[0] == 0
        code, out, err = self.run(monkeypatch, capsys, 'update', '-e', 'npm', '-o', 'json')
        assert code == 0 and json.loads(out)['databases'][0]['result'] == 'downloaded' and 'Updating npm' in err
        code, out, _ = self.run(monkeypatch, capsys, 'update')
        assert (code, out) == (0, 'npm: unchanged, 1 records, 0 changed\n')
        bucket.damage = lambda data: b''
        code, out, _ = self.run(monkeypatch, capsys, 'update', '-e', 'npm', '-e', 'pypi', '-o', 'json')
        assert code == 1 and [d['result'] for d in json.loads(out)['databases']] == ['unchanged', 'failed']
        code, out, _ = self.run(monkeypatch, capsys, 'status', '-o', 'json')
        states = {d['ecosystem']: d['state'] for d in json.loads(out)['databases']}
        assert code == 0 and (states['npm'], states['PyPI']) == ('current', 'missing')
        Database().path('npm').write_bytes(b'broken')
        code, out, err = self.run(monkeypatch, capsys, 'status')
        assert code == 1 and 'npm: damaged' in out and 'db update --full' in err

    @pytest.mark.parametrize('arguments', [[], ['update'], ['update', '-e', 'cobol'], ['status', '-o', 'csv']])
    def test_wrong_arguments(self, monkeypatch, capsys, arguments):
        monkeypatch.setattr('vulndex.db_command.Downloader', lambda: pytest.fail('download'))
        code, out, err = self.run(monkeypatch, capsys, *arguments)
        assert (code, out) == (2, '') and 'usage:' in err


def test_error_has_a_code(store):
    with pytest.raises(DatabaseError) as error:
        store.records('npm', ['demo'])
    assert error.value.code == 'database_missing'
