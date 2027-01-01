"""Local copies of the OSV data of whole ecosystems, for scans without network access.

One SQLite file per ecosystem. A new file is built next to the old one and replaces it only
after it passed a check, so an interrupted update leaves the previous data in use.
"""

import csv
import io
import json
import math
import os
import sqlite3
import tempfile
import time
import zipfile
import zlib
from collections.abc import Iterable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, NamedTuple, Optional
from urllib.parse import quote

import requests

from .cache import DAY, default_directory
from .evaluate import evaluate_osv, normalise_name, same_name
from .http import HttpClient, SourceError
from .metadata import tool_version
from .model import COMPLETE, FAILED, NOT_AFFECTED, REQUIRED, Advisory, Component, ExcludedRecord, SourceResult, utc_now
from .sources import osv

BASE_URL = 'https://osv-vulnerabilities.storage.googleapis.com'
# Only ecosystems whose version order was compared with the original implementation.
ECOSYSTEMS = ('npm', 'PyPI', 'Go', 'crates.io', 'Maven', 'RubyGems', 'Packagist', 'NuGet')
SCHEMA = 1
WARN_AFTER = 1.0  # days
MAX_AGE = 5.0
MAX_ARCHIVE = 2 * 1024**3
MAX_RECORD = 32 * 1024**2
MAX_TOTAL = 16 * 1024**3
MAX_CHANGES = 1000  # above this, one archive is faster than single records
OVERLAP = 3600.0


class DatabaseError(Exception):
    """Message for people. ``code`` is stable."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Status(NamedTuple):
    ecosystem: str
    state: str  # 'missing' | 'current' | 'old' | 'stale' | 'damaged'
    checked_at: Optional[str] = None
    records: Optional[int] = None
    size: Optional[int] = None


class Update(NamedTuple):
    ecosystem: str
    result: str  # 'downloaded' | 'updated' | 'unchanged' | 'failed'
    records: Optional[int] = None
    changed: int = 0
    error: Optional[str] = None


def _timestamp(text: str) -> float:
    text = text.strip().replace('Z', '+00:00')
    if '.' in text:  # Python 3.9 reads three or six decimals only
        head, _, tail = text.partition('.')
        digits = len(tail) - len(tail.lstrip('0123456789'))
        text = f'{head}.{tail[:digits][:6]:0<6}{tail[digits:]}'
    moment = datetime.fromisoformat(text)
    return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).timestamp()


def _names(record: dict, ecosystem: str) -> list[str]:
    packages = [(a.get('package') or {}) for a in record.get('affected') or []]
    return sorted(
        {normalise_name(ecosystem, p['name']) for p in packages if p.get('ecosystem') == ecosystem and p.get('name')}
    )


class Database:
    def __init__(self, directory: Optional[Path] = None, clock: Callable[[], float] = time.time):
        self.directory = Path(directory or default_directory('data')) / f'osv-v{SCHEMA}'
        self.clock = clock

    def path(self, ecosystem: str) -> Path:
        return self.directory / f'{ecosystem}.sqlite'

    def _open(self, ecosystem: str) -> sqlite3.Connection:
        path = self.path(ecosystem)
        if not path.is_file():
            raise DatabaseError(
                'database_missing', f'No database for {ecosystem}. Run: vulndex db update --ecosystem {ecosystem}'
            )
        return sqlite3.connect(f'{path.resolve().as_uri()}?mode=ro', uri=True)

    @staticmethod
    def _damaged(ecosystem: str) -> DatabaseError:
        return DatabaseError(
            'database_damaged',
            f'The database for {ecosystem} is damaged. Run: vulndex db update --full --ecosystem {ecosystem}',
        )

    def _meta(self, connection: sqlite3.Connection, ecosystem: str) -> dict[str, str]:
        meta = dict(connection.execute('SELECT key, value FROM meta'))
        try:
            readable = math.isfinite(datetime.fromtimestamp(float(meta['checked']), timezone.utc).timestamp())
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            readable = False
        if meta.get('schema') != str(SCHEMA) or meta.get('ecosystem') != ecosystem or not readable:
            raise self._damaged(ecosystem)
        return meta

    def status(self, ecosystem: str, max_age: float = MAX_AGE) -> Status:
        try:
            with closing(self._open(ecosystem)) as connection:
                meta = self._meta(connection, ecosystem)
                count = connection.execute('SELECT count(*) FROM records').fetchone()[0]
                # A damaged index of names finds nothing, which would look like "no vulnerabilities".
                # The table of records is large; records() notices when one of them is missing.
                if connection.execute('PRAGMA quick_check(packages)').fetchone()[0] != 'ok':
                    raise self._damaged(ecosystem)
        except DatabaseError as error:
            return Status(ecosystem, 'missing' if error.code == 'database_missing' else 'damaged')
        except sqlite3.Error:
            return Status(ecosystem, 'damaged')
        age = (self.clock() - float(meta['checked'])) / DAY
        state = 'current' if age <= min(WARN_AFTER, max_age) else 'old' if age <= max_age else 'stale'
        if age * DAY < -OVERLAP:
            state = 'stale'  # checked in the future: one of the clocks is wrong, and the age is unknown
        checked = datetime.fromtimestamp(float(meta['checked']), timezone.utc)
        return Status(
            ecosystem, state, checked.strftime('%Y-%m-%dT%H:%M:%SZ'), count, self.path(ecosystem).stat().st_size
        )

    def records(self, ecosystem: str, names: Iterable[str]) -> dict[str, list[dict]]:
        """Records per normalised name. DatabaseError when the file cannot be read."""
        try:
            with closing(self._open(ecosystem)) as connection:
                self._meta(connection, ecosystem)
                found = {}
                for name in set(names):
                    rows = connection.execute(
                        'SELECT r.data FROM packages p LEFT JOIN records r ON r.id = p.id WHERE p.name = ? ORDER BY p.id',
                        (name,),
                    )
                    found[name] = [json.loads(zlib.decompress(row[0])) for row in rows]
                return found
        except (sqlite3.Error, TypeError, ValueError, zlib.error) as error:  # TypeError: a listed record is missing
            raise self._damaged(ecosystem) from error

    # --- writing -------------------------------------------------------------------------------

    @contextmanager
    def exclusive(self, ecosystem: str, waiting: Callable[[], None] = lambda: None) -> Iterator[None]:
        """One update at a time. A slow full download would otherwise undo a newer update.

        SQLite locks files on every system, and the lock ends with the process.
        """
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        path = self.directory / f'.{ecosystem}.lock'
        with closing(sqlite3.connect(path, timeout=0, isolation_level=None)) as connection:
            announced = False
            while True:
                try:
                    connection.execute('BEGIN EXCLUSIVE')
                    break
                except sqlite3.OperationalError as error:
                    if 'locked' not in str(error):
                        raise
                if not announced:
                    waiting()
                    announced = True
                time.sleep(0.5)
            yield

    def replace(self, ecosystem: str, records: Iterable[dict], checked: float) -> int:
        """Build a complete new file, check it, then swap it in."""
        self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        handle, temporary = tempfile.mkstemp(dir=self.directory, prefix=f'{ecosystem}.', suffix='.tmp')
        os.close(handle)
        try:
            with closing(sqlite3.connect(temporary)) as connection:
                connection.executescript(
                    'PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;'
                    'CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);'
                    'CREATE TABLE records (id TEXT PRIMARY KEY, data BLOB) WITHOUT ROWID;'
                    'CREATE TABLE packages (name TEXT, id TEXT, PRIMARY KEY (name, id))'
                    ' WITHOUT ROWID;'
                )
                for record in records:
                    self._insert(connection, ecosystem, record)
                count = self._finish(connection, ecosystem, checked)
            os.replace(temporary, self.path(ecosystem))
            return count
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def change(self, ecosystem: str, records: Iterable[dict], removed: Iterable[str], checked: float) -> int:
        """Apply single records in one transaction. SQLite rolls it back when it is interrupted."""
        with closing(sqlite3.connect(self.path(ecosystem))) as connection:
            for record in records:
                self._delete(connection, str(record['id']))
                self._insert(connection, ecosystem, record)
            for identifier in removed:
                self._delete(connection, identifier)
            return self._finish(connection, ecosystem, checked)

    @staticmethod
    def _delete(connection: sqlite3.Connection, identifier: str) -> None:
        connection.execute('DELETE FROM records WHERE id = ?', (identifier,))
        connection.execute('DELETE FROM packages WHERE id = ?', (identifier,))

    @staticmethod
    def _insert(connection: sqlite3.Connection, ecosystem: str, record: dict) -> None:
        identifier = str(record['id'])
        data = zlib.compress(json.dumps(record, ensure_ascii=False).encode('utf-8'), 6)
        connection.execute('INSERT OR REPLACE INTO records VALUES (?, ?)', (identifier, data))
        connection.executemany(
            'INSERT OR REPLACE INTO packages VALUES (?, ?)', [(name, identifier) for name in _names(record, ecosystem)]
        )

    @staticmethod
    def _finish(connection: sqlite3.Connection, ecosystem: str, checked: float) -> int:
        count = connection.execute('SELECT count(*) FROM records').fetchone()[0]
        if not count or connection.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise DatabaseError('database_damaged', f'The new database for {ecosystem} did not pass its check')
        connection.executemany(
            'INSERT OR REPLACE INTO meta VALUES (?, ?)',
            [('schema', str(SCHEMA)), ('ecosystem', ecosystem), ('checked', str(checked))],
        )
        connection.commit()
        return count

    def checked(self, ecosystem: str) -> float:
        with closing(self._open(ecosystem)) as connection:
            return float(self._meta(connection, ecosystem)['checked'])


# --- downloading ---------------------------------------------------------------------------------


class Downloader:
    """Reads the public OSV bucket. Only ``vulndex db update`` uses it."""

    def __init__(self, http: Optional[HttpClient] = None):
        self.http = http or HttpClient()
        self.session = requests.Session()
        self.session.headers['User-Agent'] = f'VulnDex/{tool_version()}'

    def archive(self, ecosystem: str, target) -> None:
        size = 0
        with self._stream(ecosystem, 'all.zip') as response:
            for chunk in response.iter_content(1024 * 1024):
                size += len(chunk)
                if size > MAX_ARCHIVE:
                    raise DatabaseError('download_too_large', f'The archive exceeds {MAX_ARCHIVE} bytes')
                target.write(chunk)

    def changes(self, ecosystem: str, since: float) -> Optional[list[str]]:
        """Identifiers changed after ``since``, or None when there are too many."""
        identifiers: list[str] = []
        with self._stream(ecosystem, 'modified_id.csv') as response:
            response.encoding = 'utf-8'
            for line in response.iter_lines(decode_unicode=True):
                for row in csv.reader(io.StringIO(line)):
                    if _timestamp(row[0]) <= since:
                        return identifiers  # the newest changes come first
                    identifiers.append(row[1])
                if len(identifiers) > MAX_CHANGES:
                    return None
        return identifiers

    def record(self, ecosystem: str, identifier: str) -> Optional[dict]:
        try:
            url = f'{BASE_URL}/{quote(ecosystem)}/{quote(identifier, safe="")}.json'
            return self.http.get('OSV', url, timeout=60).data
        except SourceError as error:
            if error.code == 'http_404':
                return None  # deleted at the source
            raise

    def _stream(self, ecosystem: str, name: str):
        response = self.session.get(f'{BASE_URL}/{quote(ecosystem)}/{name}', stream=True, timeout=60)
        if response.status_code != 200:
            response.close()
            raise DatabaseError(f'http_{response.status_code}', f'HTTP {response.status_code} for {name}')
        return response


def read_archive(file) -> Iterator[dict]:
    """Records of all.zip, read in memory. Limits protect against archive bombs."""
    total = 0
    with zipfile.ZipFile(file) as archive:
        for entry in archive.infolist():
            if not entry.filename.endswith('.json'):
                continue
            total += entry.file_size
            if entry.file_size > MAX_RECORD or total > MAX_TOTAL:
                raise DatabaseError('download_too_large', f'{entry.filename} exceeds the size limit')
            with archive.open(entry) as stream:
                data = stream.read(MAX_RECORD + 1)
            record = json.loads(data)
            if not isinstance(record, dict) or not record.get('id'):
                raise DatabaseError('schema_mismatch', f'{entry.filename} is not an OSV record')
            yield record


def update(
    database: Database,
    ecosystem: str,
    downloader: Downloader,
    full: bool = False,
    waiting: Callable[[], None] = lambda: None,
) -> Update:
    """Bring one ecosystem up to date. The previous data stays in use when anything fails."""
    try:
        with database.exclusive(ecosystem, waiting):
            return _update(database, ecosystem, downloader, full)
    except (OSError, sqlite3.Error) as error:
        return Update(ecosystem, 'failed', error=f'{type(error).__name__}: {error}')


def _update(database: Database, ecosystem: str, downloader: Downloader, full: bool) -> Update:
    started = database.clock()
    try:
        usable = not full and database.status(ecosystem).state in ('current', 'old', 'stale')
        # Changes since a moment in the future are never reported, so such a file is downloaded again.
        if usable and database.checked(ecosystem) <= started + OVERLAP:
            # The overlap covers records published while the previous update was running.
            changes = downloader.changes(ecosystem, database.checked(ecosystem) - OVERLAP)
            if changes is not None:
                with ThreadPoolExecutor(8) as executor:
                    records = list(executor.map(lambda i: downloader.record(ecosystem, i), changes))
                removed = [i for i, record in zip(changes, records) if record is None]
                count = database.change(ecosystem, [r for r in records if r], removed, started)
                return Update(ecosystem, 'updated' if changes else 'unchanged', count, len(changes))
        with tempfile.TemporaryFile() as file:
            downloader.archive(ecosystem, file)
            file.seek(0)
            count = database.replace(ecosystem, read_archive(file), started)
        return Update(ecosystem, 'downloaded', count, count)
    except (DatabaseError, SourceError) as error:
        return Update(ecosystem, 'failed', error=f'{error.code}: {error}')
    except requests.exceptions.RequestException as error:
        return Update(ecosystem, 'failed', error=f'connection_failed: {type(error).__name__}')
    except (OSError, ValueError, KeyError, IndexError, sqlite3.Error, zipfile.BadZipFile, zlib.error) as error:
        return Update(ecosystem, 'failed', error=f'{type(error).__name__}: {error}')


# --- scanning ------------------------------------------------------------------------------------


class LocalSource:
    """Same answers as OsvSource, decided by the local evaluator instead of the server."""

    def __init__(
        self,
        database: Optional[Database] = None,
        max_age: Optional[float] = None,
        warn: Callable[[str], None] = lambda message: None,
    ):
        self.database = database or Database()
        self.max_age = max_age or MAX_AGE
        self.warn = warn

    def lookup(self, components: Sequence[Component]) -> dict[tuple, SourceResult]:
        by_ecosystem: dict[str, list[Component]] = {}
        for component in components:
            by_ecosystem.setdefault(component.ecosystem or '', []).append(component)
        results = {}
        for ecosystem, members in by_ecosystem.items():
            results.update(self._ecosystem(ecosystem, members))
        return results

    def _ecosystem(self, ecosystem: str, components: Sequence[Component]) -> dict[tuple, SourceResult]:
        def failed(code: str, when: Optional[str] = None):
            return {
                c.key: SourceResult(osv.NAME, REQUIRED, FAILED, code, fetched_at=when or utc_now()) for c in components
            }

        if ecosystem not in ECOSYSTEMS:
            return failed('offline_unsupported')
        status = self.database.status(ecosystem, self.max_age)
        if status.state in ('missing', 'damaged', 'stale'):
            self.warn(f'The {ecosystem} database is {status.state}. Run: vulndex db update --ecosystem {ecosystem}')
            return failed(f'database_{status.state}', status.checked_at)
        if status.state == 'old':
            self.warn(f'The {ecosystem} database was last checked at {status.checked_at}')
        try:
            records = self.database.records(ecosystem, [normalise_name(ecosystem, c.name) for c in components])
        except DatabaseError as error:
            self.warn(str(error))
            return failed(error.code)
        return {
            c.key: self._result(c, records[normalise_name(ecosystem, c.name)], status.checked_at or '')
            for c in components
        }

    @staticmethod
    def _result(component: Component, records: Sequence[dict], checked_at: str) -> SourceResult:
        advisories, excluded, detail = [], [], None
        for record in records:
            if not any(
                same_name(component.ecosystem, (a.get('package') or {}).get('name') or '', component.name)
                for a in record.get('affected') or []
            ):
                continue
            try:
                judged = osv.judge(record, component, checked_at, server_matched=False)
            except ValueError:
                detail = 'malformed_record'
                continue
            if isinstance(judged, ExcludedRecord):
                if evaluate_osv(record, component.ecosystem, component.name, component.version).verdict != NOT_AFFECTED:
                    excluded.append(judged)
            elif isinstance(judged, Advisory) and judged.evaluation.verdict != NOT_AFFECTED:
                advisories.append(judged)
        status = 'truncated' if detail else COMPLETE
        return SourceResult(osv.NAME, REQUIRED, status, detail, tuple(advisories), tuple(excluded), checked_at)
