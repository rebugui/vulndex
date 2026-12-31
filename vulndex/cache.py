"""Disk cache for complete source answers.

A cache problem never fails a scan: unreadable entries count as missing and write errors
are ignored. Keys and values never contain credentials.
"""

import contextlib
import hashlib
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, NamedTuple, Optional

from .model import utc_now

FORMAT = 1
HOUR = 3600.0
DAY = 24 * HOUR
UNUSED_AFTER = 30 * DAY


def default_directory(kind: str = 'cache') -> Path:
    """Per-user directory for ``cache`` or ``data``, overridable with VULNDEX_CACHE_DIR / VULNDEX_DATA_DIR."""
    override = os.environ.get(f'VULNDEX_{kind.upper()}_DIR')
    if override:
        return Path(override)
    home = Path.home()
    if sys.platform == 'darwin':
        return home / 'Library' / ('Caches' if kind == 'cache' else 'Application Support') / 'vulndex'
    if os.name == 'nt':
        base = Path(os.environ.get('LOCALAPPDATA') or home / 'AppData' / 'Local') / 'vulndex'
        return base / 'Cache' if kind == 'cache' else base / 'Data'
    variable, fallback = ('XDG_CACHE_HOME', '.cache') if kind == 'cache' else ('XDG_DATA_HOME', '.local/share')
    return Path(os.environ.get(variable) or home / fallback) / 'vulndex'


class Entry(NamedTuple):
    value: Any
    fetched_at: str


class DiskCache:
    def __init__(self, directory: Optional[Path] = None, clock=time.time):
        self.directory = Path(directory or default_directory()) / f'v{FORMAT}'
        self.clock = clock

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode('utf-8')).hexdigest()
        return self.directory / digest[:2] / f'{digest}.json'

    @staticmethod
    def _key(parts) -> str:
        return json.dumps(parts, ensure_ascii=False, sort_keys=True)

    def get(self, parts, max_age: Optional[float]) -> Optional[Entry]:
        """Return a stored answer younger than ``max_age`` seconds. None means it never expires."""
        key = self._key(parts)
        try:
            with open(self._path(key), encoding='utf-8') as file:
                stored = json.load(file)
            if stored['key'] != key:
                return None
            age = self.clock() - float(stored['stored'])
            if max_age is not None and not 0 <= age <= max_age:
                return None
            return Entry(stored['value'], str(stored['fetched_at']))
        except (OSError, ValueError, KeyError, TypeError, RecursionError):
            return None

    def put(self, parts, value: Any, fetched_at: Optional[str] = None) -> None:
        """Store an answer the caller knows to be complete."""
        key = self._key(parts)
        path = self._path(key)
        temporary = None
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # mkstemp creates the file readable by the current user only.
            handle, temporary = tempfile.mkstemp(dir=path.parent, suffix='.tmp')
            with os.fdopen(handle, 'w', encoding='utf-8') as file:
                json.dump(
                    {'key': key, 'stored': self.clock(), 'fetched_at': fetched_at or utc_now(), 'value': value},
                    file,
                    ensure_ascii=False,
                )
            os.replace(temporary, path)
        except (OSError, TypeError, ValueError):
            if temporary:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)

    def prune(self) -> None:
        """Once a day, delete entries that were written long ago."""
        marker = self.directory / 'pruned'
        try:
            if marker.exists() and self.clock() - marker.stat().st_mtime < DAY:
                return
            if not self.directory.is_dir():
                return
            marker.touch(mode=0o600)
            for path in self.directory.glob('??/*'):
                if self.clock() - path.stat().st_mtime > UNUSED_AFTER:
                    path.unlink()
        except OSError:
            return


class NoCache:
    """Same interface as DiskCache without reading or writing files."""

    def get(self, parts, max_age):
        return None

    def put(self, parts, value, fetched_at=None):
        return None

    def prune(self):
        return None
