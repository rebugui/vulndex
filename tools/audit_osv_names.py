#!/usr/bin/env python3
"""List Packagist names that OSV records spell with capitals.

The OSV server compares names literally, so vulndex must also ask for these spellings.
Compare the output with _SPELLINGS in vulndex/sources/osv.py before a release:

    vulndex db update --ecosystem Packagist && python tools/audit_osv_names.py
"""

import json
import sqlite3
import sys
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulndex.database import Database
from vulndex.sources.osv import _SPELLINGS


def capitalised(path: Path) -> set[str]:
    names = set()
    with sqlite3.connect(path) as connection:
        for (blob,) in connection.execute('SELECT data FROM records'):
            for affected in json.loads(zlib.decompress(blob)).get('affected') or []:
                names.add((affected.get('package') or {}).get('name') or '')
    return {name for name in names if '/' in name and name != name.lower()}


if __name__ == '__main__':
    for name in sorted(capitalised(Database().path('Packagist'))):
        print(name, '' if _SPELLINGS.get(name.lower()) == name else '  <- missing')
