#!/usr/bin/env python3
"""List issuer names in the official CVE list that the software table does not know.

A CVE that NVD has not analysed is found only by the exact vendor/product its issuer wrote.
Issuers rename themselves, so run this before a release and add the names that fit:

    python tools/audit_software_names.py all_CVEs_at_midnight.zip --since 2025-01-01

The archive is the "all_CVEs" asset of https://github.com/CVEProject/cvelistV5/releases.
"""

import argparse
import collections
import json
import re
import sys
import zipfile
from collections.abc import Iterable, Iterator
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from vulndex.software import PRODUCTS

_RECORD = re.compile(r'CVE-\d+-\d+\.json$')


def records(archive: zipfile.ZipFile) -> Iterator[dict]:
    """The published archive holds a second archive with one JSON file per CVE."""
    for entry in archive.infolist():
        if entry.filename.endswith('.zip'):
            with archive.open(entry) as inner:
                yield from records(zipfile.ZipFile(inner))
        elif _RECORD.search(entry.filename):
            yield json.loads(archive.read(entry))


def _words(text: str) -> set[str]:
    return set(re.findall(r'[a-z0-9.+]+', text.lower()))


def unknown_names(cves: Iterable[dict], since: str) -> dict[str, collections.Counter]:
    """{software: {'vendor/product': number of CVEs}} for names missing from the table."""
    terms = {}
    for software in PRODUCTS.values():
        products = {name.rsplit('/', 1)[-1] for name in software.cve_products}
        terms[software.name] = products | {software.name, software.product.replace('_', ' ')}
    found: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for cve in cves:
        if str((cve.get('cveMetadata') or {}).get('datePublished') or '') < since:
            continue
        affected = ((cve.get('containers') or {}).get('cna') or {}).get('affected') or []
        for vendor, product in {(str(a.get('vendor')).lower(), str(a.get('product')).lower()) for a in affected}:
            for name, wanted in terms.items():
                # '.NET {release} runtime' stands for every release line.
                patterns = [re.escape(p).replace(r'\{release\}', r'\d+\.\d+') for p in PRODUCTS[name].cve_products]
                if any(re.fullmatch(pattern, f'{vendor}/{product}') for pattern in patterns):
                    continue
                known = [pair.rsplit('/', 1) for pair in PRODUCTS[name].cve_products]
                # "sonatype/nexus repository 3" next to the known "sonatype/nexus repository"
                longer = any(vendor == v and product.startswith(f'{p} ') for v, p in known)
                fits = longer or product in wanted or name in _words(vendor) & _words(product)
                if fits and f'{vendor}/{product}' not in PRODUCTS[name].cve_products:
                    found[name][f'{vendor}/{product}'] += 1
    return found


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('archive')
    parser.add_argument('--since', default='2024-01-01', help='Only CVEs published on or after this date')
    args = parser.parse_args()
    with zipfile.ZipFile(args.archive) as archive:
        found = unknown_names(records(archive), args.since)
    for name in sorted(found):
        print(name)
        for pair, count in found[name].most_common(10):
            print(f'  {count:5}  {pair}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
