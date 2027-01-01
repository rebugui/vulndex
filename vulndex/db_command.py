"""``vulndex db``: download, refresh and inspect the offline databases."""

import argparse
import json

from .database import ECOSYSTEMS, Database, Downloader, update
from .model import ECOSYSTEMS as SPELLINGS
from .output import note, write_report


def _ecosystem(text: str) -> str:
    name = SPELLINGS.get(text.lower())
    if name not in ECOSYSTEMS:
        raise argparse.ArgumentTypeError(f'{text!r} has no offline database. Choose from {", ".join(ECOSYSTEMS)}')
    return name


def run(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog='vulndex db', description='Manage the databases used by scan --offline')
    commands = parser.add_subparsers(dest='action', required=True)
    refresh = commands.add_parser('update', help='download new data; nothing else downloads databases')
    refresh.add_argument(
        '--ecosystem',
        '-e',
        type=_ecosystem,
        action='append',
        help='repeat for several; default: those downloaded before',
    )
    refresh.add_argument('--full', action='store_true', help='download everything again')
    show = commands.add_parser('status', help='show age, number of records and size')
    for command in (refresh, show):
        command.add_argument('--output', '-o', choices=['text', 'json'], default='text')
    args = parser.parse_args(argv)
    database = Database()
    if args.action == 'status':
        return _status(database, args.output)

    chosen = list(dict.fromkeys(args.ecosystem or []))
    chosen = chosen or [e for e in ECOSYSTEMS if database.path(e).exists()]
    if not chosen:
        refresh.error('nothing was downloaded yet; choose an ecosystem with --ecosystem')
    downloader, results = Downloader(), []
    for ecosystem in chosen:
        note(f'Updating {ecosystem} ...')
        results.append(
            update(
                database,
                ecosystem,
                downloader,
                args.full,
                waiting=lambda name=ecosystem: note(f'Another update of {name} is running; waiting for it ...'),
            )
        )
    if args.output == 'json':
        write_report(json.dumps({'databases': [r._asdict() for r in results]}, indent=2, ensure_ascii=False))
    else:
        write_report(
            '\n'.join(
                f'{r.ecosystem}: {r.result}'
                + (f' ({r.error})' if r.error else f', {r.records} records, {r.changed} changed')
                for r in results
            )
        )
    return 1 if any(r.result == 'failed' for r in results) else 0


def _status(database: Database, output: str) -> int:
    found = [database.status(e) for e in ECOSYSTEMS]
    if output == 'json':
        write_report(json.dumps({'databases': [s._asdict() for s in found]}, indent=2, ensure_ascii=False))
    else:
        lines = []
        for status in found:
            details = (
                f', checked {status.checked_at}, {status.records} records, {status.size / 1e6:.1f} MB'
                if status.records is not None
                else ''
            )
            lines.append(f'{status.ecosystem}: {status.state}{details}')
        write_report('\n'.join(lines))
    damaged = [s.ecosystem for s in found if s.state == 'damaged']
    for ecosystem in damaged:
        note(f'The {ecosystem} database cannot be read. Run: vulndex db update --full --ecosystem {ecosystem}')
    return 1 if damaged else 0
