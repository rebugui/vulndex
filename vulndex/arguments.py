"""Arguments of the scan command. Everything wrong with them ends with exit code 2."""

import argparse
import os
import sys
from typing import Optional

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')
FORMATS = ('terminal', 'markdown', 'excel', 'json', 'csv', 'sarif')


def scan_parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description='VulnDex - Open Source Vulnerability Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  {prog} lodash 4.17.20 --ecosystem npm
  {prog} org.apache.logging.log4j:log4j-core 2.14.0
  {prog} pkg:pypi/requests@2.31.0 --output json --summary
  {prog} openssl 1.1.1k --severity HIGH,CRITICAL
  {prog} --file package-lock.json --output excel
  {prog} --file requirements.txt --fail-on HIGH

Exit codes:
  0  scan complete
  1  scan incomplete or failed (also when a policy is violated at the same time)
  2  invalid arguments, or --fail-on found a vulnerability
        """,
    )
    default = 'terminal' if prog == 'vulndex scan' and sys.stdout.isatty() else 'markdown'
    parser.add_argument('package', nargs='?', help='Package name or package URL (pkg:npm/name@version)')
    parser.add_argument('version', nargs='?', help='Installed version')
    parser.add_argument('--file', '-f', help='Dependency file to scan')
    parser.add_argument('--ecosystem', '-e', help='Package ecosystem (npm, PyPI, Maven, etc.)')
    parser.add_argument('--severity', '-s', help='Severity filter (comma-separated: CRITICAL,HIGH,MEDIUM,LOW)')
    parser.add_argument(
        '--output',
        '-o',
        default=default,
        choices=FORMATS,
        help='Output format (interactive vulndex: terminal, otherwise markdown)',
    )
    parser.add_argument(
        '--summary', action='store_true', help='With --output json: only status, counts, identifiers and versions'
    )
    parser.add_argument('--quiet', '-q', action='store_true', help='Suppress warning messages (only output results)')
    parser.add_argument('--no-cache', action='store_true', help='Do not read or write the disk cache')
    parser.add_argument(
        '--max-retries', type=int, default=3, help='Maximum number of retries for API calls (default: 3)'
    )
    parser.add_argument(
        '--cross-check',
        action='append',
        choices=['github'],
        default=[],
        help='Also require this source. Without a token GitHub allows 60 requests per hour',
    )
    parser.add_argument(
        '--offline',
        action='store_true',
        help='Use only databases downloaded with "vulndex db update"; no network access',
    )
    parser.add_argument(
        '--max-db-age',
        type=float,
        metavar='DAYS',
        help='With --offline: accept a database checked up to DAYS days ago (default: 5)',
    )
    parser.add_argument(
        '--priority',
        action='store_true',
        help='Add known exploitation (CISA KEV) and exploit probability (EPSS) to the findings',
    )
    parser.add_argument(
        '--llm-ecosystem',
        action='store_true',
        help='Send unknown package names to the configured language model to choose an ecosystem',
    )
    parser.add_argument('--nvd-key', help='NVD API key (prefer the NVD_API_KEY environment variable)')
    parser.add_argument('--github-token', help='GitHub token (prefer the GITHUB_TOKEN environment variable)')
    parser.add_argument(
        '--ignore-file', help='Line-based suppression file. Supports CVE/GHSA/OSV IDs or package:ID entries.'
    )
    parser.add_argument(
        '--fail-on',
        choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
        help='Exit with code 2 if any unsuppressed vulnerability meets or exceeds this severity.',
    )
    return parser


def parse_scan(argv: list[str], prog: str) -> argparse.Namespace:
    parser = scan_parser(prog)
    args = parser.parse_args(argv)
    if args.file and args.package:
        parser.error('Choose PACKAGE VERSION or --file FILE')
    if args.max_retries < 0:
        parser.error('--max-retries must be non-negative')
    if not args.package and not args.file:
        parser.error('Either package name or --file must be specified')
    if args.package and not args.version and not (args.package.startswith('pkg:') and '@' in args.package[5:]):
        parser.error('Version must be specified when scanning a package')
    if args.summary and args.output != 'json':
        parser.error('--summary requires --output json')
    if args.offline and (args.cross_check or args.llm_ecosystem or args.priority):
        parser.error('--offline cannot be combined with --cross-check, --llm-ecosystem or --priority')
    if args.max_db_age is not None and (not args.offline or not args.max_db_age > 0):
        parser.error('--max-db-age needs --offline and a positive number of days')
    args.severities = _severities(parser, args.severity)
    # Options win over the environment. Environment variables keep keys out of the process list.
    keys = {
        'nvd': args.nvd_key or os.environ.get('NVD_API_KEY'),
        'github': args.github_token or os.environ.get('GITHUB_TOKEN'),
    }
    args.api_keys = {name: key for name, key in keys.items() if key}
    return args


def _severities(parser: argparse.ArgumentParser, text: Optional[str]) -> Optional[list[str]]:
    if text is None:
        return None
    values = [value.strip().upper() for value in text.split(',')]
    for value in values:
        if value not in SEVERITIES:
            parser.error(f'Invalid severity {value!r}. Choose CRITICAL, HIGH, MEDIUM or LOW')
    return values
