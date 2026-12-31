"""Command line interface for VulnDex."""

import argparse
import json
import signal
import sys
from typing import Optional

from .arguments import parse_scan
from .output import configure_streams, note, write_report
from .reports import ReportGenerator, terminal
from .results import finding_severity
from .scanner import CVEScanner


def main():
    configure_streams()
    parser = argparse.ArgumentParser(prog='vulndex', description='VulnDex vulnerability scanner')
    parser.add_argument('--version', action='version', version=ReportGenerator.tool_version())
    parser.add_argument('command', choices=['scan', 'db'], help='scan packages, or manage the offline databases')
    command = parser.parse_args(sys.argv[1:2]).command
    if command == 'db':
        from .db_command import run as run_database

        try:
            sys.exit(run_database(sys.argv[2:]))
        except KeyboardInterrupt:  # by now the partial download is deleted
            note('Cancelled')
            sys.exit(130)
    _stop_at_once()
    return run(sys.argv[2:], 'vulndex scan')


def legacy_main():
    configure_streams()
    _stop_at_once()
    return run(sys.argv[1:], 'cve-scanner')


def _stop_at_once() -> None:
    """Let Ctrl+C end a scan. Python would first wait for every request that is still running."""
    if signal.getsignal(signal.SIGINT) is signal.default_int_handler:
        signal.signal(signal.SIGINT, signal.SIG_DFL)


def run(argv: list[str], prog: str) -> None:
    """Scan and report. Returns after a complete scan and exits with a status code otherwise."""
    args = parse_scan(argv, prog)
    scanner = CVEScanner(
        cache_enabled=not args.no_cache,
        api_keys=args.api_keys,
        quiet=args.quiet,
        max_retries=args.max_retries,
        cross_check=args.cross_check,
        offline=args.offline,
        max_database_age=args.max_db_age,
        use_llm=args.llm_ecosystem,
        with_priority=args.priority,
    )
    try:
        code = _scan(scanner, args)
    except Exception as error:
        note(f'Error: {error}')
        code = 1
    if code:
        sys.exit(code)


def _scan(scanner: CVEScanner, args: argparse.Namespace) -> int:
    if args.file:
        if not args.quiet:
            note(f'Scanning file: {args.file}')
        results = scanner.scan_file(args.file, None)
    else:
        if not args.quiet:
            note(f'Scanning package: {"@".join(filter(None, (args.package, args.version)))}')
        results = [scanner.scan_package(args.package, args.version, args.ecosystem, None)]

    if args.ignore_file:
        results = scanner.apply_ignore_file(results, args.ignore_file)
    failures = scanner.policy_failures(results, args.fail_on)
    policy = _policy(results, failures, args.fail_on)
    if args.severities:
        _filter(scanner, results, args.severities)

    write_report(_report(results, args, policy))
    if not args.quiet:
        _notes(results, policy, args)
        if not results:
            note(f'[WARNING] No dependencies were found in {args.file}. Files it refers to are not read')

    issues = getattr(results, 'input_issues', None) or []
    elsewhere = {'non_registry_source', 'modules_not_scanned'}
    nothing_checked = not results and any(i['code'] in elsewhere for i in issues)
    if nothing_checked or any(r.get('scan_status') in {'failed', 'partial'} for r in results):
        note('Incomplete vulnerability scan')
        return 1
    return 2 if failures else 0


def _filter(scanner: CVEScanner, results: list[dict], severities: list[str]) -> None:
    """Hide findings from the report. The advice still covers all of them."""
    for result in results:
        recommendation = result.get('upgrade_recommendation')
        result['vulnerabilities'] = scanner.filter_by_severity(result['vulnerabilities'], severities)
        scanner._recalculate_result_summary(result)
        if recommendation is not None:
            result['upgrade_recommendation'] = recommendation


def _policy(results: list[dict], failures: list[dict], fail_on: Optional[str]) -> Optional[dict]:
    if not fail_on:
        return None
    unknown = sum(finding_severity(v) == 'UNKNOWN' for r in results for v in r.get('vulnerabilities', []))
    return {'fail_on': fail_on, 'violations': len(failures), 'unknown_severity': unknown}


def _report(results: list[dict], args: argparse.Namespace, policy: Optional[dict]) -> str:
    generator = ReportGenerator()
    if args.output == 'terminal':
        return terminal.render(results)
    if args.output == 'json':
        return generator.generate_json(results, summary=args.summary, policy=policy)
    if args.output == 'excel':
        filename = generator.generate_excel(results)
        return json.dumps({'file': filename, 'message': f'Report saved to: {filename}'})
    if args.output == 'csv':
        return generator.generate_csv_string(results)
    if args.output == 'sarif':
        return generator.generate_sarif(results)
    return generator.generate_markdown(results)


def _notes(results: list[dict], policy: Optional[dict], args: argparse.Namespace) -> None:
    undetermined = sum(len(r.get('undetermined') or []) for r in results)
    if undetermined:
        note(
            f'[WARNING] {undetermined} finding(s) could not be confirmed for the installed version; '
            'see "undetermined" in the JSON report'
        )
    if policy and policy['violations']:
        note(f'[ERROR] Policy failure: {policy["violations"]} vulnerabilities meet --fail-on {args.fail_on}')
    if policy and policy['unknown_severity']:
        note(
            f'[WARNING] {policy["unknown_severity"]} vulnerabilities have no known severity '
            f'and were not compared with --fail-on {args.fail_on}'
        )
