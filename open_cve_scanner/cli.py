"""Command line interface for CVE Lens."""
import argparse
import sys
import json
from importlib.metadata import version
from open_cve_scanner.terminal import render
from scripts.cve_scanner import CVEScanner, ReportGenerator


def main():
    parser = argparse.ArgumentParser(prog="cvelens", description="CVE Lens vulnerability scanner")
    parser.add_argument("--version", action="version", version=version("open-cve-scanner"))
    parser.add_argument("command", choices=["scan"])
    parser.parse_args(sys.argv[1:2])
    return run(sys.argv[2:], "cvelens scan")


def legacy_main():
    return run(sys.argv[1:], "cve-scanner")


def run(argv, prog):
    """Main entry point"""
    parser = argparse.ArgumentParser(
        prog=prog,
        description='CVE Scanner - Open Source Vulnerability Analyzer',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""
Examples:
  {prog} "log4j-core" "2.14.0"
  {prog} "openssl" "1.1.1k" --severity HIGH,CRITICAL
  {prog} --file package.json --output excel
  {prog} --file requirements.txt --severity CRITICAL
  {prog} "react" "18.0.0" --quiet --output json
        """
    )

    parser.add_argument('package', nargs='?', help='Package name')
    parser.add_argument('version', nargs='?', help='Current version')
    parser.add_argument('--file', '-f', help='Dependency file to scan')
    parser.add_argument('--ecosystem', '-e', help='Package ecosystem (npm, PyPI, Maven, etc.)')
    parser.add_argument('--severity', '-s', help='Severity filter (comma-separated: CRITICAL,HIGH,MEDIUM,LOW)')
    parser.add_argument('--output', '-o', default='terminal' if prog == 'cvelens scan' and sys.stdout.isatty() else 'markdown',
                        choices=['terminal', 'markdown', 'excel', 'json', 'csv', 'sarif'],
                        help='Output format (interactive cvelens: terminal, otherwise markdown)')
    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Suppress warning messages (only output results)')
    parser.add_argument('--no-cache', action='store_true', help='Disable caching')
    parser.add_argument('--max-retries', type=int, default=3,
                        help='Maximum number of retries for API calls (default: 3)')
    parser.add_argument('--nvd-key', help='NVD API key')
    parser.add_argument('--github-token', help='GitHub token')
    parser.add_argument('--ignore-file',
                        help='Line-based suppression file. Supports CVE/GHSA/OSV IDs or package:ID entries.')
    parser.add_argument('--fail-on',
                        choices=['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
                        help='Exit with code 2 if any unsuppressed vulnerability meets or exceeds this severity.')

    args = parser.parse_args(argv)

    # Validate arguments
    if args.file and args.package:
        parser.error("Choose PACKAGE VERSION or --file FILE")
    if args.max_retries < 0:
        parser.error("--max-retries must be non-negative")
    if not args.package and not args.file:
        parser.error('Either package name or --file must be specified')

    if args.package and not args.version:
        parser.error('Version must be specified when scanning a package')

    # Parse severity filter
    severity_filter = None
    if args.severity is not None:
        severity_filter = [s.strip().upper() for s in args.severity.split(',')]

        for value in severity_filter:
            if value not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
                parser.error(f"Invalid severity {value!r}. Choose CRITICAL, HIGH, MEDIUM or LOW")

    # Initialize scanner
    api_keys = {}
    if args.nvd_key:
        api_keys['nvd'] = args.nvd_key
    if args.github_token:
        api_keys['github'] = args.github_token

    scanner = CVEScanner(
        cache_enabled=not args.no_cache,
        api_keys=api_keys,
        quiet=args.quiet,
        max_retries=args.max_retries
    )

    # Scan
    try:
        if args.file:
            if not args.quiet:
                print(f"Scanning file: {args.file}", file=sys.stderr)
            results = scanner.scan_file(args.file, None)
        else:
            if not args.quiet:
                print(f"Scanning package: {args.package}@{args.version}", file=sys.stderr)
            result = scanner.scan_package(args.package, args.version, args.ecosystem, None)
            results = [result]

        if args.ignore_file:
            results = scanner.apply_ignore_file(results, args.ignore_file)

        policy_failures = scanner.policy_failures(results, args.fail_on)
        if severity_filter:
            for result in results:
                recommendation = result.get("upgrade_recommendation")
                result["vulnerabilities"] = scanner.filter_by_severity(result["vulnerabilities"], severity_filter)
                scanner._recalculate_result_summary(result)
                if recommendation is not None:
                    result["upgrade_recommendation"] = recommendation

        # Generate report - output ONLY to stdout
        generator = ReportGenerator()

        if args.output == 'terminal':
            output = render(results)
        elif args.output == 'markdown':
            output = generator.generate_markdown(results)
        elif args.output == 'json':
            output = generator.generate_json(results)
        elif args.output == 'excel':
            output_file = generator.generate_excel(results)
            output = json.dumps({'file': output_file, 'message': f"Report saved to: {output_file}"})
        elif args.output == 'csv':
            output = generator.generate_csv_string(results)
        elif args.output == 'sarif':
            output = generator.generate_sarif(results)
        else:
            output = generator.generate_markdown(results)

        # Output ONLY to stdout (for reliable JSON parsing)
        print(output)

        if any(r.get("scan_status") in {"failed", "partial"} for r in results):
            print("Incomplete vulnerability scan", file=sys.stderr)
            sys.exit(1)

        if policy_failures:
            if not args.quiet:
                print(
                    f"[ERROR] Policy failure: {len(policy_failures)} vulnerabilities meet --fail-on {args.fail_on}",
                    file=sys.stderr,
                )
            sys.exit(2)

    except Exception as e:
        # Errors to stderr
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)
