#!/usr/bin/env python3
"""
Report Generator for CVE Scanner
"""

import json
import csv
from datetime import datetime, timezone
from importlib import metadata
from typing import List, Dict, Optional


class ReportGenerator:
    """Generate vulnerability reports in various formats"""

    FALLBACK_TOOL_VERSION = '1.1.0'

    SEVERITY_EMOJIS = {
        'CRITICAL': '🔴',
        'HIGH': '🟠',
        'MEDIUM': '🟡',
        'LOW': '🟢',
        'NONE': '⚪'
    }

    def __init__(self):
        """Initialize report generator"""
        pass

    def _tool_version(self) -> str:
        """Return installed package version, or the source-tree fallback."""
        try:
            return metadata.version('open-cve-scanner')
        except metadata.PackageNotFoundError:
            return self.FALLBACK_TOOL_VERSION

    def generate_markdown(self, results: List[Dict]) -> str:
        """Generate markdown report"""
        lines = []

        # Header
        lines.append("# CVE Scanner 취약점 분석 리포트")
        lines.append("")
        lines.append(f"- **분석 일시**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"- **분석 대상**: {len(results)}개 패키지")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Executive Summary
        lines.append("## 📊 요약 (Executive Summary)")
        lines.append("")

        total_cves = sum((r.get('total_cves') or 0) for r in results)
        severity_totals = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'NONE': 0}

        for result in results:
            summary = result.get('severity_summary', {})
            for severity, count in summary.items():
                severity_totals[severity] = severity_totals.get(severity, 0) + count

        lines.append("| 지표 | 값 |")
        lines.append("|------|-----|")
        lines.append(f"| 분석 패키지 수 | {len(results)} |")
        lines.append(f"| 발견된 총 CVE 수 | {total_cves} |")
        lines.append(f"| 🔴 CRITICAL | {severity_totals['CRITICAL']} |")
        lines.append(f"| 🟠 HIGH | {severity_totals['HIGH']} |")
        lines.append(f"| 🟡 MEDIUM | {severity_totals['MEDIUM']} |")
        lines.append(f"| 🟢 LOW | {severity_totals['LOW']} |")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Package Details
        lines.append("## 📦 패키지별 상세 분석")
        lines.append("")

        for result in results:
            if 'error' in result:
                lines.append(f"### ❌ {result['name']}")
                lines.append("")
                lines.append(f"**오류**: {result['error']}")
                lines.append("")
                continue

            lines.append(f"### {result['name']}")
            lines.append("")

            # Package info table
            lines.append("| 항목 | 내용 |")
            lines.append("|------|------|")
            lines.append(f"| 현재 버전 | `{result['current_version']}` |")
            lines.append(f"| 최신 버전 | `{result.get('latest_version', 'N/A')}` |")
            lines.append(f"| 생태계 | {result.get('ecosystem', 'N/A')} |")
            if result.get('scan_status') in {'partial', 'failed'}:
                lines.append(f"| 조회 상태 | {result['scan_status']} |")
            if result.get('scan_status') == 'failed':
                lines.append("| 발견 CVE 수 | 미평가 |")
                continue
            lines.append(f"| 발견 CVE 수 | {result['total_cves']}건 |")
            lines.append("")

            # Vulnerabilities table
            vulns = result.get('vulnerabilities', [])
            if vulns:
                lines.append("#### 취약점 목록")
                lines.append("")
                lines.append("| CVE ID | 심각도 | CVSS | 영향 버전 | 수정 버전 | 설명 |")
                lines.append("|--------|--------|------|----------|----------|------|")

                for vuln in vulns[:20]:  # Limit to 20 for readability
                    cve_id = vuln.get('cve_id') or vuln.get('osv_id') or vuln.get('ghsa_id', 'N/A')
                    cvss = vuln.get('cvss_score', 'N/A')
                    cvss_str = f"{cvss:.1f}" if isinstance(cvss, (int, float)) else str(cvss)

                    severity = self._get_severity_label(cvss if isinstance(cvss, (int, float)) else None)
                    severity_emoji = self.SEVERITY_EMOJIS.get(severity, '')

                    affected = vuln.get('affected_versions', 'N/A') or 'N/A'
                    fixed = vuln.get('fixed_version', 'N/A') or 'N/A'

                    description = vuln.get('description', '')[:50]
                    if len(vuln.get('description', '')) > 50:
                        description += '...'

                    lines.append(f"| {cve_id} | {severity_emoji} {severity} | {cvss_str} | {affected} | {fixed} | {description} |")

                if len(vulns) > 20:
                    lines.append(f"| ... | ... | ... | ... | ... | (총 {len(vulns)}개 중 20개만 표시) |")

                lines.append("")

            # Upgrade recommendation
            upgrade = result.get('upgrade_recommendation', {})
            if upgrade:
                lines.append("#### 🔄 업그레이드 권고")
                lines.append("")

                urgency = upgrade.get('urgency', 'LOW')
                urgency_emoji = self.SEVERITY_EMOJIS.get(urgency, '')

                min_safe = upgrade.get('minimum_safe_version')
                latest = upgrade.get('latest_version')

                if urgency in ('CRITICAL', 'HIGH'):
                    lines.append(f"- **긴급도**: {urgency_emoji} {urgency} - 즉시 업그레이드 권장")
                else:
                    lines.append(f"- **긴급도**: {urgency_emoji} {urgency}")

                if min_safe:
                    lines.append(f"- **최소 권장 버전**: `{min_safe}`")

                if latest:
                    lines.append(f"- **최신 버전**: `{latest}`")

                lines.append("")

            lines.append("---")
            lines.append("")

        return '\n'.join(lines)

    def generate_json(self, results: List[Dict]) -> str:
        """Generate JSON report"""
        report = {
            'report_metadata': {
                'generated_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                'tool': 'cve-scanner',
                'version': self._tool_version()
            },
            'packages': results
        }

        return json.dumps(report, indent=2, ensure_ascii=False)

    def _primary_vuln_id(self, vuln: Dict) -> str:
        """Return the best display ID for a vulnerability."""
        return (
            vuln.get('canonical_id')
            or vuln.get('cve_id')
            or vuln.get('osv_id')
            or vuln.get('ghsa_id')
            or 'UNKNOWN-VULNERABILITY'
        )

    def _sarif_level(self, cvss_score: float) -> str:
        """Map CVSS to SARIF level."""
        severity = self._get_severity_label(cvss_score or 0)
        if severity in ('CRITICAL', 'HIGH'):
            return 'error'
        if severity in ('MEDIUM', 'LOW'):
            return 'warning'
        return 'note'

    def generate_sarif(self, results: List[Dict]) -> str:
        """Generate SARIF 2.1.0 for CI/code-scanning integrations."""
        rules = []
        rule_index = {}
        sarif_results = []
        artifacts = {}

        for package in results:
            package_name = package.get('name', 'unknown-package')
            package_version = package.get('current_version', '')
            artifact_uri = package.get('dependency_file') or package.get('source_file') or package_name
            artifacts.setdefault(artifact_uri, {'location': {'uri': artifact_uri}})

            for vuln in package.get('vulnerabilities', []):
                vuln_id = self._primary_vuln_id(vuln)
                cvss = vuln.get('cvss_score')
                severity = self._get_severity_label(cvss)
                description = vuln.get('description') or vuln_id
                fixed_version = vuln.get('fixed_version') or 'N/A'
                affected_versions = vuln.get('affected_versions') or 'N/A'
                aliases = vuln.get('aliases') or []
                if isinstance(aliases, str):
                    aliases = [aliases]

                if vuln_id not in rule_index:
                    rule_index[vuln_id] = len(rules)
                    rules.append({
                        'id': vuln_id,
                        'name': vuln_id,
                        'shortDescription': {'text': description[:120]},
                        'fullDescription': {'text': description},
                        'help': {
                            'text': (
                                f"{description}\n\n"
                                f"Severity: {severity} (CVSS {cvss})\n"
                                f"Affected versions: {affected_versions}\n"
                                f"Fixed version: {fixed_version}\n"
                                f"Aliases: {', '.join(aliases) if aliases else 'N/A'}"
                            )
                        },
                        'properties': {
                            'severity': severity,
                            'cvssScore': cvss,
                            'aliases': aliases,
                            'sources': vuln.get('sources', []),
                        }
                    })

                sarif_results.append({
                    'ruleId': vuln_id,
                    'ruleIndex': rule_index[vuln_id],
                    'level': self._sarif_level(cvss),
                    'message': {
                        'text': (
                            f"Package '{package_name}@{package_version}' is vulnerable to "
                            f"{vuln_id}; fixed version: {fixed_version}."
                        )
                    },
                    'locations': [{
                        'physicalLocation': {
                            'artifactLocation': {'uri': artifact_uri}
                        }
                    }],
                    'partialFingerprints': {
                        'package': package_name,
                        'version': package_version,
                        'vulnerability': vuln_id,
                    },
                    'properties': {
                        'package': package_name,
                        'currentVersion': package_version,
                        'ecosystem': package.get('ecosystem'),
                        'severity': severity,
                        'cvssScore': cvss,
                        'fixedVersion': fixed_version,
                        'affectedVersions': affected_versions,
                        'sources': vuln.get('sources', []),
                    }
                })

        sarif = {
            '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
            'version': '2.1.0',
            'runs': [{
                'tool': {
                    'driver': {
                        'name': 'open-cve-scanner',
                        'informationUri': 'https://github.com/rebugui/open-cve-scanner',
                        'version': self._tool_version(),
                        'rules': rules,
                    }
                },
                'artifacts': list(artifacts.values()),
                'results': sarif_results,
            }]
        }

        return json.dumps(sarif, indent=2, ensure_ascii=False)

    def generate_excel(self, results: List[Dict]) -> str:
        """Generate Excel report"""
        try:
            import openpyxl
            from openpyxl.styles import Font, PatternFill, Alignment
            from openpyxl.utils import get_column_letter
        except ImportError:
            print("Warning: openpyxl not installed, falling back to CSV")
            return self.generate_csv(results)

        wb = openpyxl.Workbook()

        # Summary sheet
        ws_summary = wb.active
        ws_summary.title = 'Summary'

        # Header
        headers = ['Package Name', 'Current Version', 'Latest Version', 'Ecosystem',
                   'Total CVEs', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'Urgency']

        for col, header in enumerate(headers, 1):
            cell = ws_summary.cell(row=1, column=col, value=header)
            cell.font = Font(bold=True)
            cell.fill = PatternFill(start_color='CCCCCC', end_color='CCCCCC', fill_type='solid')

        # Data
        for row, result in enumerate(results, 2):
            ws_summary.cell(row=row, column=1, value=result.get('name', ''))
            ws_summary.cell(row=row, column=2, value=result.get('current_version', ''))
            ws_summary.cell(row=row, column=3, value=result.get('latest_version', ''))
            ws_summary.cell(row=row, column=4, value=result.get('ecosystem', ''))
            ws_summary.cell(row=row, column=5, value=result.get('total_cves', 0))

            summary = result.get('severity_summary', {})
            ws_summary.cell(row=row, column=6, value=summary.get('CRITICAL', 0))
            ws_summary.cell(row=row, column=7, value=summary.get('HIGH', 0))
            ws_summary.cell(row=row, column=8, value=summary.get('MEDIUM', 0))
            ws_summary.cell(row=row, column=9, value=summary.get('LOW', 0))

            upgrade = result.get('upgrade_recommendation', {})
            ws_summary.cell(row=row, column=10, value=upgrade.get('urgency', 'LOW'))

        # Adjust column widths
        for col in range(1, 11):
            ws_summary.column_dimensions[get_column_letter(col)].width = 15

        # CVE Detail sheet
        ws_detail = wb.create_sheet('CVE Detail')

        detail_headers = ['Package Name', 'Current Version', 'CVE ID', 'Severity',
                         'CVSS Score', 'Affected Versions', 'Fixed Version',
                         'Description', 'Published Date', 'Sources']

        for col, header in enumerate(detail_headers, 1):
            cell = ws_detail.cell(row=1, column=col, value=header)
            cell.font = Font(bold=True)
            cell.fill = PatternFill(start_color='CCCCCC', end_color='CCCCCC', fill_type='solid')

        row = 2
        for result in results:
            for vuln in result.get('vulnerabilities', []):
                ws_detail.cell(row=row, column=1, value=result.get('name', ''))
                ws_detail.cell(row=row, column=2, value=result.get('current_version', ''))
                ws_detail.cell(row=row, column=3, value=vuln.get('cve_id') or vuln.get('osv_id') or vuln.get('ghsa_id', ''))

                cvss = vuln.get('cvss_score')
                severity = self._get_severity_label(cvss)
                ws_detail.cell(row=row, column=4, value=severity)
                ws_detail.cell(row=row, column=5, value=cvss)
                ws_detail.cell(row=row, column=6, value=vuln.get('affected_versions', ''))
                ws_detail.cell(row=row, column=7, value=vuln.get('fixed_version', ''))
                ws_detail.cell(row=row, column=8, value=vuln.get('description', ''))
                ws_detail.cell(row=row, column=9, value=vuln.get('published_date', ''))
                ws_detail.cell(row=row, column=10, value=', '.join(vuln.get('sources', [])))

                row += 1

        # Adjust column widths
        for col in range(1, 11):
            ws_detail.column_dimensions[get_column_letter(col)].width = 18

        # Upgrade Path sheet
        ws_upgrade = wb.create_sheet('Upgrade Path')

        upgrade_headers = ['Package Name', 'Current Version', 'Minimum Safe Version',
                          'Latest Version', 'Urgency', 'Critical/High Count']

        for col, header in enumerate(upgrade_headers, 1):
            cell = ws_upgrade.cell(row=1, column=col, value=header)
            cell.font = Font(bold=True)
            cell.fill = PatternFill(start_color='CCCCCC', end_color='CCCCCC', fill_type='solid')

        for row, result in enumerate(results, 2):
            ws_upgrade.cell(row=row, column=1, value=result.get('name', ''))
            ws_upgrade.cell(row=row, column=2, value=result.get('current_version', ''))

            upgrade = result.get('upgrade_recommendation', {})
            ws_upgrade.cell(row=row, column=3, value=upgrade.get('minimum_safe_version', ''))
            ws_upgrade.cell(row=row, column=4, value=upgrade.get('latest_version', ''))
            ws_upgrade.cell(row=row, column=5, value=upgrade.get('urgency', ''))
            ws_upgrade.cell(row=row, column=6, value=upgrade.get('critical_high_count', 0))

        # Adjust column widths
        for col in range(1, 7):
            ws_upgrade.column_dimensions[get_column_letter(col)].width = 20

        # Save file (timestamp prefix)
        ts = datetime.now().strftime('%Y%m%d-%H%M%S')
        filename = f"{ts}-cve-scanner-report.xlsx"
        wb.save(filename)

        return filename

    def _csv_rows(self, results: List[Dict]) -> list:
        """Build CSV rows (header + data) shared by string and file generators."""
        header = [
            'Package Name', 'Current Version', 'Latest Version', 'Ecosystem',
            'CVE ID', 'Severity', 'CVSS Score', 'Affected Versions',
            'Fixed Version', 'Description', 'Published Date', 'Sources'
        ]
        rows = [header]
        for result in results:
            for vuln in result.get('vulnerabilities', []):
                rows.append([
                    result.get('name', ''),
                    result.get('current_version', ''),
                    result.get('latest_version', ''),
                    result.get('ecosystem', ''),
                    vuln.get('cve_id') or vuln.get('osv_id') or vuln.get('ghsa_id', ''),
                    self._get_severity_label(vuln.get('cvss_score')),
                    vuln.get('cvss_score', ''),
                    vuln.get('affected_versions', ''),
                    vuln.get('fixed_version', ''),
                    vuln.get('description', ''),
                    vuln.get('published_date', ''),
                    ', '.join(vuln.get('sources', []))
                ])
        return rows

    def generate_csv_string(self, results: List[Dict]) -> str:
        """Generate CSV report as a string (for stdout output)."""
        import io
        buf = io.StringIO()
        writer = csv.writer(buf)
        for row in self._csv_rows(results):
            writer.writerow(row)
        return buf.getvalue()

    def generate_csv(self, results: List[Dict]) -> str:
        """Generate CSV report saved to a file. Returns the filename."""
        ts = datetime.now().strftime('%Y%m%d-%H%M%S')
        filename = f"{ts}-cve-scanner-report.csv"

        with open(filename, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            for row in self._csv_rows(results):
                writer.writerow(row)

        return filename

    def _get_severity_label(self, cvss_score: float) -> str:
        """Get severity label from CVSS score"""
        if cvss_score is None:
            return 'UNKNOWN'
        if cvss_score >= 9.0:
            return 'CRITICAL'
        elif cvss_score >= 7.0:
            return 'HIGH'
        elif cvss_score >= 4.0:
            return 'MEDIUM'
        elif cvss_score > 0:
            return 'LOW'
        return 'NONE'
