"""Excel workbook with three sheets."""

from collections.abc import Sequence
from typing import Any

from .csv_report import rows
from .text import clean

SUMMARY = (
    'Package Name',
    'Current Version',
    'Latest Version',
    'Ecosystem',
    'Total CVEs',
    'CRITICAL',
    'HIGH',
    'MEDIUM',
    'LOW',
    'Urgency',
)
DETAIL = (
    'Package Name',
    'Current Version',
    'CVE ID',
    'Severity',
    'CVSS Score',
    'Affected Versions',
    'Fixed Version',
    'Description',
    'Published Date',
    'Sources',
)
UPGRADE = (
    'Package Name',
    'Current Version',
    'Minimum Safe Version',
    'Latest Version',
    'Urgency',
    'Critical/High Count',
)


def workbook(results: list[dict]):
    """Build the workbook. ImportError when openpyxl is not installed."""
    import openpyxl

    book = openpyxl.Workbook()
    summary = []
    for result in results:
        counts = result.get('severity_summary', {})
        summary.append(
            [
                result.get('name', ''),
                result.get('current_version', ''),
                result.get('latest_version', ''),
                result.get('ecosystem', ''),
                result.get('total_cves', 0),
                *(counts.get(level, 0) for level in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
                result.get('upgrade_recommendation', {}).get('urgency', 'LOW'),
            ]
        )
    _sheet(book.active, 'Summary', SUMMARY, summary, 15)
    # The same rows as the CSV report without its columns "Latest Version" and "Ecosystem".
    _sheet(book.create_sheet(), 'CVE Detail', DETAIL, [[*r[:2], *r[4:]] for r in rows(results)[1:]], 18)
    upgrades = []
    for result in results:
        upgrade = result.get('upgrade_recommendation', {})
        upgrades.append(
            [
                result.get('name', ''),
                result.get('current_version', ''),
                upgrade.get('minimum_safe_version', ''),
                upgrade.get('latest_version', ''),
                upgrade.get('urgency', ''),
                upgrade.get('critical_high_count', 0),
            ]
        )
    _sheet(book.create_sheet(), 'Upgrade Path', UPGRADE, upgrades, 20)
    return book


def _sheet(sheet, title: str, header: Sequence[str], table: list[list[Any]], width: int) -> None:
    from openpyxl.styles import Font, PatternFill
    from openpyxl.utils import get_column_letter

    sheet.title = title
    for column, text in enumerate(header, 1):
        cell = sheet.cell(row=1, column=column, value=text)
        cell.font = Font(bold=True)
        cell.fill = PatternFill(start_color='CCCCCC', end_color='CCCCCC', fill_type='solid')
        sheet.column_dimensions[get_column_letter(column)].width = width
    for number, values in enumerate(table, 2):
        for column, value in enumerate(values, 1):
            text = isinstance(value, str)
            cell = sheet.cell(row=number, column=column, value=clean(value)[:32767] if text else value)
            if text:
                cell.data_type = 's'  # never a formula, even when the text starts with "="
