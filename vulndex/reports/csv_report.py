"""CSV report: one row per vulnerability, CRLF line ends."""

import csv
import io
from typing import Any

from .text import severity_label, spreadsheet_value, vulnerability_id

HEADER = (
    'Package Name',
    'Current Version',
    'Latest Version',
    'Ecosystem',
    'CVE ID',
    'Severity',
    'CVSS Score',
    'Affected Versions',
    'Fixed Version',
    'Description',
    'Published Date',
    'Sources',
)


def rows(results: list[dict]) -> list[list[Any]]:
    table = [list(HEADER)]
    for result in results:
        for item in result.get('vulnerabilities', []):
            table.append(
                [
                    result.get('name', ''),
                    result.get('current_version', ''),
                    result.get('latest_version', ''),
                    result.get('ecosystem', ''),
                    vulnerability_id(item),
                    severity_label(item),
                    item.get('cvss_score', ''),
                    item.get('affected_versions', ''),
                    item.get('fixed_version', ''),
                    item.get('description', ''),
                    item.get('published_date', ''),
                    ', '.join(item.get('sources', [])),
                ]
            )
    return table


def render(results: list[dict]) -> str:
    buffer = io.StringIO(newline='')
    csv.writer(buffer, lineterminator='\r\n').writerows([spreadsheet_value(v) for v in row] for row in rows(results))
    return buffer.getvalue()
