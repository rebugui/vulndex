"""Reports. The modules in this package only read results and return text."""

import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from ..cvss import label
from ..metadata import FALLBACK_VERSION, tool_version
from . import csv_report, excel, json_report, markdown, sarif


class ReportGenerator:
    """Stable interface of 1.x. Adds the current time and writes files in the working directory."""

    FALLBACK_TOOL_VERSION = FALLBACK_VERSION
    SEVERITY_EMOJIS = markdown.EMOJIS

    @staticmethod
    def tool_version() -> str:
        return tool_version()

    def generate_markdown(self, results: list[dict]) -> str:
        return markdown.render(results, datetime.now())

    def generate_json(self, results: list[dict], summary: bool = False, policy: Optional[dict] = None) -> str:
        render = json_report.render_summary if summary else json_report.render
        issues = getattr(results, 'input_issues', None)
        return render(results, self.tool_version(), datetime.now(timezone.utc), issues, policy)

    def generate_sarif(self, results: list[dict]) -> str:
        return sarif.render(results, self.tool_version())

    def generate_csv_string(self, results: list[dict]) -> str:
        return csv_report.render(results)

    def generate_csv(self, results: list[dict]) -> str:
        """Save a CSV file and return its name."""
        filename = self._filename('csv')
        Path(filename).write_bytes(self.generate_csv_string(results).encode('utf-8'))
        return filename

    def generate_excel(self, results: list[dict]) -> str:
        """Save a workbook, or a CSV file without openpyxl, and return its name."""
        try:
            book = excel.workbook(results)
        except ImportError:
            print('Warning: openpyxl not installed, falling back to CSV', file=sys.stderr)
            return self.generate_csv(results)
        filename = self._filename('xlsx')
        book.save(filename)
        return filename

    @staticmethod
    def _filename(extension: str) -> str:
        return f'{datetime.now().strftime("%Y%m%d-%H%M%S")}-vulndex-report.{extension}'

    def _get_severity_label(self, cvss_score: Optional[float]) -> str:
        return label(cvss_score)
