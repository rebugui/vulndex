"""Advisory titles, package names and paths come from outside: make them safe to display."""

import re
from typing import Any, Optional

from ..results import finding_severity

# Control characters except tab and newline, and characters that reorder or hide text.
_UNSAFE = re.compile('[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u2069\ufeff]')
_FORMULA = ('=', '+', '-', '@', '\t', '\r')
_NPM_SCOPED = re.compile(r'@[\w.~-]+/[\w.~-]+', re.ASCII)


def clean(value: Any) -> str:
    """Remove terminal escapes and other invisible characters."""
    return _UNSAFE.sub('', str(value))


def one_line(value: Any) -> str:
    return re.sub(r'\s*[\r\n\t]+\s*', ' ', _UNSAFE.sub(lambda m: ' ' if m.group() == '\r' else '', str(value))).strip()


def markdown_cell(value: Any) -> str:
    """Keep outside text from ending a table cell, a link or an HTML element."""
    text = one_line(value).replace('\\', '\\\\')
    text = re.sub(r'([|\[\]])', r'\\\1', text)
    return re.sub(r'<(?=[A-Za-z/!?])', r'\\<', text)


def spreadsheet_value(value: Any) -> Any:
    """Text that a spreadsheet would run as a formula gets a leading apostrophe."""
    if not isinstance(value, str):
        return value
    text = clean(value)
    return "'" + text if text.startswith(_FORMULA) and not _NPM_SCOPED.fullmatch(text) else text


def vulnerability_id(vulnerability: dict, default: Optional[str] = '') -> Optional[str]:
    return vulnerability.get('cve_id') or vulnerability.get('osv_id') or vulnerability.get('ghsa_id', default)


def severity_label(vulnerability: dict) -> str:
    return finding_severity(vulnerability)


def exploitation(vulnerability: dict) -> str:
    """KEV and EPSS in words, or nothing when ``--priority`` was not used or found nothing."""
    parts = []
    kev, epss = vulnerability.get('kev'), vulnerability.get('epss')
    if kev:
        due = f', due {kev["due_date"]}' if kev.get('due_date') else ''
        parts.append(f'known exploited (KEV {kev["date_added"]}{due})')
    if epss:
        parts.append(f'EPSS {epss["probability"]:.1%} on {epss["date"]}, percentile {epss["percentile"] * 100:.0f}')
    return '; '.join(parts)
