"""JSON report and its short form for agents and scripts."""

import json
from datetime import datetime, timezone
from typing import Any, Optional

from .text import severity_label, vulnerability_id

SCHEMA_VERSION = '1.1'  # 1.0: reports without this field. Minor versions only add fields.


def _dump(packages: list[dict], version: str, now: datetime, extra: dict[str, Any]) -> str:
    report = {
        'report_metadata': {
            'generated_at': now.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'tool': 'vulndex',
            'version': version,
            'schema_version': SCHEMA_VERSION,
        },
        **{key: value for key, value in extra.items() if value},
        'packages': packages,
    }
    return json.dumps(report, indent=2, ensure_ascii=False)


def render(
    results: list[dict],
    version: str,
    now: datetime,
    input_issues: Optional[list[dict]] = None,
    policy: Optional[dict] = None,
) -> str:
    return _dump(results, version, now, {'input_issues': input_issues, 'policy': policy})


def render_summary(
    results: list[dict],
    version: str,
    now: datetime,
    input_issues: Optional[list[dict]] = None,
    policy: Optional[dict] = None,
) -> str:
    """Status, counts, identifiers and versions only. ``omitted`` says what was left out."""
    omitted = ['description', 'references', 'evidence', 'affected_versions', 'candidate_assessments']
    extra = {'omitted': omitted, 'input_issues': input_issues, 'policy': policy}
    return _dump([_summary(r) for r in results], version, now, extra)


def _identifier(vulnerability: dict) -> Optional[str]:
    return vulnerability.get('canonical_id') or vulnerability_id(vulnerability, None)


def _summary(result: dict) -> dict:
    fields = (
        'name',
        'current_version',
        'latest_version',
        'ecosystem',
        'scan_status',
        'source_status',
        'source_details',
        'errors',
        'error_codes',
        'priority_status',
        'total_cves',
    )
    summary = {field: result.get(field) for field in fields if field in result}
    summary['minimum_safe_version'] = (result.get('upgrade_recommendation') or {}).get('minimum_safe_version')
    summary['vulnerabilities'] = [
        {
            'id': _identifier(v),
            'severity': severity_label(v),
            'cvss_score': v.get('cvss_score'),
            'fixed_version': v.get('fixed_version'),
            **({'conflict': True} if v.get('conflict') else {}),
            **({'kind': 'malware'} if v.get('kind') == 'malware' else {}),
            **{key: v[key] for key in ('kev', 'epss') if key in v},
        }
        for v in result.get('vulnerabilities', [])
    ]
    summary['undetermined'] = [
        {'id': u['canonical_id'], 'reason': u.get('reason')} for u in result.get('undetermined') or []
    ]
    if result.get('suppressed_vulnerabilities'):
        # Without them a package with ignored findings would look like one without any.
        summary['suppressed_vulnerabilities'] = [{'id': _identifier(v)} for v in result['suppressed_vulnerabilities']]
    return summary
