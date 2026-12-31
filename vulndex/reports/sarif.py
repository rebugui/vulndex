"""SARIF 2.1.0 for code scanning."""

import json

from .text import clean, severity_label


def _level(severity: str) -> str:
    if severity in ('CRITICAL', 'HIGH'):
        return 'error'
    return 'warning' if severity in ('MEDIUM', 'LOW') else 'note'


def _identifier(item: dict) -> str:
    return next(
        (item[k] for k in ('canonical_id', 'cve_id', 'osv_id', 'ghsa_id') if item.get(k)), 'UNKNOWN-VULNERABILITY'
    )


def _rule(identifier: str, item: dict, severity: str) -> dict:
    description = clean(item.get('description') or identifier)
    aliases = item.get('aliases') or []
    aliases = [aliases] if isinstance(aliases, str) else aliases
    return {
        'id': identifier,
        'name': identifier,
        'shortDescription': {'text': description[:120]},
        'fullDescription': {'text': description},
        'help': {
            'text': (
                f'{description}\n\n'
                f'Severity: {severity} (CVSS {item.get("cvss_score")})\n'
                f'Affected versions: {item.get("affected_versions") or "N/A"}\n'
                f'Fixed version: {item.get("fixed_version") or "N/A"}\n'
                f'Aliases: {", ".join(aliases) if aliases else "N/A"}'
            )
        },
        'properties': {
            'severity': severity,
            'cvssScore': item.get('cvss_score'),
            'aliases': aliases,
            'sources': item.get('sources', []),
        },
    }


def render(results: list[dict], version: str) -> str:
    rules, positions, found, artifacts = [], {}, [], {}
    for package in results:
        name, installed = package.get('name', 'unknown-package'), package.get('current_version', '')
        uri = package.get('dependency_file') or package.get('source_file') or name
        artifacts.setdefault(uri, {'location': {'uri': uri}})
        for item in package.get('vulnerabilities', []):
            identifier, severity = _identifier(item), severity_label(item)
            fixed = item.get('fixed_version') or 'N/A'
            if identifier not in positions:
                positions[identifier] = len(rules)
                rules.append(_rule(identifier, item, severity))
            found.append(
                {
                    'ruleId': identifier,
                    'ruleIndex': positions[identifier],
                    'level': _level(severity),
                    'message': {
                        'text': f"Package '{name}@{installed}' is vulnerable to {identifier}; fixed version: {fixed}."
                    },
                    'locations': [{'physicalLocation': {'artifactLocation': {'uri': uri}}}],
                    'partialFingerprints': {'package': name, 'version': installed, 'vulnerability': identifier},
                    'properties': {
                        'package': name,
                        'currentVersion': installed,
                        'ecosystem': package.get('ecosystem'),
                        'severity': severity,
                        'cvssScore': item.get('cvss_score'),
                        'fixedVersion': fixed,
                        'affectedVersions': item.get('affected_versions') or 'N/A',
                        'sources': item.get('sources', []),
                    },
                }
            )
    driver = {
        'name': 'vulndex',
        'informationUri': 'https://github.com/rebugui/vulndex',
        'version': version,
        'rules': rules,
    }
    return json.dumps(
        {
            '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
            'version': '2.1.0',
            'runs': [{'tool': {'driver': driver}, 'artifacts': list(artifacts.values()), 'results': found}],
        },
        indent=2,
        ensure_ascii=False,
    )
