"""Group records of the same vulnerability and reach one verdict per group."""

from collections.abc import Sequence
from dataclasses import dataclass

from .model import AFFECTED, NOT_AFFECTED, UNDETERMINED, Advisory, Severity

SOURCE_ORDER = ('OSV', 'GitHub', 'Packagist', 'RubySec', 'CVE', 'CIRCL', 'NVD')
_CVSS_ORDER = {'CVSS_V4': 0, 'CVSS_V3': 1, 'CVSS_V2': 2, 'label': 3}


def id_rank(identifier: str) -> tuple[int, str]:
    prefix = identifier.split('-', 1)[0].upper()
    return {'CVE': 0, 'GHSA': 1}.get(prefix, 2), identifier


def record_order(advisory: Advisory) -> tuple:
    source = advisory.source
    return SOURCE_ORDER.index(source) if source in SOURCE_ORDER else len(SOURCE_ORDER), id_rank(advisory.record_id)


@dataclass(frozen=True)
class Finding:
    advisories: tuple[Advisory, ...]

    @property
    def identifiers(self) -> list[str]:
        return sorted({i for a in self.advisories for i in a.identifiers}, key=id_rank)

    @property
    def canonical_id(self) -> str:
        return self.identifiers[0]

    @property
    def alias_conflict(self) -> bool:
        return sum(i.upper().startswith('CVE-') for i in self.identifiers) > 1

    @property
    def verdict(self) -> str:
        verdicts = {a.evaluation.verdict for a in self.advisories}
        for verdict in (AFFECTED, UNDETERMINED):
            if verdict in verdicts:
                return verdict
        return NOT_AFFECTED

    @property
    def conflict(self) -> bool:
        return {AFFECTED, NOT_AFFECTED} <= {a.evaluation.verdict for a in self.advisories}

    @property
    def severities(self) -> list[Severity]:
        """All scores, the one chosen to represent the finding first."""
        unique = {s for a in self.advisories for s in a.severities}
        return sorted(unique, key=self._severity_order)

    @staticmethod
    def _severity_order(severity: Severity) -> tuple:
        # Issuer of the record, then GitHub, then NVD, then copies. Without a score, a label is better than a vector.
        by_github = severity.source == 'GitHub' or severity.record_id.upper().startswith('GHSA-')
        copied = severity.source in ('Packagist', 'RubySec')
        publisher = 3 if copied else 2 if severity.source == 'NVD' else 1 if by_github else 0
        return (
            severity.score is None,
            severity.label is None,
            publisher,
            _CVSS_ORDER.get(severity.system, 9),
            severity.record_id,
            severity.vector or '',
            severity.label or '',
            -(severity.score or 0),
        )


def group(advisories: Sequence[Advisory]) -> list[Finding]:
    """Union-find over aliases, so the result does not depend on arrival order."""
    parent: dict[str, str] = {}

    def find(item: str) -> str:
        parent.setdefault(item, item)
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    for advisory in advisories:
        first, *rest = (i.upper() for i in advisory.identifiers)
        for other in rest:
            parent[find(other)] = find(first)

    groups: dict[str, list[Advisory]] = {}
    for advisory in advisories:
        groups.setdefault(find(advisory.identifiers[0].upper()), []).append(advisory)
    findings = [Finding(tuple(sorted(members, key=record_order))) for members in groups.values()]
    return sorted(findings, key=lambda f: id_rank(f.canonical_id))
