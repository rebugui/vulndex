"""Data types passed between lookup stages. Nothing here touches the network."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import quote

AFFECTED = 'affected'
NOT_AFFECTED = 'not_affected'
UNDETERMINED = 'undetermined'

COMPLETE = 'complete'
TRUNCATED = 'truncated'
FAILED = 'failed'
SKIPPED = 'skipped'

REQUIRED = 'required'
OPTIONAL = 'optional'
REQUESTED = 'requested'

SOFTWARE = 'software'

# Lower-case spelling -> OSV ecosystem name.
ECOSYSTEMS = {
    'npm': 'npm',
    'pypi': 'PyPI',
    'pip': 'PyPI',
    'maven': 'Maven',
    'go': 'Go',
    'golang': 'Go',
    'crates.io': 'crates.io',
    'cargo': 'crates.io',
    'rubygems': 'RubyGems',
    'gem': 'RubyGems',
    'packagist': 'Packagist',
    'composer': 'Packagist',
    'nuget': 'NuGet',
    'software': SOFTWARE,
}

PURL_TYPES = {
    'npm': 'npm',
    'PyPI': 'pypi',
    'Maven': 'maven',
    'Go': 'golang',
    'crates.io': 'cargo',
    'RubyGems': 'gem',
    'Packagist': 'composer',
    'NuGet': 'nuget',
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace('+00:00', 'Z')


@dataclass(frozen=True)
class Component:
    """One dependency whose identity is fixed enough to query."""

    ecosystem: Optional[str]
    name: str
    version: Optional[str]
    declared: str = ''
    location: Optional[str] = None
    ecosystem_basis: str = 'option'
    constraint: Optional[str] = None
    version_source: Optional[str] = None
    dev: bool = False

    @property
    def key(self) -> tuple[Optional[str], str, Optional[str]]:
        return self.ecosystem, self.name, self.version

    @property
    def purl(self) -> Optional[str]:
        kind = PURL_TYPES.get(self.ecosystem or '')
        if not kind:
            return None
        path = self.name.replace(':', '/') if kind == 'maven' else self.name
        if kind in ('pypi', 'composer'):  # the specification wants these in lower case
            path = path.lower()
        if kind == 'pypi':
            path = path.replace('_', '-')
        version = f'@{quote(self.version, safe="")}' if self.version else ''
        return f'pkg:{kind}/{quote(path, safe="/")}{version}'


@dataclass(frozen=True)
class InputIssue:
    """A declaration that could not be turned into a queryable component.

    ``blocking`` issues mean a third-party dependency was left unassessed because its
    identity is unknown. The others are entries no advisory source covers. ``component``
    carries what is known when only the version is missing.
    """

    code: str
    declared: str
    location: Optional[str] = None
    name: Optional[str] = None
    detail: Optional[str] = None
    blocking: bool = True
    component: Optional[Component] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            'code': self.code,
            'name': self.name,
            'declared': self.declared,
            'location': self.location,
            'detail': self.detail,
        }


@dataclass(frozen=True)
class Severity:
    source: str
    record_id: str
    system: str  # 'CVSS_V2' | 'CVSS_V3' | 'CVSS_V4' | 'label'
    vector: Optional[str] = None
    score: Optional[float] = None
    label: Optional[str] = None

    def as_dict(self) -> dict[str, Any]:
        return {
            'source': self.source,
            'record_id': self.record_id,
            'system': self.system,
            'vector': self.vector,
            'score': self.score,
            'label': self.label,
        }


@dataclass(frozen=True)
class Evaluation:
    """What one record of one source says about one component."""

    source: str
    record_id: str
    verdict: str
    basis: str
    matched: Optional[str] = None
    fixed_versions: tuple[str, ...] = ()
    reason: Optional[str] = None
    ranges: Optional[str] = None  # every range of the record, for display and candidate checks


@dataclass(frozen=True)
class Advisory:
    """A source record reduced to the fields used for grouping and reporting."""

    source: str
    record_id: str
    evaluation: Evaluation
    aliases: tuple[str, ...] = ()
    related: tuple[str, ...] = ()
    summary: str = ''
    published: Optional[str] = None
    modified: Optional[str] = None
    references: tuple[str, ...] = ()
    severities: tuple[Severity, ...] = ()
    kind: str = 'vulnerability'
    disputed: bool = False
    fetched_at: Optional[str] = None
    query: Optional[dict[str, Any]] = None

    @property
    def identifiers(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys((self.record_id, *self.aliases)))


@dataclass(frozen=True)
class ExcludedRecord:
    source: str
    record_id: str
    reason: str
    aliases: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {'source': self.source, 'record_id': self.record_id, 'reason': self.reason}


@dataclass
class SourceResult:
    source: str
    role: str = REQUIRED
    status: str = COMPLETE
    detail: Optional[str] = None
    advisories: tuple[Advisory, ...] = ()
    excluded: tuple[ExcludedRecord, ...] = ()
    fetched_at: str = field(default_factory=utc_now)
