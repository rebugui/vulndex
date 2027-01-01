"""Coordinate a scan: identify, look up, evaluate, summarise."""

import sys
from collections.abc import Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from typing import Callable, ClassVar, Optional

from . import priority
from . import results as reporting
from .cache import DiskCache, NoCache
from .http import HttpClient, SourceError
from .identify import identify
from .model import (
    COMPLETE,
    FAILED,
    OPTIONAL,
    REQUESTED,
    REQUIRED,
    SKIPPED,
    SOFTWARE,
    TRUNCATED,
    Component,
    InputIssue,
    SourceResult,
)
from .parsers import parse_file
from .registry import Registry
from .reports import ReportGenerator
from .software import INCOMPLETE, find
from .sources import cverecord, nvd, osv
from .sources.community import PackagistSource, RubySecSource
from .sources.cverecord import CveRecordSource
from .sources.github import GitHubSource
from .sources.nvd import NvdSource
from .sources.osv import OsvSource

__all__ = ['CVEScanner', 'ReportGenerator', 'ScanResults', 'main']

SCAN_TIME_LIMIT = 900.0  # seconds; whatever is missing then is reported as failed
Key = tuple[Optional[str], str, Optional[str]]


class ScanResults(list):
    """Package results of one file, plus the entries of the file that no source covers."""

    def __init__(self, packages: Iterable[dict] = (), input_issues: Iterable[dict] = ()):
        super().__init__(packages)
        self.input_issues = list(input_issues)


class CVEScanner:
    SEVERITY_LEVELS: ClassVar[dict] = {
        'CRITICAL': (9.0, 10.0),
        'HIGH': (7.0, 8.9),
        'MEDIUM': (4.0, 6.9),
        'LOW': (0.1, 3.9),
        'NONE': (0.0, 0.0),
    }

    def __init__(
        self,
        cache_enabled: bool = True,
        api_keys: Optional[dict[str, str]] = None,
        quiet: bool = False,
        max_retries: int = 3,
        cross_check: Sequence[str] = (),
        offline: bool = False,
        max_database_age: Optional[float] = None,
        use_llm: bool = False,
        with_priority: bool = False,
        http: Optional[HttpClient] = None,
    ):
        keys = api_keys or {}
        self.quiet = quiet
        self.offline = offline
        self.max_database_age = max_database_age
        self.use_llm = use_llm and not offline
        self.with_priority = with_priority and not offline
        self.cache = DiskCache() if cache_enabled and not offline else NoCache()
        self.http = http or HttpClient(max_retries=max_retries, offline=offline)
        self.registry = Registry(self.http, self.cache)
        self.osv = OsvSource(self.http, self.cache)
        self.github = GitHubSource(self.http, self.cache, keys.get('github'))
        self.nvd = NvdSource(self.http, self.cache, keys.get('nvd'))
        self.cve_records = CveRecordSource(self.http, self.cache, self.nvd)
        self.github_role = REQUESTED if 'github' in cross_check else OPTIONAL
        self.use_github = bool(keys.get('github')) or self.github_role == REQUESTED

    def _log(self, message: str, level: str = 'info') -> None:
        if not self.quiet:
            print(f'[{level.upper()}] {message}', file=sys.stderr)

    # --- entry points --------------------------------------------------------------------------

    def scan_package(
        self,
        package_name: str,
        version: Optional[str] = None,
        ecosystem: Optional[str] = None,
        severity_filter: Optional[list[str]] = None,
    ) -> dict:
        self._start()
        identity = identify(package_name, version, ecosystem, self.registry, self._suggester())
        if identity.error:
            return reporting.failed_result(identity.component, identity.error, identity.detail or identity.error)
        [result] = self._scan([identity.component])
        return self._filtered(result, severity_filter)

    def scan_software(self, software_name: str, version: str, severity_filter: Optional[list[str]] = None) -> dict:
        return self.scan_package(software_name, version, SOFTWARE, severity_filter)

    def scan_file(self, file_path: str, severity_filter: Optional[list[str]] = None) -> ScanResults:
        self._start()
        parsed = parse_file(file_path)
        locations: dict[Key, list[str]] = {}
        unique: dict[Key, Component] = {}
        for component in parsed.components:
            unique.setdefault(component.key, component)
            locations.setdefault(component.key, []).append(component.location or '')
        packages = []
        for component, result in zip(unique.values(), self._scan(list(unique.values()))):
            result['locations'] = list(dict.fromkeys(locations[component.key]))
            packages.append(self._from_file(result, component, file_path))
        for issue in parsed.issues:
            if issue.blocking:
                packages.append(self._unresolved(issue, file_path))
        others = [issue.as_dict() for issue in parsed.issues if not issue.blocking]
        if others:
            self._log(f'{len(others)} local or non-registry dependencies were not checked', 'warning')
        return ScanResults([self._filtered(p, severity_filter) for p in packages], others)

    def _start(self) -> None:
        self.http.deadline = self.http.clock() + SCAN_TIME_LIMIT
        self.cache.prune()

    @staticmethod
    def _from_file(result: dict, component: Component, file_path: str) -> dict:
        result.update(
            dependency_file=file_path,
            constraint=component.constraint,
            version_source=component.version_source,
        )
        if component.dev:
            result['dev'] = True
        return result

    def _unresolved(self, issue: InputIssue, file_path: str) -> dict:
        component = issue.component or Component(None, issue.name or issue.declared, None, issue.declared)
        constraint = component.constraint or '*'
        if issue.code == 'version_unresolved':
            message = f'Installed version unresolved for {component.name} ({constraint})'
        else:
            message = f'Could not read {issue.declared!r} in {issue.location}'
        if issue.detail:
            message += f': {issue.detail}'
        result = reporting.failed_result(component, issue.code, message)
        result['input_issues'] = [issue.as_dict()]
        result['locations'] = [issue.location]
        return self._from_file(result, component, file_path)

    # --- lookup --------------------------------------------------------------------------------

    def _suggester(self) -> Optional[Callable[[str], Optional[str]]]:
        if not self.use_llm:
            return None
        from .llm import LLMEcosystemDetector

        return LLMEcosystemDetector(quiet=self.quiet).detect

    def _scan(self, components: Sequence[Component]) -> list[dict]:
        packages = [c for c in components if c.ecosystem != SOFTWARE]
        sources: dict[Key, list[SourceResult]] = {}
        latest: dict[Key, Optional[str]] = {}
        if packages:
            sources, latest = self._look_up_packages(packages)
        for component in components:
            if component.ecosystem == SOFTWARE:
                sources[component.key] = self._look_up_software(component)
        self._add_missing_severities(sources)
        self._report_optional_failures(sources)
        results = []
        for component in components:
            result = reporting.package_result(component, sources[component.key], latest.get(component.key))
            if component.ecosystem == SOFTWARE:
                product = find(component.name)
                result.update(vendor=product.vendor, product=product.product, software_type=product.type)
            results.append(result)
        if self.with_priority:
            self._add_priority(results)
        return results

    def _add_priority(self, results: Sequence[dict]) -> None:
        identifiers = {i for r in results for v in r['vulnerabilities'] for i in v['aliases']}
        found = priority.look_up(self.http, self.cache, identifiers)
        priority.add(results, found)
        for source, code in found.problems.items():
            self._log(f'{source} could not be read ({code}); findings and status do not depend on it', 'warning')

    def _look_up_packages(self, packages: Sequence[Component]):
        if self.offline:
            from .database import LocalSource

            local = LocalSource(max_age=self.max_database_age, warn=lambda m: self._log(m, 'warning'))
            return {key: [result] for key, result in local.lookup(packages).items()}, {}

        with ThreadPoolExecutor(5) as executor:
            community = [
                executor.submit(source(self.http, self.cache).lookup, [c for c in packages if c.ecosystem == ecosystem])
                for ecosystem, source in (('Packagist', PackagistSource), ('RubyGems', RubySecSource))
            ]
            from_osv = executor.submit(self.osv.lookup, packages)
            other = executor.submit(self.github.lookup, packages, self.github_role) if self.use_github else None
            newest = executor.submit(self.registry.lookup_many, [(c.ecosystem, c.name, c.version) for c in packages])
        second = other.result() if other else self.github.skipped(packages)
        latest = {key: found.release.latest for key, found in newest.result().items() if found.release}
        sources = {key: [result, second[key]] for key, result in from_osv.result().items()}
        for answer in community:
            for key, result in answer.result().items():
                sources[key].append(result)
        return sources, latest

    def _look_up_software(self, component: Component) -> list[SourceResult]:
        software = find(component.name).of_release(component.version)
        if self.offline:
            return [SourceResult(nvd.NAME, REQUIRED, FAILED, 'offline_unsupported')]
        with ThreadPoolExecutor(2) as executor:
            nvd_answer = executor.submit(self.nvd.lookup, software, component.version)
            if software.name == 'golang':
                go_answer = executor.submit(self._look_up_go_release, component.version)
                return [nvd_answer.result(), go_answer.result()]
            if not software.cve_products:
                skipped = SourceResult(cverecord.NAME, OPTIONAL, SKIPPED, 'publisher_names_unknown')
                answer = nvd_answer.result()
                if software.name in INCOMPLETE and answer.status == COMPLETE:
                    answer = replace(answer, status=TRUNCATED, detail=INCOMPLETE[software.name])
                return [answer, skipped]
            candidates = executor.submit(self.cve_records.candidates, software)
            first = nvd_answer.result()
            # The issuer's record may settle what the NVD ranges left open, or contradict them.
            return [first, self.cve_records.lookup(software, component.version, first, candidates.result())]

    def _look_up_go_release(self, version: str) -> SourceResult:
        """The Go project files its own CVEs in OSV, per part of the release."""
        parts = [Component('Go', name, version) for name in ('stdlib', 'toolchain')]
        return osv.merge(list(self.osv.lookup(parts).values()))

    def _add_missing_severities(self, sources: dict[Key, list[SourceResult]]) -> None:
        """Ask NVD once for every CVE that no source rated. Failure leaves the severity unknown."""
        from .grouping import group

        if self.offline:
            return
        unrated = set()
        for results in sources.values():
            for finding in group([a for r in results for a in r.advisories]):
                if finding.verdict == 'affected' and not finding.severities:
                    unrated |= {i for i in finding.identifiers if i.startswith('CVE-')}
        if not unrated:
            return
        try:
            found = self.nvd.by_id(sorted(unrated))
        except SourceError as error:
            self._log(f'{len(unrated)} severities could not be looked up in NVD ({error.code})', 'warning')
            return
        ratings = {identifier: nvd.severities(cve) for identifier, (cve, _) in found.items()}
        for results in sources.values():
            for position, result in enumerate(results):
                results[position] = replace(
                    result,
                    advisories=tuple(
                        replace(a, severities=tuple(s for i in a.identifiers for s in ratings.get(i, ())))
                        if not a.severities
                        else a
                        for a in result.advisories
                    ),
                )

    def _report_optional_failures(self, sources: dict[Key, list[SourceResult]]) -> None:
        problems: dict[tuple[str, str], int] = {}
        for results in sources.values():
            for result in results:
                if result.role == OPTIONAL and result.status in (FAILED, TRUNCATED):
                    key = result.source, result.detail or result.status
                    problems[key] = problems.get(key, 0) + 1
        for (source, reason), count in problems.items():
            self._log(
                f'Optional source {source} was incomplete for {count} package(s): {reason}; '
                'the result does not depend on it',
                'warning',
            )

    # --- filters and policy --------------------------------------------------------------------

    def _filtered(self, result: dict, severity_filter: Optional[list[str]]) -> dict:
        if severity_filter:
            result['vulnerabilities'] = self.filter_by_severity(result['vulnerabilities'], severity_filter)
            self._recalculate_result_summary(result)
        return result

    def filter_by_severity(self, cves: list[dict], severity_filter: Optional[list[str]]) -> list[dict]:
        """Select only explicitly requested severity labels."""
        if not severity_filter or 'ALL' in severity_filter:
            return cves
        return [cve for cve in cves if reporting.finding_severity(cve) in severity_filter]

    def _get_upgrade_recommendation(self, cves, current_version, latest_version, ecosystem=None, name='') -> dict:
        return reporting.upgrade_recommendation(cves, current_version, latest_version, ecosystem, name)

    def _recalculate_result_summary(self, result: dict) -> None:
        if result.get('scan_status') == 'failed':
            return
        vulnerabilities = result.get('vulnerabilities', [])
        result['total_cves'] = len(vulnerabilities)
        result['severity_summary'] = reporting.severity_summary(vulnerabilities)
        result['upgrade_recommendation'] = self._get_upgrade_recommendation(
            vulnerabilities,
            result.get('current_version') or '',
            result.get('latest_version'),
            result.get('ecosystem'),
            result.get('name') or '',
        )

    @staticmethod
    def _load_ignore_file(ignore_file: str) -> set:
        lines = Path(ignore_file).read_text(encoding='utf-8-sig').splitlines()
        return {text for text in (line.split('#', 1)[0].strip().lower() for line in lines) if text}

    def apply_ignore_file(self, results: list[dict], ignore_file: str) -> list[dict]:
        """Suppress by any identifier of a finding, globally or as 'package:identifier'."""
        suppressions = self._load_ignore_file(ignore_file)
        for result in results if suppressions else ():
            package = str(result.get('name') or '').lower()
            for field, target in (
                ('vulnerabilities', 'suppressed_vulnerabilities'),
                ('undetermined', 'suppressed_undetermined'),
            ):
                kept, suppressed = [], []
                for vulnerability in result.get(field, []):
                    ids = [i.lower() for i in reporting.identifiers(vulnerability)]
                    matches = any(i in suppressions or f'{package}:{i}' in suppressions for i in ids)
                    (suppressed if matches else kept).append(vulnerability)
                if suppressed:
                    result[field], result[target] = kept, suppressed
            if result.get('suppressed_vulnerabilities'):
                self._recalculate_result_summary(result)
        return results

    def policy_failures(self, results: list[dict], fail_on: Optional[str]) -> list[dict]:
        """Vulnerabilities at or above the threshold. Malware always counts."""
        if not fail_on:
            return []
        threshold = reporting.RANKS[fail_on.upper()]
        failures = []
        for result in results:
            for vulnerability in result.get('vulnerabilities', []):
                severity = reporting.finding_severity(vulnerability)
                if reporting.RANKS.get(severity, 0) >= threshold or vulnerability.get('kind') == 'malware':
                    failures.append(
                        {
                            'package': result.get('name'),
                            'version': result.get('current_version'),
                            'vulnerability': reporting.primary_id(vulnerability),
                            'severity': severity,
                            'cvss_score': vulnerability.get('cvss_score'),
                        }
                    )
        return failures


def main():
    from .cli import legacy_main

    return legacy_main()
