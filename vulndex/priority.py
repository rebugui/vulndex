"""Known exploitation (CISA KEV) and exploit probability (FIRST EPSS) for findings already made.

Used only with ``--priority``. It orders and explains findings. It never adds or removes one,
and it changes neither the scan status nor the exit code.
"""

from collections.abc import Iterable, Sequence
from typing import Any, NamedTuple, Optional

from .cache import DAY
from .http import HttpClient, SourceError
from .model import utc_now

KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
EPSS_URL = 'https://api.first.org/data/v1/epss'
MAX_IDS = 100


class Priority(NamedTuple):
    kev: Optional[dict[str, dict]]  # None when the catalogue could not be read
    epss: dict[str, dict]
    problems: dict[str, str]


def _kev(http: HttpClient, cache) -> dict[str, dict]:
    stored = cache.get(['KEV', 'v1'], DAY)
    if stored:
        return stored.value
    data = http.get('KEV', KEV_URL, timeout=60).data
    try:
        entries = {
            str(v['cveID']): {'date_added': v['dateAdded'], 'due_date': v.get('dueDate')}
            for v in data['vulnerabilities']
        }
    except (KeyError, TypeError) as error:
        raise SourceError('KEV', 'schema_mismatch') from error
    if not entries:
        raise SourceError('KEV', 'schema_mismatch', 'the catalogue is empty')
    cache.put(['KEV', 'v1'], entries, utc_now())
    return entries


def _epss(http: HttpClient, cache, wanted: Iterable[str]) -> tuple[dict[str, dict], Optional[str]]:
    found: dict[str, dict] = {}
    missing = []
    for identifier in sorted(wanted):
        stored = cache.get(['EPSS', 'v1', identifier], DAY)
        if not stored:
            missing.append(identifier)
        elif stored.value:
            found[identifier] = stored.value
    for start in range(0, len(missing), MAX_IDS):
        chunk = missing[start : start + MAX_IDS]
        try:
            data = http.get('EPSS', EPSS_URL, params={'cve': ','.join(chunk), 'limit': MAX_IDS}).data
            scores: dict[str, Any] = {
                str(e['cve']): {
                    'probability': float(e['epss']),
                    'percentile': float(e['percentile']),
                    'date': e['date'],
                }
                for e in data['data']
            }
        except SourceError as error:
            return found, error.code
        except (KeyError, TypeError, ValueError):
            return found, 'schema_mismatch'
        for identifier in chunk:
            cache.put(['EPSS', 'v1', identifier], scores.get(identifier), utc_now())
        found.update({i: s for i, s in scores.items() if i in chunk})
    return found, None


def look_up(http: HttpClient, cache, identifiers: Iterable[str]) -> Priority:
    wanted = {i for i in identifiers if i.startswith('CVE-')}
    if not wanted:
        return Priority({}, {}, {})
    problems, kev = {}, None
    try:
        kev = _kev(http, cache)
    except SourceError as error:
        problems['KEV'] = error.code
    epss, problem = _epss(http, cache, wanted)
    if problem:
        problems['EPSS'] = problem
    return Priority(kev, epss, problems)


def add(results: Sequence[dict], priority: Priority) -> None:
    """``kev``: entry, False (not listed) or None (unknown). ``epss``: scores or None (unknown)."""
    for result in results:
        for finding in result.get('vulnerabilities', []):
            ids = [i for i in finding.get('aliases') or [] if i.startswith('CVE-')]
            listed = [priority.kev[i] for i in ids if i in priority.kev] if priority.kev is not None else None
            finding['kev'] = None if listed is None or not ids else listed[0] if listed else False
            scores = [priority.epss[i] for i in ids if i in priority.epss]
            finding['epss'] = max(scores, key=lambda s: s['probability']) if scores else None
        result['priority_status'] = {name: priority.problems.get(name, 'complete') for name in ('KEV', 'EPSS')}
        # Exploited vulnerabilities first. The sort is stable, so the order by CVSS score stays otherwise.
        result.get('vulnerabilities', []).sort(key=lambda v: not v['kev'])
