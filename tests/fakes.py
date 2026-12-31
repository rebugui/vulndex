"""An HTTP client that answers from functions instead of the network."""

import io
import json
import tarfile

from vulndex.http import HttpClient, Reply, SourceError
from vulndex.scanner import CVEScanner

HOSTS = {
    'api.osv.dev': 'osv',
    'api.github.com': 'github',
    'services.nvd.nist.gov': 'nvd',
    'vulnerability.circl.lu': 'circl',
    'cveawg.mitre.org': 'cve',
    'www.cisa.gov': 'kev',
    'api.first.org': 'epss',
    'packagist.org': 'packagist',
    'codeload.github.com': 'rubysec',
}


class FakeHttp(HttpClient):
    """``answers`` maps a service to a function(url, params, body) or to an error code."""

    def __init__(self, **answers):
        super().__init__(max_retries=0)
        # Unlike the others these two answer by default, with nothing in them.
        self.answers = {'packagist': lambda *a: {'advisories': []}, 'rubysec': lambda *a: ruby_archive({}), **answers}
        self.requests = []

    def request(
        self, source, method, url, params=None, json=None, headers=None, timeout=30, limiter=None, binary=False
    ):
        if self.offline:
            raise SourceError(source, 'offline')
        service = HOSTS.get(url.split('/')[2], 'registry')
        self.requests.append((service, url, params, json))
        answer = self.answers.get(service, 'http_404')
        if callable(answer):
            answer = answer(url, params or {}, json or {})
        if isinstance(answer, str):
            raise SourceError(source, answer)
        return answer if isinstance(answer, Reply) else Reply(answer, {}, None)

    def count(self, service):
        return sum(r[0] == service for r in self.requests)


def ruby_archive(files, filler=1000):
    """A copy of ruby-advisory-db: {'gem/ID': text}, padded to a believable size."""
    padding = {f'filler/{n}': '---\ngem: filler\npatched_versions:\n  - ">= 1"\n' for n in range(filler)}
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz', compresslevel=1) as archive:
        for path, text in {**padding, **files}.items():
            entry = tarfile.TarInfo(f'ruby-advisory-db-master/gems/{path}.yml')
            entry.size = len(text.encode())
            archive.addfile(entry, io.BytesIO(text.encode()))
    return buffer.getvalue()


def osv_record(identifier, name='demo', ecosystem='npm', events=(('introduced', '0'), ('fixed', '2.0.0')), **extra):
    affected = {
        'package': {'ecosystem': ecosystem, 'name': name},
        'ranges': [{'type': 'SEMVER', 'events': [{k: v} for k, v in events]}],
    }
    return {
        'id': identifier,
        'modified': '2050-01-01T00:00:00Z',
        'summary': f'About {identifier}',
        'affected': [affected],
        **extra,
    }


def osv_server(records):
    """``records`` maps a package name to the records OSV returns for it."""

    def answer(url, params, body):
        if url.endswith('/query'):
            return {'vulns': records.get(body['package']['name'], [])}
        if url.endswith('/querybatch'):
            return {
                'results': [
                    {
                        'vulns': [
                            {'id': r['id'], 'modified': r['modified']} for r in records.get(q['package']['name'], [])
                        ]
                    }
                    for q in body['queries']
                ]
            }
        identifier = url.rsplit('/', 1)[-1]
        return next(
            (json.loads(json.dumps(r)) for rs in records.values() for r in rs if r['id'] == identifier), 'http_404'
        )

    return answer


def github_record(identifier, name='demo', ecosystem='npm', ranges=('< 2.0.0',), fixed='2.0.0', **extra):
    return {
        'ghsa_id': identifier,
        'cve_id': None,
        'identifiers': [{'type': 'GHSA', 'value': identifier}],
        'severity': 'high',
        'summary': '',
        'references': [],
        'withdrawn_at': None,
        'vulnerabilities': [
            {
                'package': {'ecosystem': ecosystem, 'name': name},
                'vulnerable_version_range': r,
                'first_patched_version': fixed,
            }
            for r in ranges
        ],
        **extra,
    }


def scanner(http, **options):
    options.setdefault('quiet', True)
    return CVEScanner(http=http, **options)
