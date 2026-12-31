"""Request parameters, paging and completeness of the OSV and GitHub clients."""

import json

import pytest
import requests

from open_cve_scanner import cli
from scripts.cve_sources.github_advisory import GitHubAdvisoryClient
from scripts.cve_sources.osv_api import OSVClient


class Reply:
    def __init__(self, body, link=None, status=200):
        self.body, self.status_code = body, status
        self.links = {'next': {'url': link, 'rel': 'next'}} if link else {}

    def json(self):
        return self.body

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.HTTPError(f'{self.status_code} error')


class Session:
    """Answers from a list and records every request."""

    def __init__(self, replies):
        self.replies, self.requests, self.headers = list(replies), [], {}

    def _next(self, **request):
        self.requests.append(json.loads(json.dumps(request)))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    def get(self, url, params=None, timeout=None):
        return self._next(url=url, params=params)

    def post(self, url, json=None, timeout=None):
        return self._next(url=url, json=json)


# Field names and types follow the example response in the GitHub REST documentation.
def advisory(number, name='demo', ecosystem='npm', **extra):
    return {
        'ghsa_id': f'GHSA-0000-0000-{number:04}',
        'cve_id': f'CVE-2050-{number:04}',
        'summary': 'Synthetic advisory',
        'description': 'Text',
        'severity': 'high',
        'identifiers': [{'type': 'CVE', 'value': f'CVE-2050-{number:04}'}],
        'references': ['https://example.invalid/a', 'https://example.invalid/b'],
        'published_at': '2050-01-02T00:00:00Z',
        'updated_at': '2050-01-03T00:00:00Z',
        'withdrawn_at': None,
        'vulnerabilities': [
            {
                'package': {'ecosystem': ecosystem, 'name': 'other'},
                'vulnerable_version_range': '< 99',
                'first_patched_version': '99.0.0',
                'vulnerable_functions': [],
            },
            {
                'package': {'ecosystem': ecosystem, 'name': name},
                'vulnerable_version_range': '< 1.9.0',
                'first_patched_version': '1.9.0',
                'vulnerable_functions': [],
            },
            {
                'package': {'ecosystem': ecosystem, 'name': name},
                'vulnerable_version_range': '>= 2.0.0, < 2.6.0',
                'first_patched_version': '2.6.0',
                'vulnerable_functions': [],
            },
        ],
        'cvss': {'vector_string': None, 'score': 0.0},
        **extra,
    }


def github(replies):
    client = GitHubAdvisoryClient(quiet=True, max_retries=0)
    client.raise_on_failure = True
    client.session = Session(replies)
    return client


def osv(replies):
    client = OSVClient(quiet=True, max_retries=0)
    client.raise_on_failure = True
    client.session = Session(replies)
    return client


class TestGitHub:
    def test_documented_fields_and_parameters(self):
        client = github([Reply([advisory(1)])])
        [found] = client.search_advisories('demo', 'npm')
        assert client.session.requests[0]['params'] == {'ecosystem': 'npm', 'affects': 'demo', 'per_page': 100}
        assert found['fixed_version'] == '1.9.0'
        assert found['affected_versions'] == '< 1.9.0 | >= 2.0.0, < 2.6.0'  # independent ranges stay alternatives
        assert found['references'][:2] == ['https://example.invalid/a', 'https://example.invalid/b']
        assert found['cvss_score'] is None  # a missing score is not a score of zero

    def test_all_pages_are_combined(self):
        following = 'https://api.github.com/advisories?after=x'
        client = github([Reply([advisory(1)], following), Reply([advisory(2)])])
        found = client.search_advisories('demo', 'npm')
        assert [f['cve_id'] for f in found] == ['CVE-2050-0001', 'CVE-2050-0002']
        assert found.status == 'complete'
        assert client.session.requests[1] == {'url': following, 'params': None}

    def test_ignored_filter_is_a_failure(self):
        client = github([Reply([advisory(1, name='unrelated')])])
        with pytest.raises(RuntimeError) as error:
            client.search_advisories('demo', 'npm')
        assert error.value.code == 'filter_not_applied'

    @pytest.mark.parametrize(
        'link',
        [
            'https://example.invalid/advisories?after=x',
            'http://api.github.com/advisories?after=x',
            'https://api.github.com@example.invalid/x',
            'https://api.github.com.example.invalid/x',
        ],
    )
    def test_links_to_other_hosts_are_not_followed(self, link):
        client = github([Reply([advisory(1)], link)])
        found = client.search_advisories('demo', 'npm')
        assert len(client.session.requests) == 1
        assert (len(found), found.status) == (1, 'truncated')

    def test_withdrawn_advisories_are_not_reported(self):
        client = github([Reply([advisory(1, withdrawn_at='2050-02-01T00:00:00Z'), advisory(2)])])
        assert [f['cve_id'] for f in client.search_advisories('demo', 'npm')] == ['CVE-2050-0002']

    def test_failed_later_page_keeps_results_but_not_completeness(self):
        client = github([Reply([advisory(1)], 'https://api.github.com/advisories?after=x'), Reply(None, status=500)])
        found = client.search_advisories('demo', 'npm')
        assert (len(found), found.status) == (1, 'truncated')


QUERY = {'package': {'name': 'demo', 'ecosystem': 'npm'}, 'version': '1.0.0'}


def vulns(*ids, token=None):
    page = {'vulns': [{'id': i, 'aliases': [], 'affected': []} for i in ids]} if ids else {}
    return dict(page, next_page_token=token) if token else page


class TestOsv:
    def test_pages_including_an_empty_one(self):
        client = osv([Reply(vulns('A', token='t1')), Reply(vulns(token='t2')), Reply(vulns('B'))])
        found = client.query('demo', '1.0.0', 'npm')
        assert ([f['osv_id'] for f in found], found.status) == (['A', 'B'], 'complete')
        assert [r['json'].get('page_token') for r in client.session.requests] == [None, 't1', 't2']

    def test_repeated_token_is_truncated(self):
        client = osv([Reply(vulns('A', token='t1')), Reply(vulns('B', token='t1'))])
        found = client.query('demo', '1.0.0', 'npm')
        assert (len(found), found.status) == (2, 'truncated')

    def test_batch_continues_only_unfinished_queries(self):
        client = osv(
            [
                Reply({'results': [vulns('A'), vulns('B', token='t1'), vulns()]}),
                Reply({'results': [vulns('C')]}),
            ]
        )
        queries = [dict(QUERY, version=v) for v in ('1', '2', '3')]
        grouped = client.query_batch_grouped(queries)
        assert [[v['osv_id'] for v in g] for g in grouped] == [['A'], ['B', 'C'], []]
        assert client.session.requests[1]['json']['queries'] == [dict(queries[1], page_token='t1')]

    def test_batch_token_problems_only_affect_their_query(self):
        client = osv(
            [
                Reply({'results': [vulns('A'), vulns('B', token='t1')]}),
                Reply({'results': [vulns('C', token='t1')]}),
            ]
        )
        grouped = client.query_batch_grouped([QUERY, QUERY])
        assert [g.status for g in grouped] == ['complete', 'truncated']

    def test_large_batches_are_split(self):
        client = osv([Reply({'results': [{}] * 1000}), Reply({'results': [{}]})])
        assert len(client.query_batch_grouped([QUERY] * 1001)) == 1001


@pytest.mark.parametrize('prog', ['vulndex scan', 'cve-scanner'])
@pytest.mark.parametrize(
    'environment, options, expected',
    [
        ({'NVD_API_KEY': 'env-nvd', 'GITHUB_TOKEN': 'env-gh'}, [], ('env-nvd', 'env-gh')),
        ({}, ['--nvd-key', 'opt-nvd', '--github-token', 'opt-gh'], ('opt-nvd', 'opt-gh')),
        ({'NVD_API_KEY': 'env-nvd', 'GITHUB_TOKEN': 'env-gh'}, ['--github-token', 'opt-gh'], ('env-nvd', 'opt-gh')),
    ],
)
def test_keys_from_environment_and_options(monkeypatch, capsys, prog, environment, options, expected):
    for name in ('NVD_API_KEY', 'GITHUB_TOKEN'):
        monkeypatch.delenv(name, raising=False)
    for name, value in environment.items():
        monkeypatch.setenv(name, value)
    scanners = []

    def scan(scanner, *args, **kwargs):
        scanners.append(scanner)
        raise RuntimeError('offline')

    monkeypatch.setattr(cli.CVEScanner, 'scan_package', scan)
    with pytest.raises(SystemExit):
        cli.run(['demo', '1.0.0', *options], prog)
    [scanner] = scanners
    assert scanner.nvd.headers == {'apiKey': expected[0]}
    assert scanner.github.headers['Authorization'] == f'Bearer {expected[1]}'
    output = ''.join(capsys.readouterr())
    assert not any(key in output for key in expected)
