"""Lookup from sources to verdicts, with synthetic answers (acceptance tests A6-A22)."""

import itertools
import json
from urllib.parse import unquote

import pytest

from tests.fakes import FakeHttp, github_record, osv_record, osv_server, ruby_archive, scanner
from vulndex.cache import NoCache
from vulndex.evaluate import evaluate_cpe, evaluate_cve_record, evaluate_github, evaluate_osv
from vulndex.grouping import group
from vulndex.http import Reply
from vulndex.model import Advisory, Component, Evaluation, Severity
from vulndex.registry import Registry
from vulndex.reports import ReportGenerator, terminal

VECTOR = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'


def scan(http, name='demo', version='1.0.0', ecosystem='npm', **options):
    return scanner(http, **options).scan_package(name, version, ecosystem)


class TestRecords:
    def test_withdrawn_record_is_excluded_but_a_valid_alias_stays(self):
        http = FakeHttp(
            osv=osv_server(
                {
                    'demo': [
                        osv_record('GHSA-1', withdrawn='2050-01-01T00:00:00Z', aliases=['CVE-2050-1']),
                        osv_record('PYSEC-1', aliases=['CVE-2050-1']),
                    ]
                }
            )
        )
        result = scan(http)
        assert [v['osv_id'] for v in result['vulnerabilities']] == ['PYSEC-1']
        assert result['excluded_records'] == [{'source': 'OSV', 'record_id': 'GHSA-1', 'reason': 'withdrawn'}]

    def test_grouping_is_independent_of_order(self):
        def advisory(name, aliases=(), related=()):
            return Advisory('OSV', name, Evaluation('OSV', name, 'affected', 'range'), aliases, related)

        records = [advisory('GHSA-1', ('CVE-1',)), advisory('PYSEC-1', ('CVE-1', 'X-1')), advisory('X-1')]
        outcomes = {json.dumps([f.identifiers for f in group(order)]) for order in itertools.permutations(records)}
        assert outcomes == {'[["CVE-1", "GHSA-1", "PYSEC-1", "X-1"]]'}
        assert len(group([advisory('A-1', related=('B-1',)), advisory('B-1')])) == 2

    def test_several_cves_in_one_group_are_kept(self):
        http = FakeHttp(osv=osv_server({'demo': [osv_record('GHSA-1', aliases=['CVE-2050-2', 'CVE-2050-1'])]}))
        [found] = scan(http)['vulnerabilities']
        assert found['alias_conflict'] and found['canonical_id'] == 'CVE-2050-1'
        assert {'CVE-2050-1', 'CVE-2050-2', 'GHSA-1'} == set(found['aliases'])

    def test_malware_is_marked_and_fails_the_policy(self):
        http = FakeHttp(osv=osv_server({'demo': [osv_record('MAL-2050-1')]}))
        instance = scanner(http)
        result = instance.scan_package('demo', '1.0.0', 'npm')
        assert result['vulnerabilities'][0]['kind'] == 'malware'
        assert len(instance.policy_failures([result], 'CRITICAL')) == 1


BRANCHES = {
    '1.8.9': 'affected',
    '1.9.0': 'not_affected',
    '1.9.5': 'not_affected',
    '2.0.0': 'affected',
    '2.5.0': 'affected',
    '2.6.0': 'not_affected',
}


@pytest.mark.parametrize('version, expected', BRANCHES.items())
def test_fix_branches_agree_in_every_notation(version, expected):
    events = [{'introduced': '0'}, {'fixed': '1.9.0'}, {'introduced': '2.0.0'}, {'fixed': '2.6.0'}]
    osv = {
        'id': 'X',
        'affected': [
            {'package': {'ecosystem': 'npm', 'name': 'demo'}, 'ranges': [{'type': 'SEMVER', 'events': events}]}
        ],
    }
    hub = github_record('G', ranges=('< 1.9.0', '>= 2.0.0, < 2.6.0'))
    criteria = 'cpe:2.3:a:demo:demo:*:*:*:*:*:*:*:*'
    cpe = {
        'id': 'CVE-1',
        'configurations': [
            {
                'nodes': [
                    {
                        'operator': 'OR',
                        'cpeMatch': [
                            {'vulnerable': True, 'criteria': criteria, 'versionEndExcluding': '1.9.0'},
                            {
                                'vulnerable': True,
                                'criteria': criteria,
                                'versionStartIncluding': '2.0.0',
                                'versionEndExcluding': '2.6.0',
                            },
                        ],
                    }
                ]
            }
        ],
    }
    assert evaluate_osv(osv, 'npm', 'demo', version).verdict == expected
    assert evaluate_github(hub, 'npm', 'demo', version, 'npm').verdict == expected
    assert evaluate_cpe(cpe, ['a:demo:demo'], version, 'demo').verdict == expected


@pytest.mark.parametrize('year', ['CVE-1999-1', 'CVE-2050-1'])
@pytest.mark.parametrize(
    'text, expected', [('< 3.17.0', 'affected'), ('< not.a.version', 'undetermined'), ('', 'undetermined')]
)
def test_unreadable_or_missing_ranges_are_undetermined(year, text, expected):
    record = github_record('G', ranges=(text,), cve_id=year)
    assert evaluate_github(record, 'npm', 'demo', '1.0.0', 'npm').verdict == expected


def test_conflicting_sources_keep_both_sides():
    http = FakeHttp(
        osv=osv_server({'demo': [osv_record('GHSA-1')]}),
        github=lambda *a: [github_record('GHSA-1', ranges=('< 0.5.0',))],
    )
    [found] = scan(http, cross_check=['github'])['vulnerabilities']
    assert found['conflict'] and [e['verdict'] for e in found['evidence']] == ['affected', 'not_affected']


class TestIdentity:
    @pytest.mark.parametrize(
        'name, path', [('a', '1/a'), ('Ab', '2/ab'), ('abc', '3/a/abc'), ('Serde_json', 'se/rd/serde_json')]
    )
    def test_newest_crate_comes_from_the_cargo_index(self, name, path):
        releases = [('1.0.9', False), ('1.0.10', False), ('2.0.0-rc.1', False), ('1.0.11', True)]
        index = '\n'.join(json.dumps({'name': name, 'vers': v, 'yanked': y}) for v, y in releases)
        http = FakeHttp(registry=lambda url, p, b: index.encode())
        release = Registry(http, NoCache()).lookup('crates.io', name, '1.0.11').release
        assert release == (True, '1.0.10')
        assert http.requests[0][1] == f'https://index.crates.io/{path}'

        index = json.dumps({'name': name, 'vers': '1.0.0', 'yanked': True})
        release = Registry(http, NoCache()).lookup('crates.io', name, '1.0.0').release
        assert release == (True, None)

    def test_similar_names_do_not_choose_an_ecosystem(self):
        versions = {'versions': {'1.0.0': {}}, 'dist-tags': {'latest': '1.0.0'}}

        def registry(url, params, body):
            if 'npmjs' in url:
                return versions
            if 'pypi' in url:
                return {'info': {'version': '1.0.0'}, 'releases': {'1.0.0': []}}
            return 'http_404'

        for name in ('demo-login', 'my-plugin', 'search-engine-x'):
            result = scan(FakeHttp(registry=registry), name, ecosystem=None)
            assert (result['scan_status'], result['error_codes']) == ('failed', ['ecosystem_ambiguous'])
            assert 'npm, PyPI' in result['errors'][0]

        only_npm = FakeHttp(registry=lambda u, p, b: versions if 'npmjs' in u else 'http_404', osv=osv_server({}))
        result = scan(only_npm, 'demo-login', ecosystem=None, cache_enabled=False)
        assert (result['ecosystem'], result['ecosystem_basis']) == ('npm', 'registry')

    @pytest.mark.parametrize(
        'name, version, ecosystem, code',
        [
            ('log4j-core', '2.14.0', 'Maven', 'package_ambiguous'),
            ('x', '1', 'cobol', 'ecosystem_unsupported'),
            ('unheard-of', '1', 'software', 'cpe_unmapped'),
            ('pkg:foo/x@1', None, None, 'invalid_purl'),
            ('demo', '1.0.0', None, 'package_not_found'),
            ('demo', 'latest', 'npm', 'version_unresolved'),
            ('demo', '^1.0.0', 'npm', 'version_unresolved'),
            ('demo', '1.x', 'npm', 'version_unresolved'),
            ('postgresql', 'stable', None, 'version_unresolved'),
            ('demo/x', 'dev-main', 'Packagist', 'version_unresolved'),
        ],
    )
    def test_unidentified_input_fails_with_a_code(self, name, version, ecosystem, code):
        result = scan(FakeHttp(), name, version, ecosystem)
        assert (result['scan_status'], result['total_cves'], result['error_codes']) == ('failed', None, [code])

    @pytest.mark.parametrize(
        'name, version, expected',
        [
            ('@scope/demo', '1.0.0', ('npm', '@scope/demo', '1.0.0')),
            ('org.demo:core', '1.0', ('Maven', 'org.demo:core', '1.0')),
            ('github.com/demo/x', 'v1.0.0', ('Go', 'github.com/demo/x', '1.0.0')),
            ('pkg:npm/%40scope/demo@1.0.0', None, ('npm', '@scope/demo', '1.0.0')),
            ('pkg:maven/org.demo/core@1.0?type=jar', None, ('Maven', 'org.demo:core', '1.0')),
            ('pkg:golang/github.com/demo/x@v1.0.0', None, ('Go', 'github.com/demo/x', '1.0.0')),
        ],
    )
    def test_syntax_and_package_urls(self, name, version, expected):
        result = scan(FakeHttp(osv=osv_server({})), name, version, None)
        assert (result['ecosystem'], result['name'], result['current_version']) == expected
        assert result['scan_status'] == 'complete'

    def test_language_model_needs_an_explicit_option(self, monkeypatch):
        from vulndex import llm

        asked = []
        monkeypatch.setenv('CVE_SCANNER_LLM_API_KEY', 'key')
        monkeypatch.setattr(llm.requests, 'post', lambda *a, **k: asked.append(a))
        scan(FakeHttp(), 'unknown-name', ecosystem=None)
        assert asked == []
        scan(FakeHttp(), 'unknown-name', ecosystem=None, use_llm=True)
        assert len(asked) == 1


class TestPaging:
    """A1-A3 on the engine that the commands use."""

    @staticmethod
    def osv(pages):
        """``pages`` maps (package, token) to (identifiers, next token)."""

        def answer(url, params, body):
            def page(query):
                name = query['package']['name']
                identifiers, token = pages[name, query.get('page_token')]
                records = [osv_record(i, name) for i in identifiers]
                return {'vulns': records, **({'next_page_token': token} if token else {})}

            if url.endswith('/query'):
                return page(body)
            if url.endswith('/querybatch'):
                return {'results': [page(q) for q in body['queries']]}
            identifier = url.rsplit('/', 1)[-1]
            return next(osv_record(i, n) for (n, _), (found, _) in pages.items() for i in found if i == identifier)

        return answer

    @staticmethod
    def found(result):
        return sorted(v['osv_id'] for v in result['vulnerabilities'])

    def test_osv_pages_including_an_empty_one(self):
        pages = {('demo', None): (['X-1'], 'a'), ('demo', 'a'): ([], 'b'), ('demo', 'b'): (['X-2'], None)}
        result = scan(FakeHttp(osv=self.osv(pages)))
        assert (result['scan_status'], self.found(result)) == ('complete', ['X-1', 'X-2'])

    @pytest.mark.parametrize('first', [['X-1'], []])
    def test_repeated_token_is_never_complete(self, first):
        pages = {('demo', None): (first, 'a'), ('demo', 'a'): ([], 'a')}
        result = scan(FakeHttp(osv=self.osv(pages)))
        assert (result['scan_status'], self.found(result)) == ('partial', first)
        assert result['source_status']['OSV'] == 'truncated'

    def test_failure_on_a_later_page_keeps_the_first(self):
        server = self.osv({('demo', None): (['X-1'], 'a')})
        http = FakeHttp(osv=lambda u, p, b: 'http_500' if b.get('page_token') else server(u, p, b))
        result = scan(http)
        assert (result['scan_status'], self.found(result)) == ('partial', ['X-1'])

    def test_batch_continues_only_unfinished_queries(self, tmp_path):
        manifest = tmp_path / 'package.json'
        manifest.write_text(json.dumps({'dependencies': {n: '1.0.0' for n in 'abc'}}))
        pages = {('a', None): (['A-1'], None), ('b', None): (['B-1'], 'n'), ('b', 'n'): (['B-2'], None),
                 ('c', None): (['C-1'], 'same'), ('c', 'same'): ([], 'same')}  # fmt: skip
        http = FakeHttp(osv=self.osv(pages))
        results = {r['name']: r for r in scanner(http).scan_file(str(manifest))}
        assert {n: (r['scan_status'], self.found(r)) for n, r in results.items()} == {
            'a': ('complete', ['A-1']),
            'b': ('complete', ['B-1', 'B-2']),
            'c': ('partial', ['C-1']),
        }
        batches = [[q['package']['name'] for q in b['queries']] for _, u, _, b in http.requests if 'querybatch' in u]
        assert batches == [['a', 'b', 'c'], ['b', 'c']]

    def test_unfinished_answers_are_not_cached(self):
        pages = {('demo', None): (['X-1'], 'a'), ('demo', 'a'): ([], 'a')}
        scan(FakeHttp(osv=self.osv(pages)))
        again = FakeHttp(osv=self.osv(pages))
        assert scan(again)['scan_status'] == 'partial' and again.count('osv') == 2

    def test_github_pages_and_parameters(self):
        second = 'https://api.github.com/advisories?after=2'

        def server(url, params, body):
            if url == second:
                return Reply([github_record('GHSA-2')], {}, None)
            assert (params['affects'], params['ecosystem']) == ('demo', 'npm') and 'affected_package' not in params
            return Reply([github_record('GHSA-1')], {}, second)

        result = scan(FakeHttp(osv=osv_server({}), github=server), cross_check=['github'])
        assert result['scan_status'] == 'complete'
        assert sorted(v['ghsa_id'] for v in result['vulnerabilities']) == ['GHSA-1', 'GHSA-2']
        assert result['vulnerabilities'][0]['fixed_version'] == '2.0.0'

    def test_github_answer_that_ignored_the_filter(self):
        http = FakeHttp(osv=osv_server({}), github=lambda *a: [github_record('GHSA-1', 'unrelated')])
        result = scan(http, cross_check=['github'])
        assert (result['scan_status'], result['source_status']['GitHub']) == ('partial', 'failed')
        assert result['source_details']['GitHub'] == 'filter_not_applied'


class TestSources:
    @pytest.mark.parametrize(
        'options, answer, status, github, requests',
        [
            ({}, 'http_500', 'complete', 'skipped', 0),
            ({'api_keys': {'github': 't'}}, 'http_500', 'complete', 'failed', 1),
            ({'cross_check': ['github']}, 'http_500', 'partial', 'failed', 1),
        ],
    )
    def test_only_required_and_requested_sources_decide(self, options, answer, status, github, requests):
        http = FakeHttp(osv=osv_server({}), github=answer)
        result = scan(http, **options)
        assert (result['scan_status'], result['source_status']) == (status, {'OSV': 'complete', 'GitHub': github})
        assert http.count('github') == requests

    def test_required_source_down(self):
        assert scan(FakeHttp(osv='http_503'))['scan_status'] == 'failed'
        helped = scan(FakeHttp(osv='http_503', github=lambda *a: [github_record('GHSA-1')]), api_keys={'github': 't'})
        assert (helped['scan_status'], helped['total_cves'], helped['error_codes']) == ('partial', 1, ['http_503'])

    def test_file_scan_shares_records_and_keeps_unreadable_ones(self, tmp_path):
        manifest = tmp_path / 'package.json'
        manifest.write_text(json.dumps({'dependencies': {'a': '1.0.0', 'b': '1.0.0', 'c': '^1.0.0', 'd': 'file:x'}}))
        shared = osv_record('GHSA-1', 'a')
        shared['affected'] += osv_record('GHSA-1', 'b')['affected']
        lost = osv_record('GHSA-2', 'b')
        server = osv_server({'a': [shared], 'b': [shared, lost]})
        http = FakeHttp(osv=lambda url, p, b: 'http_500' if url.endswith('GHSA-2') else server(url, p, b))
        results = scanner(http).scan_file(str(manifest))
        assert [(r['name'], r['scan_status'], r['total_cves']) for r in results] == [
            ('a', 'complete', 1),
            ('b', 'partial', 2),
            ('c', 'failed', None),
        ]
        assert results.input_issues[0]['code'] == 'local_package'
        assert http.count('osv') == 3  # one batch, two records
        unread = next(v for v in results[1]['vulnerabilities'] if v['osv_id'] == 'GHSA-2')
        assert unread['evidence'][0]['reason'] == 'details_unavailable'

    def test_one_rejected_entry_does_not_hide_the_others(self):
        server = osv_server({'a': [osv_record('GHSA-1', 'a')]})

        def picky(url, params, body):
            bad = any(q['package']['name'] == 'bad' for q in body.get('queries', []))
            return 'http_400' if bad else server(url, params, body)

        from vulndex.model import Component

        components = [Component('npm', n, '1.0.0') for n in ('a', 'bad', 'c')]
        answers = scanner(FakeHttp(osv=picky)).osv.lookup(components)
        assert [answers[c.key].status for c in components] == ['complete', 'failed', 'complete']
        assert len(answers[components[0].key].advisories) == 1

    def test_github_names_are_batched_split_and_never_lost(self):
        from vulndex.model import Component

        seen = []

        def server(url, params, body):
            if url.endswith('/rate_limit'):
                return {'resources': {'core': {'remaining': 50}}}
            names = params['affects'].split(',')
            if len(names) > 100:
                return 'http_414'
            seen.extend(names)
            return [github_record(f'GHSA-{n}', n) for n in names[:1]]

        components = [Component('npm', f'package-with-a-long-name-{i:04}', '1.0.0') for i in range(400)]
        http = FakeHttp(github=server)
        answers = scanner(http).github.lookup(components)
        assert sorted(seen) == [c.name for c in components]
        assert {a.status for a in answers.values()} == {'complete'}
        from urllib.parse import urlencode

        assert max(len(urlencode(p)) for _, _, p, _ in http.requests if p) <= 6000

        poor = FakeHttp(github=lambda *a: {'resources': {'core': {'remaining': 1}}})
        answers = scanner(poor, cache_enabled=False).github.lookup(components)
        assert {(a.status, a.detail) for a in answers.values()} == {('failed', 'rate_limited')}

    def test_github_never_follows_another_host(self):
        reply = Reply([github_record('GHSA-1')], {}, 'https://evil.invalid/advisories?page=2')
        http = FakeHttp(osv=osv_server({}), github=lambda *a: reply)
        result = scan(http, cross_check=['github'])
        assert result['source_status']['GitHub'] == 'truncated' and http.count('registry') == 1

    def test_second_scan_uses_the_cache(self, tmp_path, monkeypatch):
        monkeypatch.setenv('VULNDEX_CACHE_DIR', str(tmp_path / 'cache'))
        records = {'demo': [osv_record('GHSA-1')]}
        first = scan(FakeHttp(osv=osv_server(records)))
        again = FakeHttp()
        second = scan(again)
        assert again.requests == [] and second == first
        for path in (tmp_path / 'cache').rglob('*.json'):
            path.write_text('{broken')
        assert FakeHttp(osv=osv_server(records)).count('osv') == 0
        repaired = FakeHttp(osv=osv_server(records))
        assert scan(repaired)['total_cves'] == 1 and repaired.count('osv') == 1

    def test_failures_and_no_cache_write_nothing(self, tmp_path, monkeypatch):
        monkeypatch.setenv('VULNDEX_CACHE_DIR', str(tmp_path / 'cache'))
        scan(FakeHttp(osv='http_500', registry='http_500'))
        scan(FakeHttp(osv=osv_server({'demo': [osv_record('GHSA-1')]})), cache_enabled=False)
        assert not list(tmp_path.rglob('*.json'))

    def test_order_of_answers_does_not_matter(self):
        records = [osv_record(f'GHSA-{i}', aliases=[f'CVE-2050-{i}']) for i in range(5)]
        reports = []
        for order in (records, records[::-1]):
            result = scan(FakeHttp(osv=osv_server({'demo': order})), cache_enabled=False)
            text = json.dumps(result)
            for finding in result['vulnerabilities']:
                text = text.replace(finding['evidence'][0]['fetched_at'], 'T')
            reports.append(text)
        assert reports[0] == reports[1]


def cve(identifier, matches=None, operator='OR', nodes=(), **extra):
    configurations = (
        []
        if matches is None
        else [{'operator': 'AND' if nodes else 'OR', 'nodes': [{'operator': operator, 'cpeMatch': matches}, *nodes]}]
    )
    return {
        'id': identifier,
        'vulnStatus': 'Analyzed',
        'descriptions': [{'lang': 'en', 'value': 'text'}],
        'configurations': configurations,
        'references': [],
        **extra,
    }


def match(product='a:redis:redis', vulnerable=True, version='*', **bounds):
    return {'vulnerable': vulnerable, 'criteria': f'cpe:2.3:{product}:{version}:*:*:*:*:*:*:*', **bounds}


SYSTEM = {'operator': 'OR', 'cpeMatch': [match('o:linux:linux_kernel', vulnerable=False)]}


class TestSoftware:
    @staticmethod
    def nvd(*records):
        def answer(url, params, body):
            wanted = params.get('cveIds')
            chosen = [r for r in records if not wanted or r['id'] in wanted.split(',')]
            return {'totalResults': len(chosen), 'vulnerabilities': [{'cve': r} for r in chosen]}

        return answer

    def test_configuration_rules(self):
        http = FakeHttp(
            circl=lambda *a: {'results': {}},
            nvd=self.nvd(
                cve('CVE-1', [match(versionEndExcluding='7.0.5'), match(versionStartIncluding='9.0')]),
                cve('CVE-2', [match(versionEndExcluding='7.0.5')], nodes=[SYSTEM]),
                cve('CVE-3', [match('a:other:other'), match(vulnerable=False)]),
                cve('CVE-4', []),
                cve('CVE-5', [match()]),
                cve('CVE-6', [match(versionEndExcluding='6.0')]),
                cve('CVE-7', vulnStatus='Rejected'),
            ),
        )
        result = scan(http, 'redis', '7.0.0', None)
        assert (result['ecosystem'], result['scan_status']) == ('software', 'complete')
        assert [v['cve_id'] for v in result['vulnerabilities']] == ['CVE-1']
        assert result['vulnerabilities'][0]['fixed_version'] == '7.0.5'
        assert {u['canonical_id']: u['reason'] for u in result['undetermined']} == {
            'CVE-2': 'environment_unknown',
            'CVE-3': 'product_not_listed',
            'CVE-4': 'product_not_listed',
            'CVE-5': 'version_unbounded',
        }
        assert result['excluded_records'][0]['record_id'] == 'CVE-7'
        assert http.count('osv') == 0
        assert (result['vendor'], result['product'], result['software_type']) == ('redis', 'redis', 'database')

    @staticmethod
    def circl(*versions, vendor='Redis', product='redis', pages=None):
        """The search answers only for the name the issuer uses, like the real one."""
        versions = versions or ({'version': '7.0.0', 'lessThan': '7.0.9', 'status': 'affected'},)
        record = {
            'cveMetadata': {'cveId': 'CVE-2050-0009', 'state': 'PUBLISHED', 'datePublished': '2050-01-01'},
            'containers': {'cna': {'affected': [{'vendor': vendor, 'product': product, 'versions': list(versions)}]}},
        }

        def answer(url, params, body):
            asked = unquote(url).lower().endswith(f'/search/{vendor}/{product}'.lower())
            return {'results': {'cvelistv5': [['cve-2050-0009', record]] if asked else []}}

        return answer

    @staticmethod
    def one(result):
        """'affected', 'undetermined' or 'not_affected' for the single CVE of these tests."""
        return 'affected' if result['vulnerabilities'] else 'undetermined' if result['undetermined'] else 'not_affected'

    def test_records_nvd_has_not_analysed_are_searched_by_the_issuers_name(self):
        """Regression: "f5/nginx" (CPE) does not find what F5 publishes as "NGINX Open Source"."""
        span = {'version': '1.28.0', 'lessThan': '1.28.4', 'status': 'affected', 'versionType': 'semver'}
        http = FakeHttp(nvd=self.nvd(), circl=self.circl(span, vendor='F5', product='NGINX Open Source'))
        result = scan(http, 'nginx', '1.28.0', None)
        assert (result['scan_status'], self.one(result)) == ('complete', 'affected')
        assert result['vulnerabilities'][0]['fixed_version'] == '1.28.4'

    def test_issuers_without_a_vendor_name_are_found_through_nvd(self):
        """Regression: PostgreSQL publishes as "n/a/PostgreSQL", which the search cannot express."""
        versions = [{'version': '17', 'lessThan': '17.3', 'status': 'affected', 'versionType': 'rpm'}]
        affected = {'vendor': 'n/a', 'product': 'PostgreSQL', 'defaultStatus': 'unaffected', 'versions': versions}
        record = {
            'cveMetadata': {'cveId': 'CVE-2050-0009', 'state': 'PUBLISHED'},
            'containers': {'cna': {'affected': [affected]}},
        }

        def nvd(url, params, body):
            assert params.get('keywordSearch') in (None, 'postgresql')
            return self.nvd(*([cve('CVE-2050-0009', configurations=[])] if 'cpeName' not in params else []))(
                url, {}, body
            )

        for version, expected in (('17.0', 'affected'), ('17.3', 'not_affected')):
            http = FakeHttp(nvd=nvd, cve=lambda *a: record)
            assert self.one(scan(http, 'postgresql', version, None, cache_enabled=False)) == expected
            assert http.count('circl') == 0

    @pytest.mark.parametrize(
        'published, listed, expected',
        [
            ('2050-01-01', 'postgresql:postgresql', 'affected'),
            ('2020-01-01', 'postgresql:postgresql', 'not_affected'),  # before NVD's backlog
            ('2050-01-01', 'other:extension', 'not_affected'),  # only mentions the software
        ],
    )
    def test_a_branch_that_nvd_left_out_is_found(self, published, listed, expected):
        """Regression: NVD lists CVE-2024-0985 for PostgreSQL 12 to 15, its issuer also for 16."""
        versions = [{'version': '16', 'lessThan': '16.2', 'status': 'affected', 'versionType': 'rpm'}]
        affected = {'vendor': 'n/a', 'product': 'PostgreSQL', 'defaultStatus': 'unaffected', 'versions': versions}
        record = {
            'cveMetadata': {'cveId': 'CVE-2050-0009', 'state': 'PUBLISHED'},
            'containers': {'cna': {'affected': [affected]}},
        }
        span = match(versionStartIncluding='15.0', versionEndExcluding='15.6')
        span['criteria'] = f'cpe:2.3:a:{listed}:*:*:*:*:*:*:*:*'
        analysed = cve('CVE-2050-0009', [span], published=published)

        def nvd(url, params, body):
            return self.nvd(*([] if 'cpeName' in params else [analysed]))(url, {}, body)

        result = scan(FakeHttp(nvd=nvd, cve=lambda *a: record), 'postgresql', '16.1', None)
        assert self.one(result) == expected
        assert all(v['conflict'] for v in result['vulnerabilities'])

    @pytest.mark.parametrize(
        'version, expected',
        [('1.28.0', 'affected'), ('1.30.8', 'affected'), ('1.30.9', 'undetermined'), ('0.5.0', 'not_affected')],
    )
    def test_open_ended_range_beside_a_fixed_branch(self, version, expected):
        spans = [
            {'version': '1.30.0', 'lessThan': '1.30.9', 'status': 'affected', 'versionType': 'custom'},
            {'version': '0.7.44', 'lessThan': '*', 'status': 'affected', 'versionType': 'custom'},
        ]
        http = FakeHttp(nvd=self.nvd(), circl=self.circl(*spans, vendor='F5', product='NGINX Open Source'))
        # Without defaultStatus a version outside every range is unknown.
        result = scan(http, 'nginx', version, None)
        assert self.one(result) == ('undetermined' if expected == 'not_affected' else expected)

    @pytest.mark.parametrize(
        'entry, expected',
        [
            ({'version': '7.0.0', 'lessThan': '7.0.9', 'versionType': 'custom'}, 'affected'),
            ({'version': '7.0.0', 'lessThan': '7.0.9-ubuntu1', 'versionType': 'custom'}, 'undetermined'),
            ({'version': '6.9.0-7.0.4'}, 'affected'),
            (
                {'version': '6.9.0', 'lessThan': '*', 'changes': [{'at': '7.0.0', 'status': 'unaffected'}]},
                'undetermined',
            ),
            ({'version': '6.9.0', 'lessThan': '*', 'changes': [{'at': '7.0.1', 'status': 'unaffected'}]}, 'affected'),
            ({'version': '1', 'lessThan': '9', 'versionType': 'git'}, 'undetermined'),
            (
                {
                    'version': '0',
                    'lessThan': '*',
                    'status': 'unaffected',
                    'changes': [{'at': '6.0.0', 'status': 'affected'}],
                },
                'undetermined',
            ),
        ],
    )
    def test_version_notations_of_issuers(self, entry, expected):
        http = FakeHttp(nvd=self.nvd(), circl=self.circl({'status': 'affected', **entry}))
        assert self.one(scan(http, 'redis', '7.0.0', None)) == expected

    def test_search_stops_at_records_nvd_has_certainly_analysed(self):
        def circl(url, params, body):
            page = int(params['page'])
            published = '2050-01-01' if page == 1 else '2020-01-01'
            entries = [
                [f'cve-2050-{page}{n:03}', {'cveMetadata': {'datePublished': published}}] for n in range(100)
            ]  # fmt: skip
            return {'results': {'cvelistv5': entries}}

        http = FakeHttp(nvd=self.nvd(), circl=circl)
        scan(http, 'redis', '7.0.0', None)
        assert http.count('circl') == 2

    def test_a_search_with_too_many_pages_is_partial(self, monkeypatch):
        monkeypatch.setattr('vulndex.sources.cverecord.MAX_PAGES', 2)

        def circl(url, params, body):
            page = int(params['page'])
            entries = [
                [f'cve-2050-{page}{n:03}', {'cveMetadata': {'datePublished': '2050-01-01'}}] for n in range(100)
            ]  # fmt: skip
            return {'results': {'cvelistv5': entries}}

        result = scan(FakeHttp(nvd=self.nvd(), circl=circl), 'redis', '7.0.0', None)
        assert result['scan_status'] == 'partial'
        assert result['source_details']['CVE'] == 'page_limit'

    @pytest.mark.parametrize(
        'editions, expected',
        [
            (['community', 'enterprise'], 'affected'),
            (['enterprise'], 'undetermined'),
            (['open_source'], 'affected'),
        ],
    )
    def test_editions(self, editions, expected):
        spans = [match(versionEndExcluding='7.0.5') for _ in editions]
        for span, edition in zip(spans, editions):
            span['criteria'] = f'cpe:2.3:a:redis:redis:*:*:*:*:{edition}:*:*:*'
        http = FakeHttp(nvd=self.nvd(cve('CVE-1', spans)), circl=lambda *a: {'results': {}})
        assert self.one(scan(http, 'redis', '7.0.0', None)) == expected

    def test_the_issuer_settles_what_nvd_left_open(self):
        nvd = self.nvd(cve('CVE-2050-0009', [match(versionEndExcluding='7.0.5')], nodes=[SYSTEM]))
        assert self.one(scan(FakeHttp(nvd=nvd, circl=self.circl()), 'redis', '7.0.0', None)) == 'affected'

    def test_an_nvd_answer_settles_an_unreadable_record(self):
        settled = cve('CVE-2050-0009', [match(versionEndExcluding='6.0')])

        def nvd(url, params, body):
            return self.nvd(settled)(url, params, body) if params.get('cveIds') else self.nvd()(url, params, body)

        unreadable = {'version': '7.0.0', 'lessThan': '7.0.9-x', 'status': 'affected'}
        result = scan(FakeHttp(nvd=nvd, circl=self.circl(unreadable)), 'redis', '7.0.0', None)
        assert (result['total_cves'], result['undetermined']) == (0, [])
        result = scan(FakeHttp(nvd=nvd, circl=self.circl()), 'redis', '7.0.0', None, cache_enabled=False)
        assert result['vulnerabilities'][0]['conflict'] is True

    def test_either_outage_is_partial(self):
        """Without the search every CVE that NVD has not analysed is missing."""
        nvd_down = scan(FakeHttp(nvd='http_503', circl=self.circl()), 'redis', '7.0.0', None)
        assert (nvd_down['scan_status'], nvd_down['total_cves']) == ('partial', 1)
        search_down = scan(FakeHttp(nvd=self.nvd(), circl='http_503'), 'redis', '7.0.1', None, cache_enabled=False)
        assert (search_down['scan_status'], search_down['source_status']['CVE']) == ('partial', 'failed')

    def test_the_issuer_contradicting_nvd_is_shown(self):
        """NVD's range is wider than the issuer's: still affected, but marked."""
        nvd = self.nvd(cve('CVE-2050-0009', [match(versionEndExcluding='7.0.5')]))
        narrow = {'version': '6.0.0', 'lessThan': '6.0.9', 'status': 'affected'}
        for default, conflict in (('unaffected', True), (None, False)):
            answer = self.circl(narrow)
            record = answer('https://x/search/redis/redis', {}, {})['results']['cvelistv5'][0][1]
            record['containers']['cna']['affected'][0]['defaultStatus'] = default
            result = scan(FakeHttp(nvd=nvd, circl=answer), 'redis', '7.0.0', None, cache_enabled=False)
            assert self.one(result) == 'affected'
            assert result['vulnerabilities'][0]['conflict'] is conflict

    def test_go_releases_use_the_records_of_the_go_project(self):
        records = {'stdlib': [osv_record('GO-1', 'stdlib', 'Go')], 'toolchain': [osv_record('GO-2', 'toolchain', 'Go')]}
        result = scan(FakeHttp(nvd=self.nvd(), osv=osv_server(records)), 'golang', '1.22.0', None)
        assert (result['scan_status'], result['total_cves']) == ('complete', 2)
        down = scan(FakeHttp(nvd=self.nvd(), osv='http_503'), 'golang', '1.22.0', None, cache_enabled=False)
        assert down['scan_status'] == 'partial'

    def test_dotnet_names_contain_the_release_line(self):
        span = {'version': '8.0.0', 'lessThan': '8.0.3', 'status': 'affected', 'versionType': 'custom'}
        http = FakeHttp(nvd=self.nvd(), circl=self.circl(span, vendor='Microsoft', product='.NET 8.0 runtime'))
        assert self.one(scan(http, 'dotnet', '8.0.2', None)) == 'affected'
        assert self.one(scan(http, 'dotnet', '8.0.3', None)) != 'affected'
        sdk = scan(http, 'dotnet', '8.0.204', None)
        assert (sdk['scan_status'], sdk['error_codes']) == ('failed', ['version_unresolved'])

    @pytest.mark.parametrize(
        'name, version, release',
        [
            ('openssh', '1:9.2p1-2+deb12u2', '9.2p1'),
            ('openssh', '8.7p1-38.el9', '8.7p1'),
            ('openssl', '1.0.2k-fips', '1.0.2k'),
            ('openssl', '3.0.11-1~deb12u2', '3.0.11'),
            ('openssl', 'OpenSSL 3.0.2 15 Mar 2022', '3.0.2'),
            ('nginx', 'nginx/1.22.1', '1.22.1'),
            ('mariadb', '10.11.6-MariaDB', '10.11.6'),
            ('mariadb', '5.5.5-10.11.6-MariaDB', '10.11.6'),
            ('golang', 'go1.21.5', '1.21.5'),
            ('git', '2.39.2.windows.1', '2.39.2'),
            ('nexus3', '3.68.1-02', '3.68.1'),
            # Not the release itself, so nothing is suggested.
            ('tomcat', '9.0.0-M1', None),
            ('bind', '9.11.4-P2', None),
            ('postgresql', '16beta1', None),
            ('redis', '1.2 - 2.0', None),
            ('redis', '>=7.0', None),
            ('redis', '7.0.0 (rc1)', None),
            ('redis', '7.0.0 or 8.0.0', None),
            ('redis', '7.0.0, 8.0.0', None),
            ('openssh', 'OpenSSH_9.2p1 Debian-2+deb12u2, OpenSSL 3.0.11', '9.2p1'),
        ],
    )
    def test_versions_of_packages_and_banners_never_look_safe(self, name, version, release):
        http = FakeHttp()
        result = scan(http, name, version, None)
        assert (result['scan_status'], result['total_cves']) == ('failed', None)
        assert result['error_codes'] == ['version_unresolved'] and http.requests == []
        if release:
            assert f'seems to be {release}: scan that' in result['errors'][0]
        else:
            assert 'seems to be' not in result['errors'][0]

    @pytest.mark.parametrize(
        'name, version, code',
        [
            ('java', '17.0.2', 'only_supported_releases_listed'),
            ('java', '1.8.0_392', 'only_supported_releases_listed'),
            ('debian', '12', 'operating_system_not_covered'),
            ('esxi', '7.0.3', 'operating_system_not_covered'),
        ],
    )
    def test_products_that_nvd_lists_in_part_are_never_complete(self, name, version, code):
        result = scan(FakeHttp(nvd=self.nvd()), name, version, None)
        assert (result['scan_status'], result['total_cves'], result['error_codes']) == ('partial', 0, [code])
        assert 'NVD' in result['errors'][0] and 'lookup' not in result['errors'][0]

    @pytest.mark.parametrize(
        'version, expected',
        [
            ('1.7.35', 'affected'),
            ('1.7.36', 'not_affected'),
            ('2.0.12', 'affected'),
            ('2.1.0', 'not_affected'),
            ('3.0.0', 'affected'),
        ],
    )
    def test_ranges_written_as_text(self, version, expected):
        texts = ('< 1.7.36', '>= 2.0.0, < 2.0.13', '= 3.0.0')
        circl = self.circl(
            *({'version': t, 'status': 'affected'} for t in texts), vendor='containerd', product='containerd'
        )
        result = scan(FakeHttp(nvd=self.nvd(), circl=circl), 'containerd', version, None)
        assert result['scan_status'] == 'complete' and result['undetermined'] == []
        assert self.one(result) == expected
        if version == '1.7.35':
            assert result['vulnerabilities'][0]['fixed_version'] == '1.7.36'

    @pytest.mark.parametrize('default', ['affected', 'unknown', 'unaffected', None])
    def test_an_explicit_default_wins_over_text(self, default):
        affected = {'vendor': 'd', 'product': 'd', 'versions': [{'version': '< 2.0.0', 'status': 'affected'}]}
        if default:
            affected['defaultStatus'] = default
        record = {'containers': {'cna': {'affected': [affected]}}}
        expected = {'affected': 'affected', 'unknown': 'undetermined'}.get(default, 'not_affected')
        assert evaluate_cve_record(record, ['d/d'], '3.0.0', 'redis').verdict == expected

    def test_prereleases_are_not_compared_with_each_other(self):
        entry = {'version': '17-ea1', 'lessThan': '17-ea3', 'status': 'affected', 'versionType': 'custom'}
        record = {'containers': {'cna': {'affected': [{'vendor': 'd', 'product': 'd', 'versions': [entry]}]}}}
        assert evaluate_cve_record(record, ['d/d'], '17-ea2', 'java').verdict == 'undetermined'

    def test_unreadable_text_stays_undetermined(self):
        circl = self.circl({'version': '< the fix', 'status': 'affected'}, vendor='containerd', product='containerd')
        result = scan(FakeHttp(nvd=self.nvd(), circl=circl), 'containerd', '1.7.35', None)
        assert result['total_cves'] == 0 and len(result['undetermined']) == 1

    @pytest.mark.parametrize(
        'version, expected',
        [('3.6.9', 'not_affected'), ('3.7.0', 'affected'), ('3.7.9', 'affected'), ('3.8.0', 'not_affected')],
    )
    def test_prereleases_as_limits_of_a_range(self, version, expected):
        circl = self.circl(
            {'version': '>=3.7.0-ea.1, <3.8.0-rc.2', 'status': 'affected'}, vendor='traefik', product='traefik'
        )
        result = scan(FakeHttp(nvd=self.nvd(), circl=circl), 'traefik', version, None)
        assert self.one(result) == expected and result['undetermined'] == []

    @pytest.mark.parametrize(
        'version, expected',
        [
            ('RELEASE.2023-11-20T22-40-07Z', 'affected'),
            ('2023-11-20T22:40:07Z', 'affected'),
            ('RELEASE.2024-01-31T20-20-33Z', 'not_affected'),
        ],
    )
    def test_minio_releases_are_dates(self, version, expected):
        circl = self.circl(
            {'version': '< RELEASE.2024-01-31T20-20-33Z', 'status': 'affected'}, vendor='minio', product='minio'
        )
        http = FakeHttp(nvd=self.nvd(), circl=circl)
        assert self.one(scan(http, 'minio', version, None)) == expected
        names = [p['cpeName'] for _, _, p, _ in http.requests if 'cpeName' in (p or {})]
        assert names and all(':20' in n and 'release' not in n.lower() and 'z:' in n for n in names)


class TestSeverity:
    def test_every_score_is_kept_and_the_publisher_wins(self):
        record = osv_record('CVE-2050-1', severity=[{'type': 'CVSS_V3', 'score': VECTOR}])
        hub = github_record(
            'GHSA-1',
            cve_id='CVE-2050-1',
            identifiers=[{'value': 'CVE-2050-1'}],
            cvss_severities={
                'cvss_v3': {'vector_string': None, 'score': 0.0},
                'cvss_v4': {'vector_string': 'CVSS:4.0/AV:N', 'score': 6.1},
            },
        )
        http = FakeHttp(osv=osv_server({'demo': [record]}), github=lambda *a: [hub])
        [found] = scan(http, cross_check=['github'])['vulnerabilities']
        assert (found['cvss_score'], found['severity']) == (9.8, 'CRITICAL')
        assert {(s['source'], s['system'], s['score']) for s in found['severities']} == {
            ('OSV', 'CVSS_V3', 9.8),
            ('GitHub', 'CVSS_V4', 6.1),
            ('GitHub', 'label', None),
        }

    def test_missing_scores_are_filled_from_nvd_once_and_never_become_zero(self):
        rating = {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseScore': 7.5, 'vectorString': VECTOR}}]}
        records = [osv_record('GO-1', aliases=['CVE-2050-1']), osv_record('GO-2', aliases=['CVE-2050-2'])]
        http = FakeHttp(osv=osv_server({'demo': records}), nvd=TestSoftware.nvd(cve('CVE-2050-1', metrics=rating)))
        found = {v['cve_id']: v for v in scan(http)['vulnerabilities']}
        assert (found['CVE-2050-1']['cvss_score'], found['CVE-2050-2']['cvss_score']) == (7.5, None)
        assert http.count('nvd') == 1

    def test_label_without_score_counts_for_the_policy(self):
        record = osv_record('GHSA-1', database_specific={'severity': 'MODERATE'})
        instance = scanner(FakeHttp(osv=osv_server({'demo': [record]})))
        result = instance.scan_package('demo', '1.0.0', 'npm')
        assert result['severity_summary']['MEDIUM'] == 1
        assert len(instance.policy_failures([result], 'MEDIUM')) == 1 and not instance.policy_failures([result], 'HIGH')

    def test_label_is_used_when_only_an_unscored_vector_exists(self):
        severities = (
            Severity('OSV', 'GHSA-1', 'CVSS_V4', 'CVSS:4.0/AV:N'),
            Severity('OSV', 'GHSA-1', 'label', label='HIGH'),
        )
        record = Advisory('OSV', 'GHSA-1', Evaluation('OSV', 'GHSA-1', 'affected', 'range'), severities=severities)
        assert group([record])[0].severities[0].label == 'HIGH'


def test_recommended_version_resolves_every_finding():
    records = [
        osv_record(
            'GHSA-1', events=(('introduced', '0'), ('fixed', '1.9.0'), ('introduced', '2.0.0'), ('fixed', '2.6.0'))
        ),
        osv_record('GHSA-2', events=(('introduced', '1.0.0'), ('fixed', '2.1.0'))),
    ]
    result = scan(FakeHttp(osv=osv_server({'demo': records})), version='1.5.0')
    advice = result['upgrade_recommendation']
    assert {v['osv_id']: v['fixed_version'] for v in result['vulnerabilities']} == {
        'GHSA-1': '1.9.0',
        'GHSA-2': '2.1.0',
    }
    assert advice['minimum_safe_version'] is None  # 2.1.0 lies in the second affected branch
    assert advice['candidate_assessments']['2.1.0'] == {'resolved': ['GHSA-2'], 'remaining': ['GHSA-1'], 'unknown': []}


def test_manifest_range_uses_the_locked_version(tmp_path):
    (tmp_path / 'package.json').write_text('{"dependencies": {"demo": "^1.0.0", "open": "^1.0.0"}}')
    lock = {'lockfileVersion': 3, 'packages': {'': {}, 'node_modules/demo': {'version': '1.5.0'}}}
    (tmp_path / 'package-lock.json').write_text(json.dumps(lock))
    http = FakeHttp(osv=osv_server({'demo': [osv_record('GHSA-1')]}))
    results = {r['name']: r for r in scanner(http).scan_file(str(tmp_path / 'package.json'))}
    demo = results['demo']
    assert (demo['current_version'], demo['constraint'], demo['total_cves']) == ('1.5.0', '^1.0.0', 1)
    assert demo['version_source'] == 'package-lock.json'
    assert (results['open']['scan_status'], results['open']['error_codes']) == ('failed', ['version_unresolved'])


def test_a_product_and_a_package_of_the_same_name_are_looked_up_separately():
    http = FakeHttp(osv=osv_server({}), nvd=TestSoftware.nvd(), circl=lambda *a: {'results': {}})
    assert scan(http, 'docker', '1.0.0', None)['ecosystem'] == 'software'
    assert (http.count('nvd') > 0, http.count('osv')) == (True, 0)
    http = FakeHttp(osv=osv_server({}))
    assert scan(http, 'docker', '1.0.0', 'npm')['ecosystem'] == 'npm'
    assert (http.count('nvd'), http.count('osv')) == (0, 1)


class TestPriority:
    """KEV and EPSS order and explain findings. They never decide anything."""

    @staticmethod
    def http(**changes):
        rated = [{'type': 'CVSS_V3', 'score': VECTOR}]
        records = [
            osv_record('GHSA-1', aliases=['CVE-2050-1'], severity=rated),
            osv_record('GHSA-2', aliases=['CVE-2050-2'], database_specific={'severity': 'LOW'}),
            osv_record('MAL-3'),
        ]
        listed = [
            {'cveID': 'CVE-2050-2', 'dateAdded': '2050-01-01', 'dueDate': '2050-01-22', 'product': 'demo'},
            {'cveID': 'CVE-2050-7', 'dateAdded': '2050-01-01', 'product': 'demo'},
        ]
        scores = [{'cve': 'CVE-2050-2', 'epss': '0.9', 'percentile': '0.99', 'date': '2050-01-02'}]
        answers = {'kev': {'vulnerabilities': listed}, 'epss': {'data': scores}, **changes}
        return FakeHttp(osv=osv_server({'demo': records}), **answers)

    def test_exploited_findings_come_first_and_none_is_added(self):
        result = scan(self.http(), with_priority=True)
        found = {v['osv_id']: v for v in result['vulnerabilities']}
        assert next(iter(found)) == 'GHSA-2' and len(found) == 3
        assert found['GHSA-2']['kev'] == {'date_added': '2050-01-01', 'due_date': '2050-01-22'}
        assert found['GHSA-2']['epss'] == {'probability': 0.9, 'percentile': 0.99, 'date': '2050-01-02'}
        assert (found['GHSA-1']['kev'], found['GHSA-1']['epss']) == (False, None)
        assert found['MAL-3']['kev'] is None
        assert result['priority_status'] == {'KEV': 'complete', 'EPSS': 'complete'}
        for text in (terminal.render([result], 200), ReportGenerator().generate_markdown([result])):
            assert 'known exploited (KEV 2050-01-01, due 2050-01-22); EPSS 90.0% on 2050-01-02' in text
        again = self.http()
        assert scan(again, with_priority=True) == result and again.requests == []

    @pytest.mark.parametrize('broken', ['http_503', {'unexpected': 1}])
    def test_failure_is_unknown_and_changes_no_verdict(self, broken):
        plain = scan(self.http(), cache_enabled=False)
        assert 'kev' not in plain['vulnerabilities'][0]
        result = scan(self.http(kev=broken, epss=broken), with_priority=True, cache_enabled=False)
        assert (result['scan_status'], result['total_cves']) == ('complete', plain['total_cves'])
        assert {(v['kev'], v['epss']) for v in result['vulnerabilities']} == {(None, None)}
        assert 'complete' not in result['priority_status'].values()

    def test_nothing_is_sent_unless_asked(self):
        http = self.http()
        scan(http)
        assert http.count('kev') == http.count('epss') == 0


class TestSpellings:
    """Regression: some Packagist records exist only under a name with capitals."""

    @pytest.mark.parametrize('name', ['wwbn/avideo', 'WWBN/AVideo'])
    def test_both_spellings_are_asked(self, name):
        records = {
            'wwbn/avideo': [osv_record('GHSA-1', 'wwbn/avideo', 'Packagist')],
            'WWBN/AVideo': [osv_record(i, 'WWBN/AVideo', 'Packagist') for i in ('GHSA-1', 'GHSA-2')],
        }
        result = scan(FakeHttp(osv=osv_server(records)), name, '1.0.0', 'packagist')
        assert (result['scan_status'], result['total_cves']) == ('complete', 2)

    def test_one_missing_answer_is_partial(self):
        def osv(url, params, body):
            if url.endswith('/querybatch'):
                names = [q['package']['name'] for q in body['queries']]
                return {'results': [{} if n == n.lower() else {'next_page_token': 'same'} for n in names]}
            return 'http_404'

        result = scan(FakeHttp(osv=osv), 'wwbn/avideo', '1.0.0', 'packagist')
        assert result['scan_status'] == 'partial'


class TestCommunitySources:
    """Regression: OSV lacks many advisories that the PHP and Ruby communities publish themselves."""

    @staticmethod
    def packagist(*advisories):
        def answer(url, params, body):
            return {'advisories': {n: list(advisories) for n in params['packages[]'] if n == 'demo/x'} or []}

        return answer

    @staticmethod
    def php(affected, **extra):
        return {'advisoryId': 'PKSA-1', 'affectedVersions': affected, 'cve': None, 'severity': 'high', **extra}

    @pytest.mark.parametrize(
        'affected, expected',
        [
            ('>=2.0.0,<2.3.1|<1.9', 'affected'),
            ('>=2.0.0,<2.3.0|<1.9', 'not_affected'),
            ('2.3.0|2.4.0', 'affected'),
            ('v2.3.0', 'affected'),
            ('*', 'affected'),
            ('>= 2.0.0 <2.3.1', 'affected'),
            ('>=2.0.0 <2.3.0', 'not_affected'),
            ('2.0.0 - 2.3.0', 'affected'),
            ('2.0.0 - 2.2', 'undetermined'),
            ('<2.3.0,<3.0.0', 'not_affected'),
            ('>=2.0.0,<=dev-main', 'undetermined'),
        ],
    )
    def test_packagist_ranges(self, affected, expected):
        http = FakeHttp(osv=osv_server({}), packagist=self.packagist(self.php(affected)))
        result = scan(http, 'demo/x', '2.3.0', 'packagist')
        assert (result['scan_status'], TestSoftware.one(result)) == ('complete', expected)

    @pytest.mark.parametrize(
        'version, expected', [('2.0.0-RC1', 'affected'), ('2.3.1-RC1', 'not_affected'), ('2.3.0', 'affected')]
    )
    def test_prereleases_belong_to_their_release(self, version, expected):
        """The same answers as Composer\\Semver::satisfies."""
        http = FakeHttp(osv=osv_server({}), packagist=self.packagist(self.php('>=2.0.0,<2.3.1')))
        result = scan(http, 'demo/x', version, 'packagist')
        assert TestSoftware.one(result) == expected
        assert all(v['fixed_version'] == '2.3.1' for v in result['vulnerabilities'])

    def test_packagist_joins_the_osv_record(self):
        record = osv_record('GHSA-aaaa-bbbb-cccc', 'demo/x', 'Packagist', aliases=['CVE-2050-0001'])
        sources = [{'name': 'GitHub', 'remoteId': 'GHSA-aaaa-bbbb-cccc'}]
        http = FakeHttp(osv=osv_server({'demo/x': [record]}), packagist=self.packagist(self.php('<2', sources=sources)))
        result = scan(http, 'demo/x', '1.0.0', 'packagist')
        assert result['total_cves'] == 1
        assert result['vulnerabilities'][0]['aliases'][:2] == ['CVE-2050-0001', 'GHSA-aaaa-bbbb-cccc']

    RUBY = """---
gem: demo
{platform}cve: 2050-0001
title: "A title over
  two lines"
description: |
  patched_versions: not this one
cvss_v3: 7.5
unaffected_versions:
  - "< 1.2"
patched_versions:
  - "~> 1.4.3"
  - ">= 2.0.1"
"""

    @pytest.mark.parametrize(
        'version, platform, expected',
        [
            ('1.1.9', '', 'not_affected'),
            ('1.4.2', '', 'affected'),
            ('1.4.3', '', 'not_affected'),
            ('1.5.0', '', 'affected'),
            ('2.0.1', '', 'not_affected'),
            ('1.4.2', 'platform: jruby\n', 'undetermined'),
        ],
    )
    def test_ruby_advisories(self, version, platform, expected):
        archive = ruby_archive({'demo/CVE-2050-0001': self.RUBY.replace('{platform}', platform)})
        http = FakeHttp(osv=osv_server({}), rubysec=lambda *a: archive)
        result = scan(http, 'demo', version, 'rubygems')
        assert (result['scan_status'], TestSoftware.one(result)) == ('complete', expected)
        if expected == 'affected':
            [finding] = result['vulnerabilities']
            assert (finding['severity'], finding['aliases']) == ('HIGH', ['CVE-2050-0001'])
            assert finding['fixed_version'] == ('1.4.3' if version == '1.4.2' else '2.0.1')
            assert finding['summary' if 'summary' in finding else 'description'] == 'A title over two lines'

    @pytest.mark.parametrize(
        'answer', ['http_503', lambda *a: b'not an archive', lambda *a: ruby_archive({}, filler=3)]
    )
    def test_an_unusable_ruby_database_is_partial(self, answer):
        result = scan(FakeHttp(osv=osv_server({}), rubysec=answer), 'demo', '1.0', 'rubygems')
        assert (result['scan_status'], result['source_status']['RubySec']) == ('partial', 'failed')

    def test_one_unreadable_ruby_file_concerns_only_its_gem(self):
        archive = ruby_archive({'demo/CVE-1': 'gem: demo\npatched_versions: [">= 1"]\n'})
        http = FakeHttp(osv=osv_server({}), rubysec=lambda *a: archive)
        assert scan(http, 'demo', '1.0', 'rubygems')['scan_status'] == 'partial'
        assert scan(http, 'filler', '1.0', 'rubygems')['scan_status'] == 'complete'

    def test_a_packagist_outage_is_partial(self):
        result = scan(FakeHttp(osv=osv_server({}), packagist='http_503'), 'demo/x', '1.0', 'packagist')
        assert result['scan_status'] == 'partial'


@pytest.mark.parametrize(
    'ecosystem, name, expected',
    [('PyPI', 'Foo_Bar', 'pkg:pypi/foo-bar@1'), ('Packagist', 'WWBN/AVideo', 'pkg:composer/wwbn/avideo@1')],
)
def test_package_urls_use_the_specified_case(ecosystem, name, expected):
    assert Component(ecosystem, name, '1').purl == expected


def test_name_audit_reports_renamed_issuers(tmp_path):
    import io
    import zipfile

    from tools.audit_software_names import records, unknown_names

    def record(vendor, product, published='2050-01-01'):
        affected = [{'vendor': vendor, 'product': product}]
        return json.dumps({'cveMetadata': {'datePublished': published}, 'containers': {'cna': {'affected': affected}}})

    inner = io.BytesIO()
    with zipfile.ZipFile(inner, 'w') as archive:
        archive.writestr('cves/2050/CVE-2050-0001.json', record('Redis Renamed', 'redis'))
        archive.writestr('cves/2050/CVE-2050-0002.json', record('Redis', 'redis'))
        archive.writestr('cves/2050/CVE-2050-0003.json', record('Old Redis', 'redis', '2001-01-01'))
        archive.writestr('cves/delta.json', '[]')
    with zipfile.ZipFile(tmp_path / 'all.zip', 'w') as archive:
        archive.writestr('cves.zip', inner.getvalue())
    with zipfile.ZipFile(tmp_path / 'all.zip') as archive:
        assert unknown_names(records(archive), '2024-01-01') == {'redis': {'redis renamed/redis': 1}}
