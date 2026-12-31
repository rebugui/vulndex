"""Tests for dependency file parsers."""

import json
import os

import pytest

from scripts.parsers import (
    CargoLockParser,
    ComposerLockParser,
    GemfileLockParser,
    GoModParser,
    PackageJsonParser,
    PackageLockParser,
    PipfileLockParser,
    RequirementsTxtParser,
    get_parser,
    parse_file,
)

FOLDER = ''


@pytest.fixture(autouse=True)
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(f'{__name__}.FOLDER', str(tmp_path))


def _write_fixture(filename, content):
    """Write an input file for this test and return its path."""
    path = os.path.join(FOLDER, filename)
    with open(path, 'w', encoding='utf-8') as f:
        f.write(content)
    return path


class TestPackageJsonParser:
    def test_basic(self):
        path = _write_fixture(
            'test_pkg.json',
            json.dumps(
                {'dependencies': {'lodash': '^4.17.15', 'express': '~4.17.1'}, 'devDependencies': {'jest': '^26.6.3'}}
            ),
        )
        deps = PackageJsonParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'lodash', 'express', 'jest'}
        assert all(d['ecosystem'] == 'npm' for d in deps)

    def test_version_cleaning(self):
        path = _write_fixture(
            'test_clean.json', json.dumps({'dependencies': {'pkg1': '^1.2.3', 'pkg2': '~2.0.0', 'pkg3': '>=3.0.0'}})
        )
        deps = PackageJsonParser().parse(path)
        assert all(d['version'] is None for d in deps)
        assert [d['constraint'] for d in deps] == ['^1.2.3', '~2.0.0', '>=3.0.0']

    def test_git_url_skipped(self):
        path = _write_fixture(
            'test_git.json', json.dumps({'dependencies': {'my-pkg': 'git+https://github.com/foo/bar.git'}})
        )
        deps = PackageJsonParser().parse(path)
        assert len(deps) == 0

    def test_empty(self):
        path = _write_fixture('test_empty.json', json.dumps({}))
        deps = PackageJsonParser().parse(path)
        assert deps == []

    def test_dev_flag(self):
        path = _write_fixture('test_dev.json', json.dumps({'devDependencies': {'eslint': '^7.0.0'}}))
        deps = PackageJsonParser().parse(path)
        assert deps[0]['dev'] is True


class TestPackageLockParser:
    def test_lockfile_v2(self):
        path = _write_fixture(
            'test_lock.json',
            json.dumps(
                {
                    'packages': {
                        'node_modules/lodash': {'version': '4.17.21'},
                        'node_modules/express': {'version': '4.18.2'},
                    }
                }
            ),
        )
        deps = PackageLockParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'lodash', 'express'}

    def test_lockfile_v1(self):
        path = _write_fixture(
            'test_lock_v1.json',
            json.dumps(
                {
                    'dependencies': {
                        'lodash': {'version': '4.17.21'},
                    }
                }
            ),
        )
        deps = PackageLockParser().parse(path)
        assert deps[0]['name'] == 'lodash'
        assert deps[0]['version'] == '4.17.21'


class TestRequirementsTxtParser:
    def test_basic(self):
        content = 'django==3.2.0\nrequests>=2.28.0\nflask~=2.0\n# comment\n\n-r other.txt\n'
        path = _write_fixture('test_req.txt', content)
        deps = RequirementsTxtParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'django', 'requests', 'flask'}
        assert all(d['ecosystem'] == 'PyPI' for d in deps)

    def test_empty(self):
        path = _write_fixture('test_empty_req.txt', '# just a comment\n')
        deps = RequirementsTxtParser().parse(path)
        assert deps == []

    def test_version_cleaning(self):
        content = 'my-pkg==1.0.0.post1\nother-pkg==2.0.0.dev3\n'
        path = _write_fixture('test_ver_req.txt', content)
        deps = RequirementsTxtParser().parse(path)
        versions = {d['name']: d['version'] for d in deps}
        assert versions['my-pkg'] == '1.0.0.post1'
        assert versions['other-pkg'] == '2.0.0.dev3'


class TestPipfileLockParser:
    def test_basic(self):
        path = _write_fixture(
            'test_pipfile.lock',
            json.dumps({'default': {'django': {'version': '==3.2.0'}}, 'develop': {'pytest': {'version': '==7.0.0'}}}),
        )
        deps = PipfileLockParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'django', 'pytest'}


class TestGoModParser:
    def test_basic(self):
        content = 'module example.com/myapp\n\ngo 1.21\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.9.0\n\tgolang.org/x/text v0.9.0\n)\n'
        path = _write_fixture('go.mod', content)
        deps = GoModParser().parse(path)
        names = {d['name'] for d in deps}
        assert 'github.com/gin-gonic/gin' in names
        assert 'golang.org/x/text' in names
        assert deps[0]['ecosystem'] == 'Go'
        assert deps[0]['version'] == '1.9.0'

    def test_single_require(self):
        content = 'module example.com/app\n\nrequire github.com/pkg/errors v0.9.1\n'
        path = _write_fixture('go_single.mod', content)
        deps = GoModParser().parse(path)
        assert len(deps) == 1
        assert deps[0]['name'] == 'github.com/pkg/errors'


class TestCargoLockParser:
    def test_basic(self):
        source = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        content = (
            f'[[package]]\nname = "serde"\nversion = "1.0.160"\n{source}\n'
            f'[[package]]\nname = "tokio"\nversion = "1.28.0"\n{source}'
        )
        path = _write_fixture('Cargo.lock', content)
        deps = CargoLockParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'serde', 'tokio'}
        assert all(d['ecosystem'] == 'crates.io' for d in deps)


class TestComposerLockParser:
    def test_basic(self):
        path = _write_fixture(
            'composer.lock',
            json.dumps(
                {
                    'packages': [{'name': 'laravel/framework', 'version': 'v9.0.0'}],
                    'packages-dev': [{'name': 'phpunit/phpunit', 'version': '9.5.0'}],
                }
            ),
        )
        deps = ComposerLockParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'laravel/framework', 'phpunit/phpunit'}
        assert deps[0]['version'] == '9.0.0'
        assert deps[1]['dev'] is True


class TestGemfileLockParser:
    def test_basic(self):
        content = (
            'GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.0.4)\n    puma (5.6.5)\n\nPLATFORMS\n  ruby\n'
        )
        path = _write_fixture('Gemfile.lock', content)
        deps = GemfileLockParser().parse(path)
        names = {d['name'] for d in deps}
        assert names == {'rails', 'puma'}
        assert all(d['ecosystem'] == 'RubyGems' for d in deps)


class TestParserRegistry:
    def test_get_parser_package_json(self):
        parser = get_parser('package.json')
        assert isinstance(parser, PackageJsonParser)

    def test_get_parser_requirements(self):
        parser = get_parser('requirements.txt')
        assert isinstance(parser, RequirementsTxtParser)

    def test_get_parser_unknown(self):
        assert get_parser('unknown.xyz') is None

    def test_parse_file_unsupported(self):
        with pytest.raises(ValueError, match='Unsupported'):
            parse_file('/some/path/unknown.xyz')
