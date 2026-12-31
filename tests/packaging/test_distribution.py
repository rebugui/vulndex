"""Build the distributions, compare their files with the approved lists and use the wheel elsewhere (T5)."""

import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
PACKAGES = ('vulndex', 'open_cve_scanner', 'scripts')
DEVELOPMENT_ONLY = (
    'analyze_ecosystem',
    'build_ground_truth',
    'generate_test_cases_1000',
    'run_accuracy_pipeline',
    'scan_1000_simple',
    'scan_1000_test_cases',
    'scan_production',
    'scan_target_packages',
    'verify_accuracy_1000',
    'verify_cve_accuracy',
    'verify_found_cves',
)
APPROVED = (Path(__file__).parent / 'wheel_files.txt').read_text(encoding='utf-8').split()
METADATA = {'METADATA', 'WHEEL', 'entry_points.txt', 'top_level.txt', 'RECORD'}
BUILD = 'from setuptools import build_meta as b; print(b.build_{kind}({target!r}))'


def run(command, cwd, **variables):
    env = {k: v for k, v in os.environ.items() if not k.startswith(('PYTHONPATH', 'VULNDEX'))}
    env.update(PYTHONDONTWRITEBYTECODE='1', PYTHONIOENCODING='utf-8', **variables)
    result = subprocess.run(command, cwd=cwd, env=env, capture_output=True, encoding='utf-8')
    assert result.returncode == 0, result.stderr[-3000:]
    return result.stdout


def build(kind, source, target):
    run([sys.executable, '-c', BUILD.format(kind=kind, target=str(target))], source)
    [path] = target.iterdir()
    return path


@pytest.fixture(scope='module')
def built(tmp_path_factory):
    """Checkout with leftovers from an older build -> sdist -> wheel, and checkout -> wheel."""
    base = tmp_path_factory.mktemp('distribution')
    checkout = base / 'checkout'
    ignore = shutil.ignore_patterns('__pycache__', '*.pyc')
    for name in (*PACKAGES, 'tools', 'tests'):
        shutil.copytree(ROOT / name, checkout / name, ignore=ignore)
    for name in ('pyproject.toml', 'setup.py', 'MANIFEST.in', 'README.md', 'LICENSE', 'requirements.txt', 'SKILL.md'):
        shutil.copy(ROOT / name, checkout / name)
    stale = checkout / 'build' / 'lib' / 'scripts'
    stale.mkdir(parents=True)
    for name in DEVELOPMENT_ONLY:
        (stale / f'{name}.py').write_text('')

    targets = {name: base / name for name in ('sdist', 'direct', 'wheel')}
    for target in targets.values():
        target.mkdir()
    direct = build('wheel', checkout, targets['direct'])
    sdist = build('sdist', checkout, targets['sdist'])
    with tarfile.open(sdist) as archive:
        names = [m.name.split('/', 1)[1] for m in archive.getmembers() if m.isfile()]
        safe = {'filter': 'data'} if hasattr(tarfile, 'data_filter') else {}
        archive.extractall(base / 'unpacked', **safe)
    [unpacked] = (base / 'unpacked').iterdir()
    return {'direct': direct, 'wheel': build('wheel', unpacked, targets['wheel']), 'sdist_files': names}


def wheel_files(path):
    with zipfile.ZipFile(path) as archive:
        names = [n for n in archive.namelist() if not n.endswith('/')]
    return {n for n in names if '.dist-info/' not in n}, {n.split('/', 1)[1] for n in names if '.dist-info/' in n}


@pytest.mark.parametrize('kind', ['direct', 'wheel'])
def test_wheel_holds_exactly_the_approved_files(built, kind):
    files, metadata = wheel_files(built[kind])
    assert sorted(files) == sorted(APPROVED)
    # Older setuptools put the license beside the metadata, newer ones into licenses/.
    assert metadata - METADATA in ({'LICENSE'}, {'licenses/LICENSE'})
    assert metadata >= METADATA


def test_source_distribution_holds_exactly_the_approved_files(built):
    files = {n for n in built['sdist_files'] if not re.match(r'[\w.]+\.egg-info/', n)}
    extra = {
        'LICENSE',
        'MANIFEST.in',
        'PKG-INFO',
        'README.md',
        'pyproject.toml',
        'requirements.txt',
        'setup.cfg',
        'setup.py',
    }
    assert files == set(APPROVED) | extra


@pytest.fixture(scope='module')
def installed(built, tmp_path_factory):
    """The wheel, unpacked outside the source tree. Dependencies come from the running environment."""
    target = tmp_path_factory.mktemp('site')
    with zipfile.ZipFile(built['wheel']) as archive:
        archive.extractall(target)
    return target


def python(installed, cwd, *arguments):
    return run([sys.executable, *arguments], cwd, PYTHONPATH=str(installed))


def test_every_shipped_module_can_be_imported(installed, tmp_path):
    # These need torch and aiohttp, which were never declared dependencies. No command uses them.
    skipped = {'vulndex.__main__', 'scripts.utils.ml_version_matcher', 'scripts.utils.realtime_sync'}
    names = {f[:-3].replace('/', '.').replace('.__init__', '') for f in APPROVED if '-' not in f}
    modules = sorted(names - skipped)
    code = (
        f'import importlib, sys, json; path = list(sys.path)\n'
        f'for name in {[m for m in modules if m.startswith("vulndex")]!r}: importlib.import_module(name)\n'
        'assert sys.path == path, "importing vulndex changed sys.path"\n'
        f'for name in {modules!r}: importlib.import_module(name)\n'
        'import vulndex; print(vulndex.__file__)'
    )
    location = Path(python(installed, tmp_path, '-c', code).strip().splitlines()[-1])
    assert installed.resolve() in location.resolve().parents


def test_old_paths_are_the_same_objects(installed, tmp_path):
    code = (
        'import vulndex.cli, vulndex.reports, vulndex.scanner, vulndex.reports.terminal\n'
        'import open_cve_scanner.cli, open_cve_scanner.terminal, scripts.cve_scanner\n'
        'import scripts.utils.report_generator as old\n'
        'assert open_cve_scanner.cli is vulndex.cli\n'
        'assert open_cve_scanner.terminal is vulndex.reports.terminal\n'
        'assert scripts.cve_scanner is vulndex.scanner\n'
        'assert old.ReportGenerator is vulndex.reports.ReportGenerator'
    )
    python(installed, tmp_path, '-c', code)


def test_commands_and_versions(installed, built, tmp_path):
    version = re.search(r'-(\d[^-]*)-', built['wheel'].name).group(1)
    for function in ('main', 'legacy_main'):
        start = f'import sys; from vulndex.cli import {function}; sys.argv[0] = "x"; {function}()'
        assert 'usage:' in python(installed, tmp_path, '-c', start, '--help')
    assert 'usage:' in python(installed, tmp_path, '-m', 'vulndex', '--help')
    assert version in python(installed, tmp_path, '-m', 'vulndex', '--version')
    entry_points = next(installed.glob('*.dist-info')) / 'entry_points.txt'
    assert entry_points.read_text().split('\n')[1:4] == [
        'cve-scanner = vulndex.cli:legacy_main',
        'cvelens = vulndex.cli:main',
        'vulndex = vulndex.cli:main',
    ]
    from vulndex.metadata import FALLBACK_VERSION

    assert version == FALLBACK_VERSION


def test_reports_carry_the_installed_version(installed, built, tmp_path):
    version = re.search(r'-(\d[^-]*)-', built['wheel'].name).group(1)
    code = (
        'import json; from vulndex.reports import ReportGenerator as R\n'
        'print(json.dumps([json.loads(t) for t in (R().generate_json([]), R().generate_sarif([]))]))'
    )
    report, sarif = json.loads(python(installed, tmp_path, '-c', code))
    assert report['report_metadata']['version'] == version
    assert sarif['runs'][0]['tool']['driver']['version'] == version


def test_requirement_files_match_the_metadata():
    text = (ROOT / 'pyproject.toml').read_text(encoding='utf-8')

    def declared(name):
        return sorted(re.findall(r'"([^"]+)"', re.search(rf'^{name} = \[\n(.*?)^\]', text, re.S | re.M).group(1)))

    def listed(name):
        lines = (ROOT / name).read_text(encoding='utf-8').splitlines()
        return sorted(line.strip() for line in lines if line.strip() and not line.startswith('#'))

    assert listed('requirements.txt') == declared('dependencies')
    assert listed('requirements-dev.txt') == declared('dev')
