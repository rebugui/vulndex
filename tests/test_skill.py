"""Keep SKILL.md in step with the command it describes."""

import json
import re
import shlex
from pathlib import Path

import pytest

from tests.fakes import FakeHttp, osv_record, osv_server, scanner
from vulndex import cli

from .contracts.cases import case

ROOT = Path(__file__).parents[1]
SKILL = (ROOT / 'SKILL.md').read_text(encoding='utf-8')
COMMANDS = re.findall(r'^vulndex .+$', '\n'.join(re.findall(r'```bash\n(.*?)```', SKILL, re.S)), re.M)


def help_text(monkeypatch, capsys, *argv):
    monkeypatch.setattr('sys.argv', ['vulndex', *argv, '--help'])
    with pytest.raises(SystemExit):
        cli.main()
    return set(re.findall(r'(?<![\w-])--[a-z][a-z-]+', capsys.readouterr().out))


def scan(monkeypatch, capsys, results, *arguments):
    monkeypatch.setattr(cli.CVEScanner, 'scan_file', lambda *args, **kwargs: results)
    code = 0
    try:
        cli.run(['--file', 'package-lock.json', '--output', 'json', '--quiet', *arguments], 'vulndex scan')
    except SystemExit as error:
        code = error.code
    out = capsys.readouterr().out
    return code, json.loads(out) if out else None


def test_every_option_exists(monkeypatch, capsys):
    mentioned = set(re.findall(r'(?<![\w-])--[a-z][a-z-]+', SKILL))
    top, scanning = help_text(monkeypatch, capsys), help_text(monkeypatch, capsys, 'scan')
    assert '--version' in mentioned & top
    assert mentioned - {'--version'} <= scanning


@pytest.mark.parametrize('command', COMMANDS)
def test_examples_run(monkeypatch, capsys, command):
    arguments, _, target = command.partition(' > ')
    assert re.fullmatch(r'[\w.-]*', target)
    monkeypatch.setattr(cli.CVEScanner, 'scan_file', lambda *args, **kwargs: case('clean'))
    monkeypatch.setattr(cli.CVEScanner, 'scan_package', lambda *args, **kwargs: case('clean')[0])
    monkeypatch.setattr('sys.argv', shlex.split(arguments))
    cli.main()
    assert json.loads(capsys.readouterr().out)


def test_examples_were_found():
    assert len(COMMANDS) >= 4


def fields(value):
    if isinstance(value, dict):
        return set(value).union(*map(fields, value.values()))
    return set().union(*map(fields, value)) if isinstance(value, list) else set()


def test_documented_fields_and_codes_exist(monkeypatch, capsys, tmp_path):
    """Every name in SKILL.md comes from a report of the real engine or is an error code of it."""
    ignore = tmp_path / '.cveignore'
    ignore.write_text('GHSA-2\n')
    manifest = tmp_path / 'package.json'
    manifest.write_text('{"dependencies": {"demo": "1.0.0", "local": "file:../local", "open": "^1.0.0"}}')
    http = FakeHttp(osv=osv_server({'demo': [osv_record('GHSA-1'), osv_record('GHSA-2')]}))
    monkeypatch.setattr(cli, 'CVEScanner', lambda **options: scanner(http))

    def report(*arguments):
        with pytest.raises(SystemExit):
            cli.run(
                ['--file', str(manifest), '-o', 'json', '-q', '--ignore-file', str(ignore), *arguments], 'vulndex scan'
            )
        return json.loads(capsys.readouterr().out)

    full, short = report('--fail-on', 'HIGH'), report('--summary')
    assert short['packages'][0]['suppressed_vulnerabilities'] == [{'id': 'GHSA-2'}]
    known = fields(full) | fields(short)
    source = ''.join(p.read_text(encoding='utf-8') for p in (ROOT / 'vulndex').rglob('*.py'))
    codes = set(re.findall(r"'([a-z]+_[a-z_]+)'", source)) | {f'database_{s}' for s in ('missing', 'stale')}
    mentioned = {
        part
        for name in re.findall(r'`([a-z_\[\].]+)`', SKILL)
        if '_' in name
        for part in re.split(r'[.\[\]]+', name)
        if part
    }
    in_codes = mentioned - known
    assert in_codes and in_codes <= codes
    assert {'version_unresolved', 'ecosystem_ambiguous', 'database_missing'} <= in_codes
    assert {'packages', 'errors', 'remaining', 'unknown', 'conflict', 'kind', 'undetermined', 'omitted'} <= known
    assert isinstance(full['packages'][0]['source_status'], dict)


def suppressed():
    results = case('findings')
    for finding in results[0]['vulnerabilities']:
        finding['aliases'] = [finding['cve_id']]
        finding['ghsa_id'] = finding['osv_id'] = None
    return results


@pytest.mark.parametrize(
    'results, arguments, expected',
    [
        (case('findings'), [], 0),
        (case('partial'), [], 1),
        (case('failed'), [], 1),
        (case('findings'), ['--fail-on', 'HIGH'], 2),
        (case('partial_high'), ['--fail-on', 'HIGH'], 1),
        ([], [], 0),
    ],
)
def test_exit_codes(monkeypatch, capsys, results, arguments, expected):
    code, report = scan(monkeypatch, capsys, results, *arguments)
    assert code == expected
    assert len(report['packages']) == len(results)


def test_suppressed_findings_stay_visible(monkeypatch, capsys, tmp_path):
    ignore = tmp_path / '.cveignore'
    ignore.write_text('CVE-2050-0001\nCVE-2050-0002\nCVE-2050-0003\n')
    code, report = scan(monkeypatch, capsys, suppressed(), '--ignore-file', str(ignore))
    [package] = report['packages']
    assert (code, package['total_cves'], len(package['suppressed_vulnerabilities'])) == (0, 0, 3)


def test_links_and_version():
    assert re.search(r'^version: (.+)$', SKILL, re.M).group(1) == re.search(
        r'^version = "(.+)"$', (ROOT / 'pyproject.toml').read_text(encoding='utf-8'), re.M
    ).group(1)
    for path in re.findall(r'`(references/[^`]+)`', SKILL):
        assert (ROOT / path).is_file()


def test_no_direct_api_code_or_personal_paths():
    assert not re.search(r'curl |requests\.(get|post)|https?://(api|services)\.|/Users/|/home/', SKILL)


DOCUMENTS = [
    'README.md',
    'CHANGELOG.md',
    *(p.relative_to(ROOT).as_posix() for p in sorted((ROOT / 'docs').rglob('*.md'))),
]


@pytest.mark.parametrize('name', DOCUMENTS)
def test_document_links(name):
    text = (ROOT / name).read_text(encoding='utf-8')
    for target in re.findall(r'\]\(([^)\s]+)\)|href="([^"]+)"', text):
        path, _, anchor = (target[0] or target[1]).partition('#')
        path = path.replace('https://github.com/rebugui/vulndex/blob/main/', '/')
        if '://' in path:
            continue
        assert name != 'README.md' or path.startswith('/') or not path, 'PyPI cannot resolve a relative link'
        document = ROOT / path[1:] if path.startswith('/') else (ROOT / name).parent / (path or Path(name).name)
        assert document.exists(), path
        if anchor:
            titles = re.findall(r'^#+ (.+)$', document.read_text(encoding='utf-8'), re.M)
            anchors = {re.sub(r'[^\w\- ]', '', t.lower()).replace(' ', '-') for t in titles}
            assert anchor in anchors
