"""Freeze the command line contract: channels, exit codes, defaults and report bytes.

Regenerate the golden files on purpose with ``VULNDEX_UPDATE_GOLDEN=1``.
"""

import json
import os
import re
import sys
from pathlib import Path

import pytest

from open_cve_scanner import cli

from .cases import CASE_NAMES, case

GOLDEN = Path(__file__).parents[1] / 'fixtures' / 'reports'
TEXT_FORMATS = ('terminal', 'markdown', 'json', 'csv', 'sarif')
EXIT_CODES = {'empty': 0, 'clean': 0, 'findings': 0, 'partial': 1, 'partial_high': 1, 'failed': 1}
BASELINE_OPTIONS = {
    '--help',
    '--file',
    '--ecosystem',
    '--severity',
    '--output',
    '--quiet',
    '--no-cache',
    '--max-retries',
    '--nvd-key',
    '--github-token',
    '--ignore-file',
    '--fail-on',
}
APPROVED_NEW_OPTIONS = {'--summary', '--cross-check', '--offline', '--max-db-age', '--llm-ecosystem', '--priority'}


def normalise(text):
    text = re.sub(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d', '<LOCAL TIME>', text)
    text = re.sub(r'\d{4}-\d\d-\d\dT[\d:.]+Z', '<UTC TIME>', text)
    return re.sub(r'("version": ")\d+\.\d+\.\d+(")', r'\1<TOOL VERSION>\2', text)


def run(monkeypatch, capsys, name, *arguments, prog='vulndex scan'):
    monkeypatch.setattr(cli.CVEScanner, 'scan_package', lambda *args, **kwargs: case(name)[0])
    monkeypatch.setattr(cli.CVEScanner, 'scan_file', lambda *args, **kwargs: case(name))
    code = 0
    try:
        cli.run(['--file', 'package.json', *arguments], prog)
    except SystemExit as error:
        code = error.code
    captured = capsys.readouterr()
    return code, captured.out, captured.err


@pytest.mark.parametrize('output', TEXT_FORMATS)
@pytest.mark.parametrize('name', CASE_NAMES)
def test_reports_match_golden_files(monkeypatch, capsys, name, output):
    monkeypatch.setenv('COLUMNS', '80')
    code, out, err = run(monkeypatch, capsys, name, '-q', '-o', output)
    assert code == EXIT_CODES[name]
    assert err == ('Incomplete vulnerability scan\n' if code else '')
    path = GOLDEN / f'{name}.{output}.golden'
    actual = normalise(out).encode('utf-8')
    if os.environ.get('VULNDEX_UPDATE_GOLDEN'):
        path.write_bytes(actual)
    assert actual == path.read_bytes()


@pytest.mark.parametrize(
    'name, threshold, expected',
    [
        ('findings', 'HIGH', 2),
        ('findings', 'CRITICAL', 0),
        ('partial_high', 'HIGH', 1),
        ('clean', 'LOW', 0),
    ],
)
def test_policy_exit_codes(monkeypatch, capsys, name, threshold, expected):
    code, out, _ = run(monkeypatch, capsys, name, '-o', 'json', '--fail-on', threshold)
    assert code == expected
    assert json.loads(out)['packages']


@pytest.mark.parametrize(
    'arguments',
    [
        [],
        ['only-name'],
        ['--file', 'x', '--output', 'pdf'],
        ['a', '1', '--fail-on', 'high'],
    ],
)
def test_usage_errors_exit_2_without_report(monkeypatch, capsys, arguments):
    monkeypatch.setattr(cli, 'CVEScanner', lambda **kwargs: pytest.fail('unexpected scan'))
    with pytest.raises(SystemExit) as error:
        cli.run(arguments, 'vulndex scan')
    captured = capsys.readouterr()
    assert error.value.code == 2
    assert captured.out == '' and 'usage:' in captured.err


def test_runtime_error_exits_1_without_report(monkeypatch, capsys):
    def explode(*args, **kwargs):
        raise ValueError('Unsupported file format: demo.txt')

    monkeypatch.setattr(cli.CVEScanner, 'scan_file', explode)
    with pytest.raises(SystemExit) as error:
        cli.run(['--file', 'demo.txt', '-o', 'json'], 'vulndex scan')
    captured = capsys.readouterr()
    assert error.value.code == 1
    assert captured.out == '' and 'Unsupported file format' in captured.err


def test_excel_reports_one_json_document(monkeypatch, capsys, tmp_path):
    openpyxl = pytest.importorskip('openpyxl')
    monkeypatch.chdir(tmp_path)
    code, out, _ = run(monkeypatch, capsys, 'findings', '-q', '-o', 'excel')
    response = json.loads(out)
    assert code == 0 and set(response) == {'file', 'message'}
    book = openpyxl.load_workbook(tmp_path / response['file'])
    assert book.sheetnames == ['Summary', 'CVE Detail', 'Upgrade Path']
    assert [cell.value for cell in book['CVE Detail'][2]][:5] == ['demo-패키지', '1.5.0', 'CVE-2050-0001', 'HIGH', 7.5]
    assert book['CVE Detail'].max_row == 4


@pytest.mark.parametrize(
    'prog, terminal, expected',
    [
        ('vulndex scan', True, 'VulnDex\n'),
        ('vulndex scan', False, '# VulnDex'),
        ('cve-scanner', True, '# VulnDex'),
    ],
)
def test_default_output_depends_on_command_and_terminal(monkeypatch, capsys, prog, terminal, expected):
    monkeypatch.setattr(sys.stdout, 'isatty', lambda: terminal, raising=False)
    _, out, _ = run(monkeypatch, capsys, 'clean', '-q', prog=prog)
    assert out.startswith(expected)


@pytest.mark.parametrize('prog', ['vulndex scan', 'cve-scanner'])
def test_option_names(capsys, prog):
    with pytest.raises(SystemExit) as error:
        cli.run(['--help'], prog)
    assert error.value.code == 0
    options = set(re.findall(r'(?<![\w-])--[a-z][a-z-]+', capsys.readouterr().out))
    assert options >= BASELINE_OPTIONS
    assert options - BASELINE_OPTIONS == APPROVED_NEW_OPTIONS


def test_reports_do_not_modify_results(monkeypatch):
    from scripts.utils.report_generator import ReportGenerator

    results = case('findings')
    generator = ReportGenerator()
    first = [generator.generate_csv_string(results), generator.generate_sarif(results)]
    generator.generate_markdown(results)
    generator.generate_json(results)
    assert results == case('findings')
    assert [generator.generate_csv_string(results), generator.generate_sarif(results)] == first
