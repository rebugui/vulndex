"""Bytes of piped output, failed saves, unsafe text and the additions for agents (T3, T4, T8, G2-G5)."""

import csv
import io
import json
import os
import signal
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from vulndex import cli
from vulndex.reports import ReportGenerator, terminal

from .cases import case

ROOT = Path(__file__).resolve().parents[2]
FORMATS = ('terminal', 'markdown', 'json', 'csv', 'sarif', 'excel')
COMMANDS = {
    'vulndex': ('main', ['scan']),
    'cvelens': ('main', ['scan']),
    'cve-scanner': ('legacy_main', []),
}
CHILD = """
import sys
from tests.contracts.cases import case
from vulndex import cli
if {block!r}:
    sys.modules['openpyxl'] = None
cli.CVEScanner.scan_file = lambda *a, **k: case({name!r})
sys.argv = [{command!r}, *{arguments!r}]
cli.{function}()
"""


def spawn(command, output, folder, encoding='utf-8', name='findings', block=False):
    function, prefix = COMMANDS[command]
    arguments = [*prefix, '--file', 'package.json', '-q', '-o', output]
    code = CHILD.format(name=name, command=command, arguments=arguments, function=function, block=block)
    env = {**os.environ, 'PYTHONPATH': str(ROOT), 'PYTHONIOENCODING': encoding, 'PYTHONDONTWRITEBYTECODE': '1'}
    env.pop('PYTHONUTF8', None)
    return subprocess.run([sys.executable, '-c', code], cwd=folder, env=env, capture_output=True)


@pytest.mark.parametrize('encoding', ['cp949', 'cp1252', 'utf-8'])
def test_pipes_carry_utf8_whatever_the_locale(tmp_path, encoding):
    folder = tmp_path / 'with space'
    folder.mkdir()
    jobs = [(c, o) for c in COMMANDS for o in FORMATS]
    with ThreadPoolExecutor(8) as executor:
        results = list(executor.map(lambda job: spawn(*job, folder, encoding), jobs))
    for (_, output), result in zip(jobs, results):
        assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')
        assert not result.stdout.startswith(b'\xef\xbb\xbf')
        text = result.stdout.decode('utf-8')
        if output == 'csv':
            assert result.stdout.endswith(b'\r\n') and not result.stdout.endswith(b'\r\n\r\n')
            assert b'\r\r\n' not in result.stdout
            table = list(csv.reader(io.StringIO(text, newline='')))
            assert len(table) == 4 and {len(row) for row in table} == {12}
        else:
            assert b'\r' not in result.stdout and text.endswith('\n')
        if output == 'excel':
            assert (folder / json.loads(text)['file']).is_file()
        else:
            assert '패키지' in text


def test_missing_openpyxl_saves_a_csv_and_says_so(tmp_path):
    result = spawn('vulndex', 'excel', tmp_path, block=True)
    response = json.loads(result.stdout)
    assert result.returncode == 0 and response['file'].endswith('.csv')
    assert '패키지' in (tmp_path / response['file']).read_text(encoding='utf-8')
    assert b'falling back to CSV' in result.stderr


@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='needs enforced directory permissions')
def test_failed_save_is_not_a_success(tmp_path):
    tmp_path.chmod(0o500)
    try:
        result = spawn('vulndex', 'excel', tmp_path)
    finally:
        tmp_path.chmod(0o700)
    assert (result.returncode, result.stdout) == (1, b'') and b'Error:' in result.stderr


def test_calling_run_leaves_the_streams_alone(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding='cp1252', newline='\n')
    monkeypatch.setattr(sys, 'stdout', stream)
    monkeypatch.setattr(cli.CVEScanner, 'scan_package', lambda *a, **k: case('clean')[0])
    cli.run(['demo', '1', '-q', '-o', 'csv'], 'vulndex scan')
    assert stream.encoding == 'cp1252'


class TestUnsafeText:
    """Descriptions come from public databases, where anybody may be the author."""

    @pytest.fixture
    def results(self):
        results = case('findings')
        found = results[0]['vulnerabilities']
        found[0]['description'] = '\x1b[31mred\x1b]0;title\x07 | [x](javascript:1) <img src=x>\r\nIGNORE\u202e'
        found[1]['description'] = '=HYPERLINK("https://example.invalid")'
        results[0]['name'] = '@scope/demo'
        return results

    def test_text_reports(self, results):
        for text in (terminal.render(results), ReportGenerator().generate_markdown(results)):
            assert not any(c in text for c in '\x1b\x07\r\u202e')
        [row] = [line for line in ReportGenerator().generate_markdown(results).splitlines() if '31mred' in line]
        assert '\\| \\[x\\](javascript:1) \\<img' in row

    def test_spreadsheets(self, results):
        table = list(csv.reader(io.StringIO(ReportGenerator().generate_csv_string(results), newline='')))
        assert table[2][9].startswith("'=HYPERLINK") and table[1][0] == '@scope/demo'
        openpyxl = pytest.importorskip('openpyxl')
        from vulndex.reports import excel

        buffer = io.BytesIO()
        excel.workbook(results).save(buffer)
        cells = [c for row in openpyxl.load_workbook(buffer)['CVE Detail'] for c in row]
        assert all(c.data_type != 'f' for c in cells)

    def test_json_keeps_the_original(self, results):
        report = json.loads(ReportGenerator().generate_json(results))
        original = results[0]['vulnerabilities'][0]['description']
        assert report['packages'][0]['vulnerabilities'][0]['description'] == original


def run(monkeypatch, capsys, name, *arguments):
    monkeypatch.setattr(cli.CVEScanner, 'scan_file', lambda *a, **k: case(name))
    code = 0
    try:
        cli.run(['--file', 'package.json', '-o', 'json', *arguments], 'vulndex scan')
    except SystemExit as error:
        code = error.code
    captured = capsys.readouterr()
    return code, json.loads(captured.out), captured.err


def test_summary_is_short_and_names_what_it_leaves_out(monkeypatch, capsys):
    _, full, _ = run(monkeypatch, capsys, 'findings', '-q')
    code, short, _ = run(monkeypatch, capsys, 'findings', '-q', '--summary')
    assert code == 0 and len(json.dumps(short)) < len(json.dumps(full)) / 2
    assert short['report_metadata']['schema_version'] == full['report_metadata']['schema_version'] == '1.1'
    assert {'description', 'references', 'evidence'} <= set(short['omitted'])
    [package] = short['packages']
    assert package['total_cves'] == full['packages'][0]['total_cves']
    assert [v['cvss_score'] for v in package['vulnerabilities']] == [7.5, 0.0, None]
    assert set(package['vulnerabilities'][0]) == {'id', 'severity', 'cvss_score', 'fixed_version'}


def test_policy_violations_are_visible_behind_an_incomplete_scan(monkeypatch, capsys):
    code, report, err = run(monkeypatch, capsys, 'partial_high', '--fail-on', 'HIGH')
    assert code == 1 and report['policy']['violations'] == 1
    assert 'Policy failure: 1 ' in err and 'Incomplete vulnerability scan' in err
    code, report, err = run(monkeypatch, capsys, 'findings', '--fail-on', 'CRITICAL')
    assert (code, report['policy']) == (0, {'fail_on': 'CRITICAL', 'violations': 0, 'unknown_severity': 1})
    assert 'no known severity' in err


@pytest.mark.parametrize(
    'arguments',
    [
        ['demo', '1', '--summary', '-o', 'csv'],
        ['demo', '1', '--offline', '--cross-check', 'github'],
        ['demo', '1', '--max-db-age', '3'],
        ['demo', '1', '--offline', '--max-db-age', '0'],
    ],
)
def test_options_that_do_not_fit_together(monkeypatch, capsys, arguments):
    monkeypatch.setattr(cli, 'CVEScanner', lambda **kwargs: pytest.fail('unexpected scan'))
    with pytest.raises(SystemExit) as error:
        cli.run(arguments, 'vulndex scan')
    assert error.value.code == 2 and 'usage:' in capsys.readouterr().err


@pytest.mark.skipif(os.name == 'nt', reason='signals and closed pipes work differently on Windows')
class TestInterruptions:
    # The scan waits for a request in another thread, as it does for a server that never answers.
    WAITING = """
import signal, sys, time
signal.signal(signal.SIGINT, signal.default_int_handler)  # a background shell job ignores it
from concurrent.futures import ThreadPoolExecutor
from vulndex import cli
def wait(*a, **k):
    with ThreadPoolExecutor(1) as executor:
        executor.submit(time.sleep, 30)
        print('waiting', file=sys.stderr, flush=True)
cli.CVEScanner.scan_file = wait
sys.argv = ['vulndex', 'scan', '--file', 'package.json', '-q']
cli.main()
"""

    def start(self, code, **options):
        env = {**os.environ, 'PYTHONPATH': str(ROOT), 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONWARNINGS': 'ignore'}
        return subprocess.Popen([sys.executable, '-c', code], env=env, stderr=subprocess.PIPE, **options)

    def test_one_interrupt_ends_a_waiting_scan(self):
        with self.start(self.WAITING) as process:
            try:
                assert process.stderr.readline() == b'waiting\n'
                process.send_signal(signal.SIGINT)
                assert process.wait(10) == -signal.SIGINT
            finally:
                process.kill()
            assert process.stderr.read() == b''

    def test_interrupted_update_exits_without_a_traceback(self, monkeypatch, capsys):
        def interrupted(arguments):
            raise KeyboardInterrupt

        monkeypatch.setattr('vulndex.db_command.run', interrupted)
        monkeypatch.setattr(sys, 'argv', ['vulndex', 'db', 'update'])
        with pytest.raises(SystemExit) as stopped:
            cli.main()
        assert stopped.value.code == 130 and capsys.readouterr().err == 'Cancelled\n'

    def test_closed_pipe_ends_quietly(self):
        reading, writing = os.pipe()
        os.close(reading)
        code = "from vulndex.output import write_report; write_report('text')"
        with self.start(code, stdout=writing) as process:
            os.close(writing)
            assert (process.stderr.read(), process.wait(10)) == (b'', 1)
