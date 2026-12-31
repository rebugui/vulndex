"""Install, update, yank, recover and remove with pipx and uv (tests T6 and T7 of docs/design/refactoring-spec.md).

Not collected by pytest: it needs pipx, uv and network access for the dependencies. CI runs it, or:

    python tests/packaging/install_cycle.py
"""

import functools
import hashlib
import http.server
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLD_NAME = '28a87b5'  # the last commit published as open-cve-scanner
VERSIONS = ('99.0.1', '99.0.2', '99.0.3')  # above anything on PyPI
SUFFIX = '.exe' if os.name == 'nt' else ''
PYTHON = os.environ.get('INSTALL_PYTHON') or sys.executable  # pipx refuses one that others can overwrite


def run(*command, check=True, **options):
    result = subprocess.run([str(c) for c in command], text=True, encoding='utf-8', capture_output=True, **options)
    if check and result.returncode:
        sys.exit(f'FAILED {command}\n{result.stdout[-2000:]}\n{result.stderr[-3000:]}')
    return result


def tree(commit: str, target: Path) -> Path:
    archive = target.with_suffix('.tar')
    run('git', 'archive', '-o', archive, commit, cwd=ROOT)
    with tarfile.open(archive) as files:
        files.extractall(target)
    return target


class Index:
    """A package index on this computer that holds only vulndex."""

    def __init__(self, folder: Path):
        self.folder = folder / 'simple' / 'vulndex'
        self.folder.mkdir(parents=True)

        class Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *args):
                pass

        handler = functools.partial(Handler, directory=str(folder))
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.url = f'http://127.0.0.1:{server.server_port}/simple/'

    def offer(self, *wheels: Path, yanked: str = '') -> None:
        links = []
        for wheel in wheels:
            shutil.copy(wheel, self.folder)
            mark = ' data-yanked="broken"' if yanked and yanked in wheel.name else ''
            digest = hashlib.sha256(wheel.read_bytes()).hexdigest()
            links.append(f'<a href="{wheel.name}#sha256={digest}"{mark}>{wheel.name}</a>')
        (self.folder / 'index.html').write_text(f'<!DOCTYPE html><html><body>{"".join(links)}</body></html>')


class Tool:
    def __init__(self, name: str, folder: Path, index: Index):
        self.command = {'pipx': ['pipx'], 'uv': ['uv', 'tool']}[name]
        self.name, self.bin = name, folder / 'bin'
        self.reports = folder / 'reports'
        self.reports.mkdir(parents=True)
        pypi = 'https://pypi.org/simple/'
        self.env = {
            **os.environ,
            'PIPX_HOME': str(folder / 'pipx'),
            'PIPX_BIN_DIR': str(self.bin),
            'PIPX_DEFAULT_PYTHON': PYTHON,
            'PIP_INDEX_URL': index.url,
            'PIP_EXTRA_INDEX_URL': pypi,
            'PIP_NO_CACHE_DIR': '1',
            'UV_TOOL_DIR': str(folder / 'uv'),
            'UV_TOOL_BIN_DIR': str(self.bin),
            'UV_INDEX': index.url,
            'UV_DEFAULT_INDEX': pypi,
            'UV_NO_CACHE': '1',
            'UV_PYTHON': PYTHON,
            'VULNDEX_CACHE_DIR': str(folder / 'cache'),
        }

    def __call__(self, *arguments, check=True):
        return run(*self.command, *arguments, check=check, env=self.env, cwd=self.reports)

    def expect(self, step: str, version) -> None:
        for name in ('vulndex', 'cvelens', 'cve-scanner'):
            path = self.bin / f'{name}{SUFFIX}'
            if version is None:
                assert not path.exists(), (step, name, 'still exists')
                continue
            assert 'usage' in run(path, '--help', env=self.env).stdout.lower(), (step, name)
            if name != 'cve-scanner':  # it has no --version
                shown = run(path, '--version', env=self.env).stdout.split()[-1]
                assert shown == version, (step, name, shown, version)
        print(f'ok  {self.name:4} {step}', flush=True)


def cycle(tool: Tool, index: Index, wheels: list) -> None:
    a, b, c = VERSIONS
    index.offer(wheels[0])
    tool('install', 'vulndex')
    tool.expect('install', a)
    command = [tool.bin / f'vulndex{SUFFIX}', 'scan', 'demo', '1.0', '-e', 'npm', '--offline', '-o', 'json']
    report = tool.reports / 'report.json'
    report.write_text(run(*command, check=False, env=tool.env).stdout, encoding='utf-8')
    index.offer(*wheels[:2])
    tool('upgrade', 'vulndex')
    tool.expect('upgrade', b)
    index.offer(*wheels[:2], yanked=b)
    tool('upgrade', 'vulndex', check=False)
    tool.expect('a yanked version stays installed', b)
    tool('uninstall', 'vulndex')
    tool('install', f'vulndex=={a}')
    tool.expect('recover the previous version', a)
    index.offer(*wheels, yanked=b)
    tool('uninstall', 'vulndex')
    tool('install', 'vulndex')
    tool.expect('return to the newest version', c)
    tool('uninstall', 'vulndex')
    tool.expect('uninstall', None)
    assert '"packages"' in report.read_text(encoding='utf-8'), 'the report was changed'


def migrate(tool: Tool, old: Path) -> None:
    tool('install', old)
    tool('uninstall', 'open-cve-scanner')
    tool.expect('old name removed', None)
    tool('install', 'vulndex')
    tool.expect('moved from the old name', VERSIONS[-1])
    tool('uninstall', 'vulndex')


def main() -> None:
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as name:
        work = Path(name)
        wheels = []
        current = re.search(r'^version = "(.+)"$', (ROOT / 'pyproject.toml').read_text(encoding='utf-8'), re.M).group(1)
        for version in VERSIONS:
            source = tree('HEAD', work / f'source-{version}')
            for path in (source / 'pyproject.toml', *source.glob('*/__init__.py')):
                text = path.read_text(encoding='utf-8')
                path.write_text(text.replace(f'"{current}"', f'"{version}"'), encoding='utf-8')
            run(sys.executable, '-m', 'pip', 'wheel', source, '--no-deps', '-w', work / 'wheels')
            [wheel] = (work / 'wheels').glob(f'vulndex-{version}-*.whl')
            wheels.append(wheel)
        old = tree(OLD_NAME, work / 'old')
        for tool in ('pipx', 'uv'):
            index = Index(work / f'index-{tool}')
            cycle(Tool(tool, work / tool, index), index, wheels)
            migrate(Tool(tool, work / f'{tool}-old', index), old)


if __name__ == '__main__':
    main()
