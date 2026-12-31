"""Read dependency files.

Each reader yields one ``Component`` or one ``InputIssue`` per declaration, so nothing that
could not be understood disappears silently. Readers never access the network, never run
anything and never read files outside the directory of the scanned file.
"""

import json
import re
import xml.etree.ElementTree as ElementTree
from collections.abc import Iterator
from difflib import get_close_matches
from pathlib import Path
from typing import Callable, NamedTuple, Optional, Union
from urllib.parse import urlsplit

import toml
from packaging.requirements import InvalidRequirement, Requirement
from packaging.version import InvalidVersion, Version
from semantic_version import NpmSpec
from semantic_version import Version as SemVer

from .evaluate import normalise_name
from .model import Component, InputIssue

Entry = Union[Component, InputIssue]
MAX_FILE_BYTES = 100 * 1024 * 1024
MAX_INCLUDE_DEPTH = 10


class ParsedFile(NamedTuple):
    components: tuple[Component, ...]
    issues: tuple[InputIssue, ...]


def _read(path: Path) -> str:
    if path.stat().st_size > MAX_FILE_BYTES:
        raise ValueError(f'{path.name} is larger than {MAX_FILE_BYTES} bytes')
    return path.read_text(encoding='utf-8-sig')


def _json(path: Path) -> dict:
    try:
        data = json.loads(_read(path))
    except RecursionError as error:
        raise ValueError(f'{path.name} is nested too deeply') from error
    if not isinstance(data, dict):
        raise ValueError(f'{path.name} does not contain a JSON object')
    return data


def _mapping(value) -> dict:
    return value if isinstance(value, dict) else {}


def _section(data: dict, name: str) -> dict:
    """A part of the file that lists dependencies. Reading a wrong type as empty would hide them."""
    value = data.get(name)
    if value is None or value == []:
        return {}  # nothing is listed
    if not isinstance(value, dict):
        raise ValueError(f'"{name}" is not an object')
    return value


def _component(ecosystem: str, name: str, version: str, location: str, **extra) -> Component:
    extra.setdefault('version_source', location.split(':')[0])
    return Component(ecosystem, name, version, extra.pop('declared', f'{name} {version}'), location, 'file', **extra)


def _unresolved(ecosystem: str, name: str, declared: str, location: str, detail: str = '', **extra) -> InputIssue:
    component = Component(ecosystem, name, None, declared, location, 'file', **extra)
    return InputIssue('version_unresolved', declared, location, name, detail or None, component=component)


def _uncovered(code: str, name: Optional[str], declared: str, location: str) -> InputIssue:
    """Local packages and Git, path or URL dependencies: no advisory source knows them."""
    return InputIssue(code, _without_credentials(declared), location, name, blocking=False)


def _without_credentials(text: str) -> str:
    return re.sub(r'(?<=://)[^/@\s]+@', '', text)


# --- npm -----------------------------------------------------------------------------------------

_EXACT_NPM = re.compile(r'\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?')
_NPM_LOCAL = ('file:', 'link:', 'workspace:', 'portal:')
_NPM_REMOTE = re.compile(r'(?:git|github:|gitlab:|bitbucket:|gist:|https?:|ssh:)|[\w.-]+/[\w.-]+(?:#.*)?$')


def _npm_alias(text: str) -> tuple[str, str]:
    """'npm:@scope/name@^1.0.0' -> ('@scope/name', '^1.0.0')"""
    target = text[len('npm:') :]
    position = target.rfind('@')
    return (target[:position], target[position + 1 :]) if position > 0 else (target, '*')


def _npm_entry(name: str, version: Optional[str], source: str, location: str, dev: bool) -> Entry:
    declared = f'{name} {version or source}'
    if not version:
        return _unresolved('npm', name, declared, location, dev=dev)
    if version.startswith('npm:'):
        name, version = _npm_alias(version)
    for text in (version, source):
        if text.startswith(_NPM_LOCAL):
            return _uncovered('local_package', name, declared, location)
        if text.startswith(('git', 'ssh:')):
            return _uncovered('non_registry_source', name, declared, location)
    if version.startswith('http'):
        return _uncovered('non_registry_source', name, declared, location)
    return _component('npm', name, version, location, declared=declared, dev=dev)


def read_package_lock(path: Path) -> Iterator[Entry]:
    data = _json(path)
    if _section(data, 'packages'):
        for key, info in _section(data, 'packages').items():
            if not key:
                continue  # the project itself
            info = _mapping(info)
            name = info.get('name') or key.rsplit('node_modules/', 1)[-1]
            if info.get('link') or 'node_modules/' not in key:
                yield _uncovered('local_package', name, key, path.name)
                continue
            yield _npm_entry(
                name, info.get('version'), str(info.get('resolved') or ''), path.name, bool(info.get('dev'))
            )
        return

    pending = [_section(data, 'dependencies')]
    while pending:
        for name, info in pending.pop().items():
            info = _mapping(info)
            yield _npm_entry(
                name, info.get('version'), str(info.get('resolved') or ''), path.name, bool(info.get('dev'))
            )
            if info.get('dependencies'):
                pending.append(_mapping(info['dependencies']))


def read_package_json(path: Path) -> Iterator[Entry]:
    data = _json(path)
    lock_path = path.with_name('package-lock.json')
    lock = {}
    if lock_path.is_file():
        if path.parent.resolve() in lock_path.resolve().parents:
            lock = _json(lock_path)
        else:
            yield InputIssue('include_outside_root', 'symbolic link', lock_path.name)
    for section in ('dependencies', 'optionalDependencies', 'devDependencies'):
        dev = section == 'devDependencies'
        for name, constraint in _section(data, section).items():
            if section == 'dependencies' and name in _mapping(data.get('optionalDependencies')):
                continue  # npm lets the optional entry win
            declared = f'{name} {constraint}'
            if not isinstance(constraint, str):
                yield InputIssue('unreadable_declaration', declared, path.name, name)
                continue
            if constraint.startswith(_NPM_LOCAL):
                yield _uncovered('local_package', name, declared, path.name)
                continue
            target, requested = _npm_alias(constraint) if constraint.startswith('npm:') else (name, constraint)
            if not constraint.startswith('npm:') and _NPM_REMOTE.match(constraint):
                yield _uncovered('non_registry_source', name, declared, path.name)
                continue
            if 'packages' in lock:
                locked = _mapping(_mapping(lock['packages']).get(f'node_modules/{name}'))
            else:
                locked = _mapping(_mapping(lock.get('dependencies')).get(name))
            version = locked.get('version')
            if version and version.startswith('npm:'):
                version = _npm_alias(version)[1]
            common = {'declared': declared, 'constraint': constraint, 'dev': dev}
            if version and _npm_satisfies(version, requested):
                yield _component('npm', target, version, path.name, version_source=lock_path.name, **common)
            elif _EXACT_NPM.fullmatch(requested):
                yield _component('npm', target, requested, path.name, **common)
            else:
                yield _unresolved('npm', target, declared, path.name, constraint=constraint, dev=dev)


def _npm_satisfies(version: str, constraint: str) -> bool:
    try:
        return SemVer(version) in NpmSpec(constraint)
    except ValueError:
        return False


# --- PyPI ----------------------------------------------------------------------------------------


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Join backslash continuations and drop comments, keeping the first line number."""
    start, buffer = 0, ''
    for number, line in enumerate([*text.splitlines(), ''], 1):
        start = start if buffer else number
        if line.endswith('\\') and not line.lstrip().startswith('#'):
            buffer += line[:-1] + ' '
            continue
        logical = re.sub(r'(^|\s)#.*$', '', buffer + line).strip()
        buffer = ''
        if logical:
            yield start, logical


_PIP_INCLUDES = ('-r', '--requirement', '-c', '--constraint')
_PIP_OPTIONS = {'--require-hashes'}  # resembles --requirement


class _Requirements:
    def __init__(self, path: Path):
        self.root = path.parent.resolve()
        self.pins: dict[str, str] = {}
        self.visited: set[tuple[Path, bool]] = set()

    def read(self, path: Path, constraints: bool = False, depth: int = 0) -> Iterator[Entry]:
        resolved = path.resolve()
        if (resolved, constraints) in self.visited:
            return
        self.visited.add((resolved, constraints))
        shown = resolved.relative_to(self.root).as_posix() if depth else path.name
        for number, line in _logical_lines(_read(resolved)):
            location = f'{shown}:{number}'
            include = re.fullmatch(r'(-r|--requirement|-c|--constraint)(?:\s+|\s*=\s*|(?<=-[rc]))(.+)', line)
            if include:
                as_constraints = constraints or include.group(1) in ('-c', '--constraint')
                yield from self._include(
                    resolved, include.group(2).strip('"\' '), as_constraints, depth, location, line
                )
            elif constraints:
                self._pin(line)
            else:
                yield from self._requirement(line, location)

    def _include(self, parent: Path, target: str, constraints: bool, depth: int, location: str, line: str):
        def problem(code):
            return InputIssue(code, _without_credentials(line), location)

        if urlsplit(target).scheme in ('http', 'https', 'file'):
            yield problem('include_not_local')
            return
        path = (parent.parent / target).resolve()  # follows symbolic links before the check
        if self.root not in path.parents:
            yield problem('include_outside_root')
        elif depth >= MAX_INCLUDE_DEPTH:
            yield problem('include_too_deep')
        elif not path.is_file():
            yield problem('include_missing')
        else:
            yield from self.read(path, constraints, depth + 1)

    @staticmethod
    def _pinned(requirement: Requirement) -> Optional[str]:
        specifiers = list(requirement.specifier)
        if len(specifiers) == 1 and specifiers[0].operator in ('==', '===') and '*' not in specifiers[0].version:
            return specifiers[0].version
        return None

    def _pin(self, line: str) -> None:
        try:
            requirement = Requirement(re.split(r'\s--', line, maxsplit=1)[0])
        except InvalidRequirement:
            return
        version = self._pinned(requirement)
        if version:
            self.pins[normalise_name('PyPI', requirement.name)] = version

    def _requirement(self, line: str, location: str) -> Iterator[Entry]:
        editable = re.match(r'(?:-e|--editable)(?:\s+|\s*=\s*)(.+)', line)
        if line.startswith('-') and not editable:
            option = re.split(r'[\s=]', line, maxsplit=1)[0]
            if option not in _PIP_OPTIONS and get_close_matches(option, _PIP_INCLUDES, 1, 0.8):
                yield InputIssue('unreadable_declaration', line, location)
            return  # an option such as --index-url, not a dependency
        text = editable.group(1) if editable else re.split(r'\s--', line, maxsplit=1)[0].strip()
        is_path = re.match(r'(?:[a-z+]+://|git\+|\.{0,2}/|~/|[A-Za-z]:\\)', text)
        if editable or is_path or re.fullmatch(r'\S+\.(?:whl|zip|tar\.gz)', text):
            egg = re.search(r'[#&]egg=([\w.-]+)', line)
            yield _uncovered('non_registry_source', egg.group(1) if egg else None, text, location)
            return
        try:
            requirement = Requirement(text)
        except InvalidRequirement:
            yield InputIssue('unreadable_declaration', text, location)
            return
        if requirement.url:
            yield _uncovered('non_registry_source', requirement.name, text, location)
            return
        constraint, version = str(requirement.specifier), self._pinned(requirement)
        if version:
            yield _component('PyPI', requirement.name, version, location, declared=text, constraint=constraint)
        else:
            yield _unresolved('PyPI', requirement.name, text, location, constraint=constraint)


def read_requirements(path: Path) -> Iterator[Entry]:
    reader = _Requirements(path)
    entries = list(reader.read(path))
    for entry in entries:  # constraint files may follow the requirements they pin
        component = entry.component if isinstance(entry, InputIssue) else None
        version = reader.pins.get(normalise_name('PyPI', component.name)) if component else None
        if version and Requirement(component.declared).specifier.contains(version, prereleases=True):
            yield _component(
                'PyPI',
                component.name,
                version,
                component.location,
                declared=component.declared,
                constraint=component.constraint,
                version_source='constraints',
            )
        else:
            yield entry


def read_pipfile_lock(path: Path) -> Iterator[Entry]:
    data = _json(path)
    for section in ('default', 'develop'):
        for name, info in _section(data, section).items():
            info = _mapping(info)
            declared, dev = f'{name} {info.get("version") or ""}'.strip(), section == 'develop'
            if any(info.get(key) for key in ('git', 'path', 'file', 'hg', 'svn')):
                yield _uncovered('non_registry_source', name, declared, path.name)
                continue
            version = re.sub(r'^={2,3}\s*', '', str(info.get('version') or ''))
            try:
                Version(version)
            except InvalidVersion:
                yield _unresolved('PyPI', name, declared, path.name, constraint=info.get('version'), dev=dev)
                continue
            yield _component('PyPI', name, version, path.name, declared=declared, dev=dev)


# --- Maven and Gradle ----------------------------------------------------------------------------


def _fixed_maven_version(version: str) -> Optional[str]:
    exact = re.fullmatch(r'\[([^,\[\]()]+)\]', version)
    version = exact.group(1).strip() if exact else version
    if not version or re.search(r'[\[\](),${}+\s]', version) or version.lower() in ('latest', 'release'):
        return None
    return None if version.lower().startswith('latest.') else version


def read_pom(path: Path) -> Iterator[Entry]:
    text = _read(path)
    if re.search(r'<!(?:DOCTYPE|ENTITY)', text, re.IGNORECASE):
        raise ValueError('pom.xml with a document type declaration is not supported')
    try:
        project = ElementTree.fromstring(text)
    except ElementTree.ParseError as error:
        raise ValueError(f'{path.name} is not valid XML: {error}') from error
    for element in project.iter():
        if isinstance(element.tag, str):
            element.tag = element.tag.rsplit('}', 1)[-1]

    properties = {e.tag: (e.text or '').strip() for e in project.findall('properties/*') if isinstance(e.tag, str)}
    for field in ('groupId', 'artifactId', 'version'):
        value = project.findtext(field) or project.findtext(f'parent/{field}')
        if value:
            properties[f'project.{field}'] = properties[f'pom.{field}'] = value.strip()
        if project.findtext(f'parent/{field}'):
            properties[f'project.parent.{field}'] = project.findtext(f'parent/{field}').strip()

    def value_of(element, field: str) -> str:
        value = (element.findtext(field) or '').strip()
        for _ in range(10):
            replaced = re.sub(r'\$\{([^}]+)\}', lambda m: properties.get(m.group(1), m.group(0)), value)
            if replaced == value:
                break
            value = replaced
        return value

    managed = {}
    for element in project.findall('dependencyManagement/dependencies/dependency'):
        if value_of(element, 'scope') != 'import':
            managed[value_of(element, 'groupId'), value_of(element, 'artifactId')] = value_of(element, 'version')

    # Not every <module>: the settings of a plugin can contain them too.
    listed = project.findall('modules/module') + project.findall('profiles/profile/modules/module')
    modules = [(e.text or '').strip() for e in listed]
    if modules:
        yield _uncovered('modules_not_scanned', None, ', '.join(dict.fromkeys(modules)), path.name)

    declarations = project.findall('dependencies/dependency')
    declarations += project.findall('profiles/profile/dependencies/dependency')
    for element in declarations:
        group, artifact = value_of(element, 'groupId'), value_of(element, 'artifactId')
        name, scope = f'{group}:{artifact}', value_of(element, 'scope')
        raw = value_of(element, 'version') or managed.get((group, artifact), '')
        declared = f'{name} {raw}'.strip()
        if not group or not artifact or '${' in name:
            yield InputIssue('unreadable_declaration', declared, path.name, name)
        elif scope == 'system':
            yield _uncovered('non_registry_source', name, declared, path.name)
        else:
            version = _fixed_maven_version(raw)
            if version:
                yield _component('Maven', name, version, path.name, declared=declared, dev=scope == 'test')
            else:
                yield _unresolved(
                    'Maven',
                    name,
                    declared,
                    path.name,
                    '' if raw else 'defined in a parent POM or BOM',
                    constraint=raw or None,
                    dev=scope == 'test',
                )


_GRADLE_STATEMENT = re.compile(
    r'^[ \t]*((?:[a-z]\w*)?(?:[iI]mplementation|[cC]ompileOnly|[rR]untimeOnly|[aA]nnotationProcessor)|(?:[a-z]\w*)?Api|api'
    r'|compile|testCompile|runtime|testRuntime|kapt|ksp|classpath|developmentOnly)\b(?=[ \t]*[(\'"]|[ \t]+[\w(])',
    re.MULTILINE,
)
_STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'')


def _blank_comments(text: str) -> str:
    """Replace comments by spaces, leaving '//' inside strings and all line breaks alone."""

    def blank(match):
        token = match.group()
        return re.sub(r'[^\n]', ' ', token) if token.startswith('/') else token

    return re.sub(rf'{_STRING.pattern}|//[^\n]*|/\*.*?\*/', blank, text, flags=re.DOTALL)


def _gradle_argument(text: str, start: int) -> str:
    """The argument of one statement: to the closing bracket, or to the end of the line."""
    depth, position = 0, start
    while position < len(text):
        string = _STRING.match(text, position)
        if string:
            position = string.end()
            continue
        char = text[position]
        depth += (char == '(') - (char == ')')
        if depth == 0 and (char == ')' or char == '{'):
            position += char == ')'
            break
        if char == '\n' and depth == 0 and not text[start:position].rstrip().endswith(','):
            break
        position += 1
    return text[start:position].strip()


def read_gradle(path: Path) -> Iterator[Entry]:
    text = _blank_comments(_read(path))
    for match in _GRADLE_STATEMENT.finditer(text):
        argument = _gradle_argument(text, match.end())
        location = f'{path.name}:{text.count(chr(10), 0, match.start()) + 1}'
        dev = match.group(1).lower().startswith(('test', 'androidtest'))
        declared = re.sub(r'\s+', ' ', argument)
        fields = dict(re.findall(r'\b(group|name|version)\s*[:=]\s*[\'"]([^\'"]*)[\'"]', argument))
        strings = [a or b for a, b in _STRING.findall(argument)]
        if re.search(r'\bproject\s*\(', argument):
            yield _uncovered('local_package', None, declared, location)
        elif re.search(r'\b(?:files|fileTree)\s*\(', argument):
            yield _uncovered('non_registry_source', None, declared, location)
        elif fields.get('group') and fields.get('name'):
            yield _gradle_entry([fields['group'], fields['name'], fields.get('version', '')], declared, location, dev)
        elif strings and all(':' in s for s in strings):
            for string in strings:
                yield _gradle_entry(string.split('@')[0].split(':'), string, location, dev)
        else:
            yield InputIssue(
                'version_unresolved',
                declared,
                location,
                declared.strip('() '),
                'variables and version catalogs are not evaluated',
            )


def _gradle_entry(parts: list[str], declared: str, location: str, dev: bool) -> Entry:
    name = ':'.join(parts[:2])
    version = _fixed_maven_version(parts[2].strip()) if len(parts) > 2 else None
    if version and '$' not in name:
        return _component('Maven', name, version, location, declared=declared, dev=dev)
    return _unresolved('Maven', name, declared, location, constraint=parts[2] if len(parts) > 2 else None, dev=dev)


# --- Go ------------------------------------------------------------------------------------------


def read_go_mod(path: Path) -> Iterator[Entry]:
    required, replaced, excluded = [], {}, set()
    block = None
    for number, raw in enumerate(_read(path).splitlines(), 1):
        line = raw.split('//', 1)[0].strip()
        if not line:
            continue
        if line == ')':
            block = None
            continue
        opening = re.fullmatch(r'(\w+)\s*\(', line)
        if opening:
            block = opening.group(1)
            continue
        directive, words = (block, line.split()) if block else (line.split()[0], line.split()[1:])
        words = [w.strip('"`') for w in words]
        if directive == 'require':
            required.append((number, words))
        elif directive == 'exclude' and len(words) == 2:
            excluded.add(tuple(words))
        elif directive == 'replace' and '=>' in words:
            arrow = words.index('=>')
            old, new = words[:arrow], words[arrow + 1 :]
            if old and new:
                replaced[old[0], old[1] if len(old) > 1 else None] = new

    for number, words in required:
        location, declared = f'{path.name}:{number}', ' '.join(words)
        if len(words) != 2:
            yield InputIssue('unreadable_declaration', declared, location)
            continue
        name, version = words
        target = replaced.get((name, version)) or replaced.get((name, None))
        if target and len(target) == 1:
            yield _uncovered('local_package', name, f'{declared} => {target[0]}', location)
        elif target:
            yield _component(
                'Go', target[0], re.sub('^v', '', target[1]), location, declared=f'{declared} => {" ".join(target)}'
            )
        elif (name, version) in excluded:
            yield _unresolved('Go', name, declared, location, 'this version is excluded in go.mod')
        else:
            yield _component('Go', name, re.sub('^v', '', version), location, declared=declared)


# --- Cargo, Composer, Bundler --------------------------------------------------------------------

_CRATES_IO = (
    'registry+https://github.com/rust-lang/crates.io-index',
    'registry+sparse+https://index.crates.io/',
    'sparse+https://index.crates.io/',
)


def read_cargo_lock(path: Path) -> Iterator[Entry]:
    try:
        data = toml.loads(_read(path))
    except (toml.TomlDecodeError, IndexError) as error:
        raise ValueError(f'{path.name} is not valid TOML: {error}') from error
    for package in data.get('package') or []:
        name, version, source = (str(package.get(key) or '') for key in ('name', 'version', 'source'))
        declared = f'{name} {version} {source}'.strip()
        if not name or not version:
            yield InputIssue('unreadable_declaration', declared, path.name, name or None)
        elif not source:
            yield _uncovered('local_package', name, declared, path.name)
        elif source not in _CRATES_IO:
            yield _uncovered('non_registry_source', name, declared, path.name)
        else:
            yield _component('crates.io', name, version, path.name)


def read_composer_lock(path: Path) -> Iterator[Entry]:
    data = _json(path)
    for section in ('packages', 'packages-dev'):
        for package in data.get(section) or []:
            package = _mapping(package)
            name, version = str(package.get('name') or ''), str(package.get('version') or '')
            declared, dev = f'{name} {version}'.strip(), section == 'packages-dev'
            if not name:
                yield InputIssue('unreadable_declaration', declared, path.name)
            elif _mapping(package.get('dist')).get('type') == 'path':
                yield _uncovered('local_package', name, declared, path.name)
            elif not version or version.startswith('dev-') or version.endswith('-dev'):
                yield _unresolved(
                    'Packagist',
                    name,
                    declared,
                    path.name,
                    'a branch, not a release',
                    constraint=version or None,
                    dev=dev,
                )
            else:
                yield _component('Packagist', name, re.sub('^v', '', version), path.name, declared=declared, dev=dev)


_GEM_PLATFORM = re.compile(
    r'-((?:x86|x64|x86_64|arm|arm64|armv\d\w*|aarch64|universal|java|jruby|mswin|mingw|ruby|sparc|powerpc|ppc|s390|riscv64)'
    r'(?:[-_\w.]*)?)$'
)


def read_gemfile_lock(path: Path) -> Iterator[Entry]:
    section = None
    for number, line in enumerate(_read(path).splitlines(), 1):
        if line and not line.startswith(' '):
            section = line.strip()
            continue
        match = re.fullmatch(r' {4}(\S+) \(([^)]+)\)', line.rstrip())
        if not match:
            continue
        name, version = match.groups()
        location, declared = f'{path.name}:{number}', line.strip()
        if section == 'GEM':
            yield _component('RubyGems', name, _GEM_PLATFORM.sub('', version), location, declared=declared)
        elif section == 'PATH':
            yield _uncovered('local_package', name, declared, location)
        elif section in ('GIT', 'PLUGIN SOURCE'):
            yield _uncovered('non_registry_source', name, declared, location)


READERS: dict[str, Callable[[Path], Iterator[Entry]]] = {
    'package.json': read_package_json,
    'package-lock.json': read_package_lock,
    'requirements.txt': read_requirements,
    'Pipfile.lock': read_pipfile_lock,
    'pom.xml': read_pom,
    'build.gradle': read_gradle,
    'build.gradle.kts': read_gradle,
    'go.mod': read_go_mod,
    'Cargo.lock': read_cargo_lock,
    'composer.lock': read_composer_lock,
    'Gemfile.lock': read_gemfile_lock,
}


def parse_file(path) -> ParsedFile:
    path = Path(path)
    reader = READERS.get(path.name)
    if not reader:
        raise ValueError(f'Unsupported file format: {path.name}')
    entries = list(reader(path))
    return ParsedFile(
        tuple(e for e in entries if isinstance(e, Component)),
        tuple(e for e in entries if isinstance(e, InputIssue)),
    )
