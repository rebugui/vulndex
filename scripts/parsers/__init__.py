"""Compatibility path for 1.x: dictionaries built from the readers in ``vulndex.parsers``."""

import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional

from vulndex import parsers as _readers
from vulndex.model import Component


class BaseParser(ABC):
    """Base class for dependency file parsers"""

    @abstractmethod
    def parse(self, file_path: str) -> list[dict]:
        """Return dependencies with 'name', 'version' (None when unresolved) and 'ecosystem'."""


def _dictionary(component: Component) -> dict:
    result = {'name': component.name, 'version': component.version, 'ecosystem': component.ecosystem}
    if component.constraint is not None:
        result['constraint'] = component.constraint
        result['version_source'] = component.version_source
    if component.dev:
        result['dev'] = True
    return result


def _parser(name: str, reader) -> type:
    def parse(self, file_path: str) -> list[dict]:
        entries = reader(Path(file_path))
        components = (e if isinstance(e, Component) else e.component for e in entries)
        return [_dictionary(c) for c in components if c]

    return type(name, (BaseParser,), {'parse': parse, '__doc__': reader.__doc__, '__module__': __name__})


PackageJsonParser = _parser('PackageJsonParser', _readers.read_package_json)
PackageLockParser = _parser('PackageLockParser', _readers.read_package_lock)
RequirementsTxtParser = _parser('RequirementsTxtParser', _readers.read_requirements)
PipfileLockParser = _parser('PipfileLockParser', _readers.read_pipfile_lock)
PomXmlParser = _parser('PomXmlParser', _readers.read_pom)
BuildGradleParser = _parser('BuildGradleParser', _readers.read_gradle)
GoModParser = _parser('GoModParser', _readers.read_go_mod)
CargoLockParser = _parser('CargoLockParser', _readers.read_cargo_lock)
ComposerLockParser = _parser('ComposerLockParser', _readers.read_composer_lock)
GemfileLockParser = _parser('GemfileLockParser', _readers.read_gemfile_lock)

PARSERS = {
    'package.json': PackageJsonParser,
    'package-lock.json': PackageLockParser,
    'requirements.txt': RequirementsTxtParser,
    'Pipfile.lock': PipfileLockParser,
    'pom.xml': PomXmlParser,
    'build.gradle': BuildGradleParser,
    'build.gradle.kts': BuildGradleParser,
    'go.mod': GoModParser,
    'Cargo.lock': CargoLockParser,
    'composer.lock': ComposerLockParser,
    'Gemfile.lock': GemfileLockParser,
}


def get_parser(filename: str) -> Optional[BaseParser]:
    """Get parser for filename"""
    parser_class = PARSERS.get(filename)
    return parser_class() if parser_class else None


def parse_file(file_path: str) -> list[dict]:
    """Parse dependency file and return dependencies"""
    filename = os.path.basename(file_path)
    parser = get_parser(filename)
    if not parser:
        raise ValueError(f'Unsupported file format: {filename}')
    return parser.parse(file_path)
