#!/usr/bin/env python3
"""
Dependency File Parsers
"""

import json
import re
import os
from pathlib import Path
from semantic_version import NpmSpec, Version as SemVer
from packaging.requirements import Requirement, InvalidRequirement
from typing import Dict, List, Optional
from abc import ABC, abstractmethod


class BaseParser(ABC):
    """Base class for dependency file parsers"""
    
    @abstractmethod
    def parse(self, file_path: str) -> List[Dict]:
        """
        Parse dependency file
        
        Args:
            file_path: Path to dependency file
            
        Returns:
            List of dependency dictionaries with 'name' and 'version' keys
        """
        pass
    
    def _read_file(self, file_path: str) -> str:
        """Read file contents"""
        with open(file_path, 'r', encoding='utf-8') as f:
            return f.read()


class PackageJsonParser(BaseParser):
    """Parser for package.json (npm)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        data = json.loads(content)
        
        lock_path = Path(file_path).with_name("package-lock.json")
        lock = json.loads(lock_path.read_text(encoding="utf-8")) if lock_path.is_file() else {}
        dependencies = []
        for section in ("dependencies", "devDependencies"):
            for name, constraint in data.get(section, {}).items():
                if constraint.startswith(("git", "file:", "http")):
                    continue
                entry = (lock.get("packages", {}).get("node_modules/" + name, {})
                         if "packages" in lock else lock.get("dependencies", {}).get(name, {}))
                version = entry.get("version")
                target = entry.get("name") or name
                requested = constraint
                if constraint.startswith("npm:"):
                    alias = constraint[4:]
                    pos = alias.rfind("@")
                    target, requested = (alias[:pos], alias[pos + 1:]) if pos > 0 else (alias, "*")
                if version:
                    try:
                        if SemVer(version) not in NpmSpec(requested):
                            version = None
                    except ValueError:
                        version = None
                source = "package-lock.json" if version else "package.json"
                if not version and re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]+)?", requested):
                    version = requested
                dep = dict(name=target, version=version, ecosystem="npm", constraint=constraint,
                           version_source=source if version else None)
                if section == "devDependencies":
                    dep["dev"] = True
                dependencies.append(dep)
        return dependencies


class PackageLockParser(BaseParser):
    """Parser for package-lock.json (npm)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        data = json.loads(content)
        
        dependencies = []
        
        # Lockfile version 2+ uses 'packages'
        if 'packages' in data:
            for name, info in data.get('packages', {}).items():
                if not name.startswith('node_modules/'):
                    continue
                name = info.get('name') or name.rsplit('node_modules/', 1)[-1]
                
                version = info.get('version')
                if version:
                    dependencies.append({
                        'name': name,
                        'version': version,
                        'ecosystem': 'npm'
                    })
        
        # Lockfile version 1 uses 'dependencies'
        elif 'dependencies' in data:
            for name, info in data.get('dependencies', {}).items():
                version = info.get('version')
                if version:
                    dependencies.append({
                        'name': name,
                        'version': version,
                        'ecosystem': 'npm'
                    })
        
        return dependencies


class RequirementsTxtParser(BaseParser):
    """Parser for requirements.txt (Python/PyPI)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        for line in content.split('\n'):
            line = line.strip()
            
            # Skip comments and empty lines
            if not line or line.startswith('#'):
                continue
            
            # Skip options
            if line.startswith('-'):
                continue
            
            try:
                req = Requirement(line.split(" #", 1)[0])
            except InvalidRequirement:
                continue
            specs = list(req.specifier)
            pinned = len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version
            dependencies.append(dict(name=req.name, version=specs[0].version if pinned else None,
                                     constraint=str(req.specifier), ecosystem="PyPI",
                                     version_source="requirements.txt" if pinned else None))
        return dependencies


class PipfileLockParser(BaseParser):
    """Parser for Pipfile.lock (Python/PyPI)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        data = json.loads(content)
        
        dependencies = []
        
        for section in ['default', 'develop']:
            for name, info in data.get(section, {}).items():
                version = info.get('version', '')
                # Remove parentheses from version
                version = version.strip('()').split(',')[0]
                
                if version:
                    dependencies.append({
                        'name': name,
                        'version': version,
                        'ecosystem': 'PyPI',
                        'dev': section == 'develop'
                    })
        
        return dependencies


class PomXmlParser(BaseParser):
    """Parser for pom.xml (Maven)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        # Simple regex-based parsing (for basic pom.xml)
        # In production, use xml.etree.ElementTree or lxml
        
        pattern = r'<dependency>\s*<groupId>(.*?)</groupId>\s*<artifactId>(.*?)</artifactId>\s*(?:<version>(.*?)</version>)?'
        
        for match in re.finditer(pattern, content, re.DOTALL):
            group_id = match.group(1).strip()
            artifact_id = match.group(2).strip()
            version = match.group(3)
            
            if version:
                version = version.strip()
            else:
                # Version might be in properties
                version = self._resolve_version(content, group_id, artifact_id)
            
            if version:
                dependencies.append({
                    'name': f"{group_id}:{artifact_id}",
                    'version': version,
                    'ecosystem': 'Maven'
                })
        
        return dependencies
    
    def _resolve_version(self, content: str, group_id: str, artifact_id: str) -> Optional[str]:
        """Try to resolve version from properties"""
        # Look for version in properties
        prop_pattern = r'<{}\.version>(.*?)</{}\.version>'.format(
            artifact_id.replace('-', ''), artifact_id.replace('-', '')
        )
        match = re.search(prop_pattern, content)
        if match:
            return match.group(1).strip()
        
        return None


class BuildGradleParser(BaseParser):
    """Parser for build.gradle / build.gradle.kts (Gradle)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        # Pattern for Groovy DSL
        patterns = [
            r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s+['\"]([^'\"]+)['\"]",
            r"(?:implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(['\"]([^'\"]+)['\"]\)",
            r"group\s*:\s*['\"]([^'\"]+)['\"],\s*name\s*:\s*['\"]([^'\"]+)['\"],\s*version\s*:\s*['\"]([^'\"]+)['\"]"
        ]
        
        for pattern in patterns[:2]:
            for match in re.finditer(pattern, content):
                dep_string = match.group(1)
                parts = dep_string.split(':')
                
                if len(parts) >= 3:
                    group_id = parts[0]
                    artifact_id = parts[1]
                    version = parts[2]
                    
                    dependencies.append({
                        'name': f"{group_id}:{artifact_id}",
                        'version': version,
                        'ecosystem': 'Maven'
                    })
        
        # Pattern for group:name:version format
        for match in re.finditer(patterns[2], content):
            group_id = match.group(1)
            artifact_id = match.group(2)
            version = match.group(3)
            
            dependencies.append({
                'name': f"{group_id}:{artifact_id}",
                'version': version,
                'ecosystem': 'Maven'
            })
        
        return dependencies


class GoModParser(BaseParser):
    """Parser for go.mod (Go)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        in_require = False
        
        for line in content.split('\n'):
            line = line.strip()
            
            # Track require block
            if line.startswith('require ('):
                in_require = True
                continue
            elif line == ')' and in_require:
                in_require = False
                continue
            
            # Parse require line
            if in_require or line.startswith('require '):
                if line.startswith('require '):
                    line = line[8:]  # Remove 'require '
                
                parts = line.split()
                if len(parts) >= 2:
                    module = parts[0]
                    version = parts[1]
                    
                    # Clean version (remove 'v' prefix)
                    version = version.lstrip('v')
                    
                    dependencies.append({
                        'name': module,
                        'version': version,
                        'ecosystem': 'Go'
                    })
        
        return dependencies


class CargoLockParser(BaseParser):
    """Parser for Cargo.lock (Rust/crates.io)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        # Parse TOML-like format
        in_package = False
        current_package = {}
        
        for line in content.split('\n'):
            line = line.strip()
            
            if line == '[[package]]':
                if current_package.get('name') and current_package.get('version'):
                    dependencies.append({
                        'name': current_package['name'],
                        'version': current_package['version'],
                        'ecosystem': 'crates.io'
                    })
                current_package = {}
                in_package = True
            elif in_package and '=' in line:
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"')
                current_package[key] = value
        
        # Don't forget the last package
        if current_package.get('name') and current_package.get('version'):
            dependencies.append({
                'name': current_package['name'],
                'version': current_package['version'],
                'ecosystem': 'crates.io'
            })
        
        return dependencies


class ComposerLockParser(BaseParser):
    """Parser for composer.lock (PHP/Packagist)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        data = json.loads(content)
        
        dependencies = []
        
        for package in data.get('packages', []):
            name = package.get('name')
            version = package.get('version', '')
            
            # Remove 'v' prefix from version
            version = version.lstrip('v')
            
            if name and version:
                dependencies.append({
                    'name': name,
                    'version': version,
                    'ecosystem': 'Packagist'
                })
        
        for package in data.get('packages-dev', []):
            name = package.get('name')
            version = package.get('version', '').lstrip('v')
            
            if name and version:
                dependencies.append({
                    'name': name,
                    'version': version,
                    'ecosystem': 'Packagist',
                    'dev': True
                })
        
        return dependencies


class GemfileLockParser(BaseParser):
    """Parser for Gemfile.lock (Ruby/RubyGems)"""
    
    def parse(self, file_path: str) -> List[Dict]:
        content = self._read_file(file_path)
        dependencies = []
        
        in_specs = False
        
        for line in content.split('\n'):
            # Find GEM specs section
            if line.strip() == 'specs:':
                in_specs = True
                continue
            elif in_specs and line and not line.startswith(' '):
                in_specs = False
                continue
            
            if in_specs and line.strip():
                # Parse gem line: "gem_name (version)"
                match = re.match(r'\s{4}([a-zA-Z0-9_-]+)\s+\(([^)]+)\)', line)
                if match:
                    name = match.group(1)
                    version = match.group(2).split(',')[0].strip()
                    
                    dependencies.append({
                        'name': name,
                        'version': version,
                        'ecosystem': 'RubyGems'
                    })
        
        return dependencies


# Parser registry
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
    'Gemfile.lock': GemfileLockParser
}


def get_parser(filename: str) -> Optional[BaseParser]:
    """Get parser for filename"""
    parser_class = PARSERS.get(filename)
    if parser_class:
        return parser_class()
    return None


def parse_file(file_path: str) -> List[Dict]:
    """Parse dependency file and return dependencies"""
    filename = os.path.basename(file_path)
    parser = get_parser(filename)
    
    if not parser:
        raise ValueError(f"Unsupported file format: {filename}")
    
    return parser.parse(file_path)
