"""Decide which package or product an argument names. Similar names are never tried instead."""

import re
from dataclasses import replace
from typing import Callable, NamedTuple, Optional
from urllib.parse import unquote

from .model import ECOSYSTEMS, PURL_TYPES, SOFTWARE, Component
from .registry import Registry, candidates
from .software import find, unreadable_version

_FROM_PURL = {kind: ecosystem for ecosystem, kind in PURL_TYPES.items()}


class Identity(NamedTuple):
    component: Component
    error: Optional[str] = None  # stable code
    detail: Optional[str] = None  # sentence for people


def supported() -> str:
    return ', '.join(dict.fromkeys(ECOSYSTEMS.values()))


def parse_purl(text: str) -> tuple[str, str, Optional[str]]:
    """'pkg:maven/group/artifact@1.0' -> ('Maven', 'group:artifact', '1.0')"""
    match = re.fullmatch(r'pkg:/*([A-Za-z.+-]+)/([^?#]+)(?:\?[^#]*)?(?:#.*)?', text)
    if not match:
        raise ValueError(f'invalid package URL: {text}')
    kind, path = match.group(1).lower(), match.group(2)
    path, at, version = path.rpartition('@') if '@' in path[1:] else (path, '', '')
    if kind not in _FROM_PURL:
        raise ValueError(f'unsupported package URL type: {kind}')
    parts = [unquote(p) for p in path.strip('/').split('/')]
    ecosystem = _FROM_PURL[kind]
    if not all(parts) or (ecosystem == 'Maven' and len(parts) != 2):
        raise ValueError(f'invalid package URL: {text}')
    return ecosystem, (':' if ecosystem == 'Maven' else '/').join(parts), unquote(version) if at else None


def _by_syntax(name: str) -> Optional[str]:
    if re.fullmatch(r'@[^/\s]+/[^/\s]+', name):
        return 'npm'
    if re.fullmatch(r'[\w.-]+:[\w.-]+', name):
        return 'Maven'
    if re.match(
        r'(?:github\.com|gitlab\.com|bitbucket\.org|golang\.org/x|google\.golang\.org|gopkg\.in|k8s\.io)/', name
    ):
        return 'Go'
    return None


def _is_installed_version(text: str) -> bool:
    """Tags such as "latest" and ranges such as "^1.2" or "1.x" match no record and would look safe."""
    return bool(re.search(r'\d', text)) and not re.search(r'[\s<>=^~*|,]|(?:^|\.)[xX](?:\.|$)', text)


def _normalised(component: Component) -> Component:
    version = component.version
    if component.ecosystem in ('Go', 'Packagist') and version:
        version = re.sub(r'^v(?=\d)', '', version)
    return replace(component, version=version)


def identify(
    name: str,
    version: Optional[str],
    ecosystem: Optional[str],
    registry: Registry,
    suggest: Optional[Callable[[str], Optional[str]]] = None,
) -> Identity:
    """``suggest`` is the optional language model. Its answer must pass the registry check."""
    component = Component(None, name, version, f'{name} {version or ""}'.strip())
    if name.startswith('pkg:'):
        try:
            found, name, purl_version = parse_purl(name)
        except ValueError as error:
            return Identity(component, 'invalid_purl', str(error))
        if purl_version and version and purl_version != version:
            return Identity(component, 'invalid_purl', 'the package URL and the argument name different versions')
        component = replace(
            component, ecosystem=found, name=name, version=version or purl_version, ecosystem_basis='purl'
        )
    elif ecosystem:
        known = ECOSYSTEMS.get(ecosystem.lower())
        if not known:
            return Identity(
                component,
                'ecosystem_unsupported',
                f"Ecosystem '{ecosystem}' is not supported. Choose one of: {supported()}",
            )
        component = replace(component, ecosystem=known)
    elif _by_syntax(name):
        component = replace(component, ecosystem=_by_syntax(name), ecosystem_basis='syntax')
    elif find(name):
        component = replace(component, ecosystem=SOFTWARE, ecosystem_basis='product_table')

    if not component.version:
        return Identity(component, 'version_unresolved', f'Installed version unresolved for {component.name}')
    software = find(component.name) if component.ecosystem == SOFTWARE else None
    unreadable = unreadable_version(software, component.version) if software else None
    if unreadable:
        return Identity(component, 'version_unresolved', unreadable)
    if not _is_installed_version(component.version):
        return Identity(
            component, 'version_unresolved', f"'{component.version}' is not one installed version of {component.name}"
        )
    if software and software.name == 'dotnet' and re.fullmatch(r'\d+\.\d+\.\d{3,}.*', component.version):
        return Identity(
            component,
            'version_unresolved',
            f"'{component.version}' is a .NET SDK version. Advisories list runtime versions: see dotnet --list-runtimes",
        )
    if component.ecosystem == SOFTWARE and not software:
        return Identity(
            component,
            'cpe_unmapped',
            f"Software '{component.name}' is not in the product table. Use --ecosystem if it is a package.",
        )
    if component.ecosystem == 'Maven' and not re.fullmatch(r'[^:\s]+:[^:\s]+', component.name):
        return Identity(
            component,
            'package_ambiguous',
            f"Maven package '{component.name}' needs its group: use groupId:{component.name}",
        )
    if component.ecosystem:
        return Identity(_normalised(component))
    return _by_registry(component, registry, suggest)


def _by_registry(component: Component, registry: Registry, suggest) -> Identity:
    name, version = component.name, component.version
    options = [e for e in candidates(name) if registry.http.offline is False]
    answers = registry.lookup_many([(e, name, version) for e in options])
    found = [e for (e, _, _), answer in answers.items() if answer.release and answer.release.exists]
    named = [e for (e, _, _), answer in answers.items() if answer.release]
    unavailable = [e for (e, _, _), answer in answers.items() if answer.error]

    if suggest and len(found) != 1:
        suggestion = suggest(name)
        if suggestion in found:
            return Identity(_normalised(replace(component, ecosystem=suggestion, ecosystem_basis='llm')))
    if len(found) == 1 and not unavailable:
        return Identity(_normalised(replace(component, ecosystem=found[0], ecosystem_basis='registry')))
    if found:
        reason = f"'{name}' {version} exists in {', '.join(found)}"
        if unavailable:
            reason += f' and could not be checked in {", ".join(unavailable)}'
        return Identity(component, 'ecosystem_ambiguous', f'{reason}. Choose one with --ecosystem.')
    if unavailable:
        return Identity(
            component,
            'ecosystem_unverified',
            f"The ecosystem of '{name}' could not be checked in {', '.join(unavailable)}. Choose it with --ecosystem.",
        )
    if registry.http.offline:
        return Identity(component, 'ecosystem_required', f"'{name}' needs --ecosystem when working offline.")
    hint = f' The name exists in {", ".join(named)}, but not this version.' if named else ''
    return Identity(
        component,
        'package_not_found',
        f"Package '{name}' {version} not found in any ecosystem registry.{hint} "
        f'Choose its ecosystem with --ecosystem ({supported()}).',
    )
