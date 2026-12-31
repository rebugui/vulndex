"""Every declaration becomes a component or an issue with a location and a reason."""

import json

import pytest

from vulndex.cli import run
from vulndex.parsers import parse_file


def parse(tmp_path, name, content):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content), encoding='utf-8')
    return parse_file(path)


def found(parsed):
    return [(c.name, c.version) for c in parsed.components]


def problems(parsed):
    return [(i.code, i.name, i.location, i.blocking) for i in parsed.issues]


def test_package_lock_workspaces_links_aliases_and_git(tmp_path):
    parsed = parse(
        tmp_path,
        'package-lock.json',
        {
            'packages': {
                '': {'name': 'root'},
                'packages/web': {'name': 'web', 'version': '1.0.0'},
                'node_modules/web': {'resolved': 'packages/web', 'link': True},
                'node_modules/a': {'version': '1.0.0', 'dev': True},
                'node_modules/a/node_modules/@s/b': {'version': '2.0.0'},
                'packages/web/node_modules/b': {'version': '3.0.0'},
                'node_modules/alias': {'name': 'real', 'version': '4.0.0'},
                'node_modules/fork': {'version': '1.0.0', 'resolved': 'git+ssh://git@example.invalid/x.git#abc'},
                'node_modules/odd': {},
            }
        },
    )
    assert found(parsed) == [('a', '1.0.0'), ('@s/b', '2.0.0'), ('b', '3.0.0'), ('real', '4.0.0')]
    assert problems(parsed) == [
        ('local_package', 'web', 'package-lock.json', False),
        ('local_package', 'web', 'package-lock.json', False),
        ('non_registry_source', 'fork', 'package-lock.json', False),
        ('version_unresolved', 'odd', 'package-lock.json', True),
    ]


def test_package_lock_v1_nested(tmp_path):
    parsed = parse(
        tmp_path,
        'package-lock.json',
        {
            'dependencies': {
                'a': {'version': '1.0.0', 'dependencies': {'b': {'version': '2.0.0'}}},
                'c': {'version': 'npm:real@3.0.0'},
                'd': {'version': 'git+https://example.invalid/d.git#1'},
            }
        },
    )
    assert sorted(found(parsed)) == [('a', '1.0.0'), ('b', '2.0.0'), ('real', '3.0.0')]
    assert [i.code for i in parsed.issues] == ['non_registry_source']


def test_package_json_sources(tmp_path):
    parsed = parse(
        tmp_path,
        'package.json',
        {
            'dependencies': {
                'range': '^1.0.0',
                'exact': '1.2.3',
                'short': 'user/repo',
                'url': 'https://example.invalid/x.tgz',
                'local': 'file:../x',
                'ws': 'workspace:*',
                'alias': 'npm:@s/real@2.0.0',
                'bad': 5,
            }
        },
    )
    assert found(parsed) == [('exact', '1.2.3'), ('@s/real', '2.0.0')]
    assert [(i.name, i.code) for i in parsed.issues] == [
        ('range', 'version_unresolved'),
        ('short', 'non_registry_source'),
        ('url', 'non_registry_source'),
        ('local', 'local_package'),
        ('ws', 'local_package'),
        ('bad', 'unreadable_declaration'),
    ]


def test_requirements_continuations_hashes_options_and_includes(tmp_path):
    (tmp_path / 'more.txt').write_text('c==3.0\n-r requirements.txt\n')
    (tmp_path / 'pins.txt').write_text('D.x==4.0\nunused==1\n')
    parsed = parse(
        tmp_path,
        'requirements.txt',
        '\n'.join(
            [
                '# comment',
                '--index-url https://user:secret@example.invalid/simple',
                'a[extra]==1.0 \\',
                '    --hash=sha256:aa \\',
                '    --hash=sha256:bb',
                'b===2.0 ; python_version > "3" # why',
                '-r more.txt',
                '-cpins.txt',
                'd-x>=3',
                'e>=1',
                'not a requirement!',
                'git+https://user:secret@example.invalid/f.git#egg=f',
                'g @ https://example.invalid/g.whl',
                '-e ./local',
            ]
        ),
    )
    assert found(parsed) == [('a', '1.0'), ('b', '2.0'), ('c', '3.0'), ('d-x', '4.0')]
    assert parsed.components[0].location == 'requirements.txt:3'
    assert parsed.components[2].location == 'more.txt:1'
    assert problems(parsed) == [
        ('version_unresolved', 'e', 'requirements.txt:10', True),
        ('unreadable_declaration', None, 'requirements.txt:11', True),
        ('non_registry_source', 'f', 'requirements.txt:12', False),
        ('non_registry_source', 'g', 'requirements.txt:13', False),
        ('non_registry_source', None, 'requirements.txt:14', False),
    ]
    assert not any('secret' in i.declared for i in parsed.issues)


def test_requirements_never_read_outside_the_project(tmp_path):
    (tmp_path / 'secret.txt').write_text('leaked==1.0\n')
    project = tmp_path / 'project'
    project.mkdir()
    (project / 'link.txt').symlink_to(tmp_path / 'secret.txt')
    parsed = parse(
        project,
        'requirements.txt',
        '\n'.join(
            [
                '-r ../secret.txt',
                '-r link.txt',
                f'-r {tmp_path}/secret.txt',
                '-r missing.txt',
                '-r https://example.invalid/r.txt',
            ]
        ),
    )
    assert not parsed.components
    assert [i.code for i in parsed.issues] == [
        'include_outside_root',
        'include_outside_root',
        'include_outside_root',
        'include_missing',
        'include_not_local',
    ]


def test_include_depth_is_limited(tmp_path):
    for number in range(20):
        (tmp_path / f'r{number}.txt').write_text(f'-r r{number + 1}.txt\n')
    parsed = parse(tmp_path, 'requirements.txt', '-r r0.txt\n')
    assert [i.code for i in parsed.issues] == ['include_too_deep']


def test_pipfile_lock_operators(tmp_path):
    parsed = parse(
        tmp_path,
        'Pipfile.lock',
        {'default': {'a': {'version': '==1.0'}, 'b': {'version': '*'}, 'c': {'git': 'https://example.invalid/c.git'}}},
    )
    assert found(parsed) == [('a', '1.0')]
    assert [i.code for i in parsed.issues] == ['version_unresolved', 'non_registry_source']


POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>g</groupId><artifactId>p</artifactId><version>9</version></parent>
  <artifactId>app</artifactId>
  <properties><v.a>1.0</v.a><v.b>${v.a}.RELEASE</v.b></properties>
  <dependencyManagement><dependencies>
    <dependency><groupId>m</groupId><artifactId>managed</artifactId><version>${v.b}</version></dependency>
    <dependency><groupId>m</groupId><artifactId>bom</artifactId><version>1</version><type>pom</type>
      <scope>import</scope></dependency>
  </dependencies></dependencyManagement>
  <dependencies>
    <dependency><!-- order --><version>${v.a}</version><artifactId>a</artifactId><groupId>g</groupId></dependency>
    <dependency><groupId>m</groupId><artifactId>managed</artifactId></dependency>
    <dependency><groupId>${project.groupId}</groupId><artifactId>s</artifactId><version>${project.version}</version>
      </dependency>
    <dependency><groupId>m</groupId><artifactId>bom-only</artifactId></dependency>
    <dependency><groupId>m</groupId><artifactId>range</artifactId><version>[1,2)</version></dependency>
    <dependency><groupId>m</groupId><artifactId>exact</artifactId><version>[1.5]</version><scope>test</scope>
      </dependency>
    <dependency><groupId>m</groupId><artifactId>unknown</artifactId><version>${missing}</version></dependency>
  </dependencies>
  <build><plugins><plugin><dependencies><dependency><groupId>x</groupId><artifactId>plugin-only</artifactId>
    <version>1</version></dependency></dependencies></plugin></plugins></build>
</project>"""


def test_pom_properties_and_management(tmp_path):
    parsed = parse(tmp_path, 'pom.xml', POM)
    assert found(parsed) == [('g:a', '1.0'), ('m:managed', '1.0.RELEASE'), ('g:s', '9'), ('m:exact', '1.5')]
    assert [(i.name, i.code) for i in parsed.issues] == [
        ('m:bom-only', 'version_unresolved'),
        ('m:range', 'version_unresolved'),
        ('m:unknown', 'version_unresolved'),
    ]


@pytest.mark.parametrize(
    'content', ['<!DOCTYPE p [<!ENTITY x SYSTEM "file:///etc/hostname">]><project>&x;</project>', '<project>']
)
def test_unsafe_or_broken_pom_is_rejected(tmp_path, content):
    with pytest.raises(ValueError):
        parse(tmp_path, 'pom.xml', content)


def test_gradle(tmp_path):
    parsed = parse(
        tmp_path,
        'build.gradle',
        '\n'.join(
            [
                '// implementation "x:comment:1"',
                '/* api "x:block:1" */',
                'configurations { implementation { } }',
                'dependencies {',
                "  implementation 'g:a:1.0' // https://example.invalid",
                '  testImplementation("g:b:2.0") { exclude group: "x", module: "y" }',
                "  api group: 'g', name: 'c', version: '3.0'",
                '  implementation "g:d:$ver"',
                "  runtimeOnly 'g:e'",
                '  implementation libs.foo.bar',
                "  implementation project(':core')",
                "  compileOnly files('x.jar')",
                "  implementation 'g:f:1.+'",
                '}',
            ]
        ),
    )
    assert found(parsed) == [('g:a', '1.0'), ('g:b', '2.0'), ('g:c', '3.0')]
    assert parsed.components[1].dev
    assert [(i.code, i.location) for i in parsed.issues] == [
        ('version_unresolved', 'build.gradle:8'),
        ('version_unresolved', 'build.gradle:9'),
        ('version_unresolved', 'build.gradle:10'),
        ('local_package', 'build.gradle:11'),
        ('non_registry_source', 'build.gradle:12'),
        ('version_unresolved', 'build.gradle:13'),
    ]


def test_go_mod_replace_and_exclude(tmp_path):
    parsed = parse(
        tmp_path,
        'go.mod',
        '\n'.join(
            [
                'module example.invalid/app',
                'go 1.22',
                'require (',
                '\ta.invalid/x v1.0.0 // indirect',
                '\tb.invalid/y/v2 v2.0.0+incompatible',
                '\tc.invalid/z v1.0.0',
                '\td.invalid/w v1.0.0',
                ')',
                'replace a.invalid/x => e.invalid/fork v1.5.0',
                'replace c.invalid/z v1.0.0 => ../z',
                'exclude d.invalid/w v1.0.0',
            ]
        ),
    )
    assert found(parsed) == [('e.invalid/fork', '1.5.0'), ('b.invalid/y/v2', '2.0.0+incompatible')]
    assert [(i.code, i.name) for i in parsed.issues] == [
        ('local_package', 'c.invalid/z'),
        ('version_unresolved', 'd.invalid/w'),
    ]


def test_lock_files_with_other_sources(tmp_path):
    registry = 'registry+https://github.com/rust-lang/crates.io-index'
    cargo = parse(
        tmp_path,
        'Cargo.lock',
        '\n'.join(
            f'[[package]]\nname = "{n}"\nversion = "1.0.0"\n' + (f'source = "{s}"\n' if s else '')
            for n, s in (('a', registry), ('b', 'git+https://example.invalid/b#1'), ('app', ''))
        ),
    )
    assert found(cargo) == [('a', '1.0.0')]
    assert [i.code for i in cargo.issues] == ['non_registry_source', 'local_package']

    composer = parse(
        tmp_path,
        'composer.lock',
        {
            'packages': [
                {'name': 'v/a', 'version': 'v1.0.0'},
                {'name': 'v/b', 'version': 'dev-main'},
                {'name': 'v/c', 'version': '1.0', 'dist': {'type': 'path'}},
            ]
        },
    )
    assert found(composer) == [('v/a', '1.0.0')]
    assert [i.code for i in composer.issues] == ['version_unresolved', 'local_package']

    gems = parse(
        tmp_path,
        'Gemfile.lock',
        '\n'.join(
            [
                'GIT',
                '  remote: https://example.invalid/g.git',
                '  specs:',
                '    forked (1.0)',
                '',
                'PATH',
                '  specs:',
                '    mine (0.1)',
                '',
                'GEM',
                '  specs:',
                '    nokogiri (1.13.0-x86_64-linux)',
                '      racc (~> 1.4)',
                '    a.b (1.0.0.pre1)',
                '',
                'DEPENDENCIES',
                '  nokogiri',
            ]
        ),
    )
    assert found(gems) == [('nokogiri', '1.13.0'), ('a.b', '1.0.0.pre1')]
    assert [i.code for i in gems.issues] == ['non_registry_source', 'local_package']


def test_empty_file_has_neither(tmp_path):
    assert parse(tmp_path, 'requirements.txt', '# nothing\n') == ((), ())


def test_pom_with_only_modules_is_not_a_clean_result(tmp_path, capsys):
    """The dependencies are in the modules, so an empty report must not end with exit code 0."""
    modules = '<modules><module>core</module><module>war</module></modules>'
    parsed = parse(tmp_path, 'pom.xml', f'<project>{modules}</project>')
    assert [(i.code, i.declared, i.blocking) for i in parsed.issues] == [('modules_not_scanned', 'core, war', False)]

    with pytest.raises(SystemExit) as stopped:
        run(['--file', str(tmp_path / 'pom.xml'), '--output', 'json'], 'vulndex scan')
    assert stopped.value.code == 1
    output = capsys.readouterr()
    assert json.loads(output.out)['input_issues'][0]['code'] == 'modules_not_scanned'
    assert 'No dependencies were found' in output.err


def test_file_without_dependencies_says_so(tmp_path, capsys):
    (tmp_path / 'build.gradle.kts').write_text('plugins {\n  alias(libs.plugins.ksp) apply false\n}\n')
    run(['--file', str(tmp_path / 'build.gradle.kts'), '--output', 'json'], 'vulndex scan')
    assert 'No dependencies were found' in capsys.readouterr().err


@pytest.mark.parametrize(
    'name, content, section',
    [
        ('package.json', {'dependencies': ['lodash@4.17.15']}, 'dependencies'),
        ('package-lock.json', {'lockfileVersion': 3, 'packages': [1]}, 'packages'),
        ('package-lock.json', {'lockfileVersion': 1, 'dependencies': 'x'}, 'dependencies'),
        ('package.json', {'dependencies': False}, 'dependencies'),
        ('Pipfile.lock', {'default': ['requests']}, 'default'),
    ],
)
def test_wrong_type_is_an_error_and_not_an_empty_list(tmp_path, capsys, name, content, section):
    with pytest.raises(ValueError, match=f'"{section}" is not an object'):
        parse(tmp_path, name, content)
    with pytest.raises(SystemExit) as stopped:
        run(['--file', str(tmp_path / name), '--output', 'json'], 'vulndex scan')
    assert stopped.value.code == 1


@pytest.mark.parametrize('empty', [None, [], {}])
def test_empty_packages_do_not_hide_the_older_list(tmp_path, empty):
    lock = {'lockfileVersion': 2, 'packages': empty, 'dependencies': {'a': {'version': '1.2.3'}}}
    assert found(parse(tmp_path, 'package-lock.json', lock)) == [('a', '1.2.3')]


def test_modules_in_plugin_settings_are_not_maven_modules(tmp_path):
    settings = '<configuration><modules><module>com.example.App</module></modules></configuration>'
    build = f'<build><plugins><plugin>{settings}</plugin></plugins></build>'
    assert parse(tmp_path, 'pom.xml', f'<project>{build}</project>').issues == ()
    profile = '<profiles><profile><modules><module>extra</module></modules></profile></profiles>'
    [issue] = parse(tmp_path, 'pom.xml', f'<project>{build}{profile}</project>').issues
    assert (issue.code, issue.declared) == ('modules_not_scanned', 'extra')


def test_includes_that_pip_would_reject(tmp_path):
    lines = ['-r', '--requiremnt more.txt', '--constraints=c.txt', '--require-hashes', '--pre', '-i https://e.invalid']
    parsed = parse(tmp_path, 'requirements.txt', '\n'.join(lines))
    assert problems(parsed) == [
        ('unreadable_declaration', None, f'requirements.txt:{line}', True) for line in (1, 2, 3)
    ]


def test_lock_file_linked_from_another_directory_is_not_read(tmp_path):
    lock = {'lockfileVersion': 3, 'packages': {'node_modules/a': {'version': '1.2.3'}}}
    outside = tmp_path / 'outside.json'
    outside.write_text(json.dumps(lock), encoding='utf-8')
    project = tmp_path / 'project'
    project.mkdir()
    try:
        (project / 'package-lock.json').symlink_to(outside)
    except OSError:
        pytest.skip('symbolic links are not permitted here')
    parsed = parse(project, 'package.json', {'dependencies': {'a': '^1.0.0'}})
    assert next((i.code, i.location) for i in parsed.issues) == ('include_outside_root', 'package-lock.json')
    assert found(parsed) == []
