<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/rebugui/vulndex/main/docs/images/vulndex-logo-dark.svg">
    <img src="https://raw.githubusercontent.com/rebugui/vulndex/main/docs/images/vulndex-logo-light.svg" alt="VulnDex" width="720">
  </picture>
</p>

<p align="center">
  패키지, 소프트웨어, 의존성 파일의 알려진 취약점과 수정 버전을 찾는 명령줄 도구
</p>

<p align="center">
  <a href="https://pypi.org/project/vulndex/"><img src="https://img.shields.io/pypi/v/vulndex?style=flat-square&amp;labelColor=24292f&amp;color=59636e" alt="PyPI 버전"></a>
  <a href="https://github.com/rebugui/vulndex/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/rebugui/vulndex/ci.yml?branch=main&amp;style=flat-square&amp;labelColor=24292f" alt="CI 상태"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-59636e?style=flat-square&amp;labelColor=24292f" alt="Python 3.9 이상">
  <a href="https://github.com/rebugui/vulndex/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-59636e?style=flat-square&amp;labelColor=24292f" alt="MIT 라이선스"></a>
</p>

- **API 키 없이** 바로 사용합니다.
- npm, PyPI, Maven, Go, crates.io, RubyGems, Packagist, NuGet **패키지**와 nginx, OpenSSL 같은 **독립 소프트웨어**를 검사합니다.
- 버전은 **생태계마다 고유한 규칙**으로 비교합니다. 판정할 수 없으면 추측하지 않고 따로 표시합니다.
- 조회에 실패한 결과를 0건으로 보여 주지 않습니다. `partial` 또는 `failed`로 표시합니다.

## 설치

Python 3.9 이상과 [pipx](https://pipx.pypa.io/) 또는 [uv](https://docs.astral.sh/uv/)가 필요합니다.

```sh
pipx install vulndex
# 또는
uv tool install vulndex
```

`cvelens`나 `cve-scanner`를 쓰고 있었다면 [이전 버전을 먼저 제거하세요](https://github.com/rebugui/vulndex/blob/main/docs/usage.md#이전-버전에서-옮기기).

## 빠른 시작

```sh
vulndex scan lodash 4.17.15 -e npm
```

```text
lodash@4.17.15  [npm]
Status   complete
Sources  GitHub skipped (no_credentials), OSV complete
Findings 5
  CVE-2026-4800  CVSS 8.1
  Affected >=4.0.0, <4.18.0
  Fixed    4.18.0
  Source   OSV
  ...
```

2026-12-31에 실행한 결과의 일부입니다. 새 권고가 나오면 달라집니다.

## 사용 예

```sh
# 의존성 파일
vulndex scan --file package-lock.json

# 독립 소프트웨어
vulndex scan nginx 1.28.0

# 패키지 URL
vulndex scan pkg:pypi/requests@2.31.0

# 실제로 악용된 취약점(CISA KEV)을 먼저 표시
vulndex scan --file requirements.txt --priority

# CI: HIGH 이상이 있으면 종료 코드 2
vulndex scan --file package-lock.json --fail-on HIGH --output sarif > results.sarif

# 데이터베이스를 내려받은 뒤 네트워크 없이 검사
vulndex db update --ecosystem npm
vulndex scan --file package-lock.json --offline
```

| | 지원 |
| --- | --- |
| **의존성 파일** | `package.json`, `package-lock.json`, `requirements.txt`, `Pipfile.lock`, `pom.xml`, `build.gradle`, `build.gradle.kts`, `go.mod`, `Cargo.lock`, `composer.lock`, `Gemfile.lock` |
| **출력** | 터미널, Markdown, JSON, CSV, SARIF, Excel |

모든 옵션은 [사용 설명서](https://github.com/rebugui/vulndex/blob/main/docs/usage.md)에 있습니다.

## 결과 읽기

| 종료 코드 | 의미 |
| --- | --- |
| 0 | 검사 완료. 취약점이 있어도 `--fail-on`을 지정하지 않으면 0 |
| 1 | 일부 또는 전부를 확인하지 못함, 실행 오류 |
| 2 | `--fail-on` 정책 위반, 잘못된 인자 |

0건은 조회한 출처에 알려진 취약점이 없다는 뜻이며 안전하다는 보장은 아닙니다.

## 데이터 출처

| 대상 | 출처 |
| --- | --- |
| 패키지 | [OSV.dev](https://osv.dev/). PHP는 [Packagist 보안 권고](https://packagist.org/apidoc), Ruby는 [ruby-advisory-db](https://github.com/rubysec/ruby-advisory-db)도 확인 |
| 독립 소프트웨어 | [NVD](https://nvd.nist.gov/)와 CVE 공식 레코드. Go는 NVD와 OSV |
| 선택 | GitHub Advisory(`GITHUB_TOKEN` 설정 시), CISA KEV와 EPSS(`--priority`) |

온라인 검사는 패키지 이름과 버전을 이 출처들과 패키지 레지스트리에 보냅니다. 비공개 이름이 있으면 `--offline`을 사용하세요. 자세한 내용은 [외부 전송](https://github.com/rebugui/vulndex/blob/main/docs/usage.md#외부-전송)에 있습니다.

## 문서

- [사용 설명서](https://github.com/rebugui/vulndex/blob/main/docs/usage.md): 옵션, 환경 변수, 판정 규칙, 알려진 제약
- [변경 기록](https://github.com/rebugui/vulndex/blob/main/CHANGELOG.md)
- [탐색 명세](https://github.com/rebugui/vulndex/blob/main/docs/design/cve-lookup-spec.md): 조회 방식과 정확도 측정 결과
- [에이전트용 스킬](https://github.com/rebugui/vulndex/blob/main/SKILL.md): AI 에이전트가 VulnDex를 사용하는 방법

## 기여

오류 제보와 제안은 [이슈](https://github.com/rebugui/vulndex/issues)로 보내 주세요. 개발 환경은 [사용 설명서의 개발 항목](https://github.com/rebugui/vulndex/blob/main/docs/usage.md#개발)에 있습니다.

## 라이선스

[MIT](https://github.com/rebugui/vulndex/blob/main/LICENSE)
