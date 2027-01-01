# VulnDex 사용 설명서

설치와 첫 실행은 [README](../README.md)에 있습니다.

## 대상 지정

```bash
vulndex scan requests 2.31.0 --ecosystem PyPI             # 생태계를 지정하면 가장 정확함
vulndex scan org.apache.logging.log4j:log4j-core 2.14.0   # Maven은 그룹까지 적음
vulndex scan pkg:npm/lodash@4.17.20                       # 패키지 URL
vulndex scan openssl 1.1.1k --severity HIGH,CRITICAL      # 독립 소프트웨어
vulndex scan --file requirements.txt --output excel       # 의존성 파일
```

`--ecosystem`이 없으면 이름의 형식, 소프트웨어 대응표, 패키지 레지스트리 순서로 확인합니다. 같은 이름과 버전이 여러 레지스트리에 있으면 추측하지 않고 후보를 알려 줍니다.

출력 형식을 지정하지 않으면 터미널에서는 텍스트 화면을, 파일로 리디렉션하거나 `cve-scanner` 명령을 사용할 때는 Markdown을 출력합니다.

## 옵션

| 옵션 | 설명 | 기본값 |
|------|------|--------|
| `package` | 패키지 이름 또는 purl | - |
| `version` | 현재 버전 | - |
| `--file`, `-f` | 의존성 파일 경로 | - |
| `--ecosystem`, `-e` | 생태계 지정 (npm, PyPI, Maven 등) | 자동 감지 |
| `--severity`, `-s` | 심각도 필터 (CRITICAL,HIGH,MEDIUM,LOW) | 전체 |
| `--output`, `-o` | 출력 형식 (terminal, markdown, excel, json, csv, sarif) | 대화형 terminal, 그 외 markdown |
| `--summary` | JSON에 상태, ID, 심각도, 수정 버전만 출력 (`--output json`과 함께 사용) | - |
| `--priority` | 발견한 CVE에 CISA KEV(실제 악용 확인)와 EPSS(30일 안의 악용 가능성 추정)를 표시하고 KEV 항목을 앞에 둠. KEV와 EPSS 값은 터미널, Markdown, JSON에만 표시. 판정과 종료 코드는 바뀌지 않음 | 끔 |
| `--cross-check github` | GitHub Advisory도 반드시 조회. 실패하면 `partial` | 토큰이 있을 때만 선택 조회 |
| `--offline` | 내려받은 데이터베이스만 사용 | - |
| `--max-db-age` | `--offline`에서 허용할 최대 경과 일수 | 5 |
| `--llm-ecosystem` | 레지스트리에서 하나로 정하지 못한 이름을 설정한 언어 모델에 보내 확인 | 사용 안 함 |
| `--quiet`, `-q` | 진행 안내와 경고 생략 | - |
| `--max-retries` | 실패한 요청의 재시도 횟수 | 3 |
| `--no-cache` | 캐시 사용 안 함 | 캐시 사용 |
| `--nvd-key`, `--github-token` | API 키. 프로세스 목록에 남으므로 환경 변수를 권장 | 환경 변수 |
| `--fail-on` | 지정 심각도 이상 발견 시 종료 코드 2 반환 (LOW,MEDIUM,HIGH,CRITICAL) | - |
| `--ignore-file` | CVE/GHSA/OSV ID 또는 `package:ID` 형식의 억제 파일 | - |

## 결과 상태와 종료 코드

`scan_status`는 필수 출처의 조회 결과로 정합니다. 일부만 실패하면 `partial`이며 확보한 결과를 함께 출력합니다. 모두 실패하거나 대상을 확정하지 못하면 `failed`이고 `total_cves`는 `null`입니다. 이유는 `errors`의 문장과 `error_codes`의 고정된 코드로 확인합니다.

| 종료 코드 | 의미 |
| --- | --- |
| 0 | 검사 완료 |
| 1 | 불완전한 결과가 있거나 실행 오류. 정책 위반보다 우선 |
| 2 | `--fail-on` 정책 위반 또는 잘못된 인자 |

`vulndex db update`는 하나라도 갱신하지 못하면 1을 반환하고 이전 데이터를 유지합니다.

## 판정 규칙

- `package.json`의 범위는 인접한 `package-lock.json`에서 해당 범위를 만족하는 버전을 찾아 검사합니다. 잠금 정보나 확정 버전이 없는 항목은 미평가로 보고하고 종료 코드 1을 반환합니다. JSON의 `constraint`, `version_source`에서 근거를 확인할 수 있습니다.
- `requirements.txt`의 정확한 핀은 post/dev 접미사를 보존합니다. 범위 제약만 주어진 패키지는 설치 버전 미확정으로 처리합니다.
- `latest`, `^1.2`, `1.x`는 설치 버전이 아니므로 검사하지 않고 `version_unresolved`로 표시합니다.
- 독립 소프트웨어는 원래 배포처의 버전 번호로 검사합니다. `dpkg -l`이나 `ssh -V`가 출력한 `1:9.2p1-2+deb12u2` 같은 값은 비교할 수 없어 `version_unresolved`로 표시하고, `9.2p1`처럼 검사할 버전을 알려 줍니다. 배포판은 번호를 바꾸지 않고 취약점을 고치므로, 그 버전의 발견 항목은 배포판의 보안 공지에서 다시 확인하세요.
- 출처의 판정이 서로 다르면 취약한 것으로 보고 `conflict: true`와 양쪽 근거를 남깁니다.
- `--severity LOW,HIGH`는 보고서에 표시할 등급을 선택합니다. `--fail-on HIGH`는 억제 규칙을 적용한 전체 발견을 평가합니다. 악성 패키지 기록은 등급과 관계없이 항상 위반입니다. 심각도를 모르는 항목은 비교하지 않고 건수를 표준 오류에 알립니다.
- `upgrade_recommendation.candidate_assessments`는 조회된 권고를 기준으로 후보별 해소·잔존·판정 불가 ID를 제공합니다. 확인 가능한 후보가 없으면 최소 권장 버전은 비어 있습니다.
- `pom.xml`의 하위 모듈은 따라가지 않습니다. 모듈이 있으면 `input_issues`에 `modules_not_scanned`로 표시하므로 모듈마다 따로 검사하세요. `requirements.txt`의 `-r`과 `-c`는 같은 폴더 아래의 파일이면 함께 읽습니다.
- 권고의 범위를 해석할 수 없거나 운영체제 같은 조건을 확인할 수 없으면 `undetermined`에 따로 담습니다. 발견 건수에는 넣지 않습니다.

## CI에서 사용

```bash
# GitHub code scanning 등 SARIF 소비 도구용 출력
vulndex scan --file package.json --output sarif > cve-results.sarif

# HIGH 이상 취약점이 남아 있으면 빌드 실패(exit 2)
vulndex scan --file package.json --fail-on HIGH

# 오탐/예외 항목 억제
cat > .cveignore <<'EOF'
# 전역 억제
CVE-2020-8203

# 특정 패키지에서만 억제
lodash:GHSA-29mw-wpgm-hmr9
EOF
vulndex scan --file package.json --ignore-file .cveignore --fail-on HIGH
```

## 오프라인 검사

```bash
vulndex db update --ecosystem npm --ecosystem PyPI   # 처음에는 전체를, 다음부터는 바뀐 기록만 받음
vulndex db status
vulndex scan --file package-lock.json --offline
```

npm, PyPI, Go, crates.io, Maven, RubyGems, Packagist, NuGet을 지원합니다. 검사 중에는 네트워크를 사용하지 않습니다. 마지막 확인이 5일을 넘으면 검사하지 않고 실패로 표시하며, `--max-db-age 일수`로 늘릴 수 있습니다. 2026-12-31 기준 디스크 사용량은 npm 약 310MB, 나머지는 각각 80MB 이하였습니다. 독립 소프트웨어는 오프라인으로 검사할 수 없습니다.

오프라인 데이터베이스에는 OSV만 들어 있습니다. Packagist 보안 권고와 ruby-advisory-db에만 있는 PHP, Ruby 취약점은 온라인으로 검사해야 찾을 수 있습니다.

## 데이터 출처

| 대상 | 필수 출처 | 선택 출처 |
| --- | --- | --- |
| 패키지 | [OSV.dev](https://osv.dev/) | GitHub Advisory: 토큰이 있거나 `--cross-check github`를 지정할 때 |
| PHP 패키지 | 위와 같음, [Packagist 보안 권고](https://packagist.org/apidoc)(`composer audit`가 사용하는 자료) | 위와 같음 |
| Ruby 패키지 | 위와 같음, [ruby-advisory-db](https://github.com/rubysec/ruby-advisory-db)(`bundler-audit`가 사용하는 자료) | 위와 같음 |
| 독립 소프트웨어(nginx, OpenSSL 등) | [NVD](https://nvd.nist.gov/)와 CVE 공식 레코드(NVD가 아직 분석하지 않은 항목). Go는 CVE 공식 레코드 대신 OSV의 Go 배포판 기록 | - |

OSV는 GitHub Advisory의 검토된 권고를 포함합니다. 필수 출처를 조회하지 못하면 결과를 `partial` 또는 `failed`로 표시합니다. 선택 출처를 조회하지 못하면 `source_status`에만 표시합니다.

### 외부 전송

온라인 검사는 패키지 이름과 버전을 위 표의 출처와 패키지 레지스트리에 보냅니다. 독립 소프트웨어의 이름은 CIRCL에도 보냅니다. `--priority`를 지정하면 발견한 CVE ID를 FIRST(EPSS)에 보내고 CISA의 KEV 목록을 내려받습니다. 비공개 이름을 보내지 않으려면 `--offline`을 사용하세요.

## 환경 변수

취약점 검사에는 API 키가 필요하지 않습니다. `--llm-ecosystem`만 별도의 언어 모델 설정이 필요합니다. 키는 환경 변수에서 자동으로 읽습니다.

| 변수 | 용도 |
| --- | --- |
| `NVD_API_KEY` | 독립 소프트웨어 조회 한도를 30초당 5회에서 50회로 늘림. [신청](https://nvd.nist.gov/developers/request-an-api-key) |
| `GITHUB_TOKEN` | GitHub Advisory를 함께 조회. 한도는 시간당 60회에서 5,000회로 늘어남. [생성](https://github.com/settings/tokens) |
| `VULNDEX_CACHE_DIR`, `VULNDEX_DATA_DIR` | 조회 캐시와 오프라인 데이터베이스의 위치 |

### 언어 모델로 생태계 확인

`--llm-ecosystem`을 지정했을 때만 사용합니다. 아래 변수를 설정하는 것만으로는 이름을 전송하지 않습니다. 언어 모델의 답은 레지스트리에서 실제로 확인된 경우에만 받아들입니다.

```bash
export CVE_SCANNER_LLM_API_KEY="your-llm-api-key"
export CVE_SCANNER_LLM_BASE_URL="https://api.example.com/v1/"
export CVE_SCANNER_LLM_MODEL="glm-5"
export CVE_SCANNER_LLM_CACHE_FILE="$HOME/.cache/open-cve-scanner/ecosystem_cache.json"
```

## 알려진 제약

- **독립 소프트웨어:** NVD가 분석하지 않은 CVE는 발행 기관이 적은 이름으로 찾습니다. 기관이 이름을 바꾸면 대응표를 고칠 때까지 빠질 수 있습니다. 대응 이름이 없는 항목은 NVD만 조회하며 `source_status`에 `CVE: skipped`로 표시됩니다. GitLab, MySQL처럼 CVE가 많은 제품은 처음 조회할 때 30~70초가 걸릴 수 있습니다. CIRCL이 익명 조회를 분당 20회로 제한하기 때문입니다.
- **Java와 운영체제:** 조회에 성공해도 `partial`이고 종료 코드는 1입니다. NVD가 Java의 옛 업데이트와 배포판·ESXi의 영향 버전을 모두 적지 않기 때문입니다. 배포처의 보안 공지를 함께 확인하세요.
- **.NET 버전:** SDK 버전(`8.0.204`)이 아니라 런타임 버전(`8.0.4`)을 입력하세요. SDK 버전은 `failed`로 처리합니다.
- **Windows PowerShell 5.1:** `>`로 저장하면 UTF-16으로 바뀌어 UTF-8을 기대하는 도구가 읽지 못할 수 있습니다. PowerShell 7을 사용하거나 `cmd /c "vulndex scan ... --output json > result.json"`으로 저장하세요.
- **속도 측정(2026-12-31, 한 환경):** 의존성 20개인 `package-lock.json`은 처음 11초, 캐시가 있을 때 0.2초, 오프라인 1.7초가 걸렸습니다.

## 이전 버전에서 옮기기

`pipx install .`로 설치했거나 이전 이름 `open-cve-scanner`로 설치했다면 **먼저 제거한 뒤** 설치하세요. 두 패키지가 같은 파일을 사용하므로 새 버전을 먼저 설치하면 이전 버전을 제거할 때 함께 지워질 수 있습니다.

```bash
command -v vulndex cvelens cve-scanner   # 설치 위치 확인

# pipx로 설치했을 때
pipx list
pipx uninstall vulndex                   # 또는 pipx uninstall open-cve-scanner
pipx install vulndex

# uv로 설치했을 때
uv tool list
uv tool uninstall vulndex                # 또는 uv tool uninstall open-cve-scanner
uv tool install vulndex

vulndex --version
```

새 패키지에서도 `cvelens`와 `cve-scanner` 명령을 그대로 사용할 수 있습니다. 동작 변경은 [변경 기록](../CHANGELOG.md)에 있습니다.

## 개발

```bash
python -m pip install -e '.[dev]'
python -m pytest tests/ -v --tb=short
```

시험은 네트워크에 접속하지 않습니다. 새 파일 형식을 추가하려면 `vulndex/parsers.py`에 읽기 함수를 만들어 `READERS`에 등록하세요. 버전을 정할 수 없는 선언은 버리지 말고 `InputIssue`로 돌려줘야 합니다.

```text
vulndex/
├── cli.py, arguments.py, output.py   # 명령, 인자, 표준 출력
├── scanner.py                        # 검사 순서 조정
├── identify.py, registry.py, software.py   # 패키지와 제품 식별
├── parsers.py                        # 의존성 파일
├── sources/                          # OSV, GitHub, NVD, CVE 레코드, Packagist, RubySec
├── versions.py, evaluate.py, grouping.py   # 버전 비교, 판정, 같은 취약점 묶기
├── database.py, db_command.py        # 오프라인 데이터베이스
└── reports/                          # 여섯 출력 형식
scripts/, open_cve_scanner/           # 1.x 가져오기 경로 호환
tools/                                # 배포하지 않는 개발 도구
```
