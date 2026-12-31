<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/vulndex-logo-dark.svg">
    <img src="docs/images/vulndex-logo-light.svg" alt="VulnDex" width="880">
  </picture>
</p>

<h1 align="center">VulnDex · 취약점 조회 CLI</h1>

<p align="center">
  제품명과 버전 또는 의존성 파일을 입력하면<br>
  관련 보안 권고와 수정 버전을 보여 줍니다.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.9%2B-59636e?style=flat-square&amp;labelColor=24292f" alt="Python 3.9 이상">
  <img src="https://img.shields.io/badge/sources-NVD%20%C2%B7%20OSV%20%C2%B7%20GitHub-59636e?style=flat-square&amp;labelColor=24292f" alt="NVD, OSV, GitHub Advisory">
  <img src="https://img.shields.io/badge/output-6%20formats-59636e?style=flat-square&amp;labelColor=24292f" alt="출력 형식 6종">
  <a href="#라이선스"><img src="https://img.shields.io/badge/license-MIT-59636e?style=flat-square&amp;labelColor=24292f" alt="MIT 라이선스"></a>
</p>

<p align="center">
  <a href="#빠른-시작">빠른 시작</a> ·
  <a href="#주요-기능">주요 기능</a> ·
  <a href="#사용-예시">사용 예시</a> ·
  <a href="#옵션">옵션</a> ·
  <a href="https://github.com/rebugui/vulndex/issues">오류 제보</a>
</p>

---

## 빠른 시작

저장소 루트에서 설치한 뒤 실행하세요.

```sh
pipx install .
vulndex scan lodash 4.17.15 -e npm --quiet --output terminal
```

설치본으로 실행한 결과의 첫 여섯 줄입니다. 발견 건수는 권고 데이터가 갱신되면 달라집니다.

```text
VulnDex
────────────────────────────────────────────────────────────
lodash@4.17.15  [npm]
Status   complete
Sources  GitHub complete, OSV complete
Findings 5
```

각 발견 아래에 CVE ID, CVSS 점수, 영향 범위, 수정 버전과 출처를 표시합니다. 일부 소스 조회가 실패하면 상태는 `partial`, 전부 실패하면 `failed`입니다.

```mermaid
flowchart LR
    A[제품·버전 또는 의존성 파일] --> B[제품과 생태계 식별]
    B --> C[대상에 맞는 권고 소스 조회]
    C --> D[별칭 병합과 버전 범위 판정]
    D --> E[터미널 또는 보고서]
```

## 파일 검사와 CI

```sh
vulndex scan --file package-lock.json
vulndex scan --file package-lock.json --output sarif --fail-on HIGH > results.sarif
```

대화형 `vulndex scan`은 텍스트 화면을 사용합니다. 파일로 리디렉션하거나 기존 `cve-scanner` 명령을 사용하면 기본 형식은 Markdown입니다.

기존 CVE Lens 사용자는 새 패키지를 설치한 뒤에도 `cvelens scan`과 `cve-scanner` 명령을 사용할 수 있습니다.

## 주요 기능

### 데이터 출처
- **NVD (NIST)** - 미국 국가 취약점 데이터베이스
- **OSV.dev (Google)** - 오픈소스 전용 취약점 DB
- **GitHub Advisory** - GitHub 보안 권고

### 지원 생태계
- **npm** (Node.js)
- **PyPI** (Python)
- **Maven** (Java)
- **Go** (Golang)
- **crates.io** (Rust)
- **RubyGems** (Ruby)
- **Packagist** (PHP)
- **NuGet** (.NET)

### 지원 파일 형식
- `package.json` / `package-lock.json`
- `requirements.txt` / `Pipfile.lock`
- `pom.xml` / `build.gradle`
- `go.mod` / `go.sum`
- `Cargo.lock`
- `composer.lock`
- `Gemfile.lock`

### 출력 형식
- **터미널** - 대화형 화면
- **Markdown** - 가독성 좋은 문서 형식
- **Excel** - 스프레드시트 분석용
- **CSV** - 데이터 처리용
- **JSON** - 프로그래밍 연동용
- **SARIF** - 코드 검사 도구 연동용

### 기본 사용법

#### 단일 패키지 스캔

```bash
# 기본 스캔
vulndex scan "log4j-core" "2.14.0"

# 심각도 필터링
vulndex scan "openssl" "1.1.1k" --severity HIGH,CRITICAL

# JSON 출력
vulndex scan "spring-framework" "5.3.18" --output json
```

#### 의존성 파일 스캔

```bash
# package.json 스캔
vulndex scan --file package.json

# requirements.txt 스캔 (엑셀 출력)
vulndex scan --file requirements.txt --output excel

# pom.xml 스캔 (CRITICAL만)
vulndex scan --file pom.xml --severity CRITICAL
```

## 사용 예시

### 예시 1: Log4j 취약점 분석

```bash
$ vulndex scan "log4j-core" "2.14.0"

# VulnDex 취약점 분석 리포트

## 📦 log4j-core

| 항목 | 내용 |
|------|------|
| 현재 버전 | 2.14.0 |
| 최신 버전 | 2.23.1 |
| 발견 CVE 수 | 3건 |

### 취약점 목록

| CVE ID | 심각도 | CVSS | 설명 |
|--------|--------|------|------|
| CVE-2021-44228 | 🔴 CRITICAL | 10.0 | Log4Shell - JNDI 기능 원격 코드 실행 취약점 |
| CVE-2021-45046 | 🔴 CRITICAL | 9.0 | DoS 취약점 |
| CVE-2021-45105 | 🟠 HIGH | 7.5 | 스택 추적 정보 누출 |

### 🔄 업그레이드 권고
- **긴급도**: 🔴 CRITICAL - 즉시 업그레이드 권장
- **최소 권장 버전**: `2.17.1`
- **최신 버전**: `2.23.1`
```

### 예시 2: 프로젝트 전체 의존성 감사

```bash
$ vulndex scan --file package.json --output excel

패키지 분석 중... (150개 패키지)
CVE 조회 중... (NVD, OSV, GitHub Advisory)

Report saved to: 20260309-170500-vulndex-report.xlsx
```

## 옵션

| 옵션 | 설명 | 기본값 |
|------|------|--------|
| `package` | 패키지 이름 | - |
| `version` | 현재 버전 | - |
| `--file`, `-f` | 의존성 파일 경로 | - |
| `--ecosystem`, `-e` | 생태계 지정 (npm, PyPI, Maven 등) | 자동 감지 |
| `--severity`, `-s` | 심각도 필터 (CRITICAL,HIGH,MEDIUM,LOW) | 전체 |
| `--output`, `-o` | 출력 형식 (terminal, markdown, excel, json, csv, sarif) | 대화형 terminal, 그 외 markdown |
| `--no-cache` | 캐시 사용 안 함 | 캐시 사용 |
| `--nvd-key` | NVD API 키 | - |
| `--github-token` | GitHub 토큰 | - |
| `--fail-on` | 지정 심각도 이상 발견 시 종료 코드 2 반환 (LOW,MEDIUM,HIGH,CRITICAL) | - |
| `--ignore-file` | CVE/GHSA/OSV ID 또는 `package:ID` 형식의 억제 파일 | - |

### CI/CD 정책 모드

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

## API 키 설정 (선택)

### NVD API 키
NVD API 키를 사용하면 Rate Limit이 30초당 5건에서 50건으로 증가합니다.

```bash
# 환경 변수 설정
export NVD_API_KEY="your-nvd-api-key"

# 또는 명령줄에서 지정
vulndex scan "package" "version" --nvd-key "your-key"
```

NVD API 키 신청: https://nvd.nist.gov/developers/request-an-api-key

### GitHub 토큰
GitHub 토큰을 사용하면 Advisory API Rate Limit이 60건/시간에서 5,000건/시간으로 증가합니다.

```bash
# 환경 변수 설정
export GITHUB_TOKEN="your-github-token"

# 또는 명령줄에서 지정
vulndex scan "package" "version" --github-token "your-token"
```

GitHub 토큰 생성: https://github.com/settings/tokens

### LLM 생태계 감지 설정 (선택)

패키지 DB/패턴/레지스트리 조회로 생태계를 찾지 못한 경우에만 LLM fallback을 사용합니다.

```bash
export CVE_SCANNER_LLM_API_KEY="your-llm-api-key"
export CVE_SCANNER_LLM_BASE_URL="https://api.example.com/v1/"
export CVE_SCANNER_LLM_MODEL="glm-5"
export CVE_SCANNER_LLM_CACHE_FILE="$HOME/.cache/open-cve-scanner/ecosystem_cache.json"
```

## 아키텍처

```
vulndex/
├── SKILL.md                    # 스킬 메타데이터
├── README.md                   # 이 파일
├── requirements.txt            # Python 의존성
├── cve-scanner                 # CLI 래퍼 스크립트
└── scripts/
    ├── cve-scanner.py          # 메인 진입점
    ├── cve_sources/            # CVE 데이터 소스
    │   ├── __init__.py
    │   ├── nvd_api.py          # NVD API 클라이언트
    │   ├── osv_api.py          # OSV.dev API 클라이언트
    │   └── github_advisory.py  # GitHub Advisory API 클라이언트
    ├── parsers/                # 의존성 파일 파서
    │   ├── __init__.py         # 모든 파서 구현
    │   └── ...
    └── utils/                  # 유틸리티
        ├── __init__.py
        ├── version_compare.py  # 버전 비교 로직
        └── report_generator.py # 리포트 생성기
```

## 개발

### 테스트 실행

```bash
# 단일 패키지 테스트
python3 scripts/cve-scanner.py "lodash" "4.17.15"

# 파일 파싱 테스트
python3 scripts/cve-scanner.py --file test_package.json
```

### 새 파서 추가

`scripts/parsers/__init__.py`에 새 파서 클래스를 추가하세요:

```python
class MyParser(BaseParser):
    def parse(self, file_path: str) -> List[Dict]:
        # 파싱 로직 구현
        return dependencies

# PARSERS 딕셔너리에 등록
PARSERS['my-file.lock'] = MyParser
```

## 성능 고려사항

- **단일 패키지**: 10초 이내 완료 목표
- **대량 스캔 (100개+)**: 배치 처리 + 진행률 표시
- **API Rate Limit**: 요청 간 적절한 딜레이 자동 삽입
- **캐싱**: 동일 세션 내 조회한 패키지 재조회 방지

## 주의사항

1. **API Rate Limit**: NVD, GitHub API는 Rate Limit이 있습니다. 대량 스캔 시 API 키 사용을 권장합니다.
2. **버전 형식**: SemVer를 따르는 버전 형식을 권장합니다. 일부 프로젝트는 커스텀 버전 형식을 사용할 수 있습니다.
3. **생태계 감지**: 자동 감지가 실패할 수 있습니다. 이 경우 `--ecosystem` 옵션을 사용하세요.
4. **네트워크**: 인터넷 연결이 필요합니다.

## 기여

버그 리포트, 기능 제안, 풀 리퀘스트를 환영합니다!

## 라이선스

MIT License

## 참고 자료

- [NVD API Documentation](https://nvd.nist.gov/developers/vulnerabilities)
- [OSV.dev API Documentation](https://osv.dev/docs/)
- [GitHub Advisory API](https://docs.github.com/en/rest/security-advisories)
- [CVSS v3.1 Specification](https://www.first.org/cvss/v3.1/specification-document)

### 검사 완전성과 종료 코드

JSON의 `source_status`는 조회한 소스별 결과를, `scan_status`는 패키지 전체 결과를 나타냅니다.
일부 소스가 실패하면 `partial`로 표시하고 확보한 발견 결과를 출력합니다.
전부 실패하면 `failed`이며 CVE 수와 긴급도는 `null`입니다.
검사 완료는 종료 코드 0, 부분·전체 실패와 실행 오류는 1, 정책 위반 및 잘못된 인자는 2입니다.
`--max-retries 0`은 최초 요청만 수행합니다.

### 버전 판정과 CI 필터

- `package.json`의 범위는 인접한 `package-lock.json`에서 해당 범위를 만족하는 버전을 찾아 검사합니다. 잠금 정보나 확정 버전이 없는 항목은 미평가로 보고하고 종료 코드 1을 반환합니다. JSON의 `constraint`, `version_source`에서 근거를 확인할 수 있습니다.
- `requirements.txt`의 정확한 핀은 post/dev 접미사를 보존합니다. 범위 제약만 주어진 패키지는 설치 버전 미확정으로 처리합니다.
- `--severity LOW,HIGH`는 보고서에 표시할 등급을 선택합니다. `--fail-on HIGH`는 억제 규칙을 적용한 전체 발견을 평가합니다.
- `upgrade_recommendation.candidate_assessments`는 조회된 권고를 기준으로 후보별 해소·잔존·판정 불가 ID를 제공합니다. 확인 가능한 후보가 없으면 최소 권장 버전은 비어 있습니다.
