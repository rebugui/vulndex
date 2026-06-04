---
name: open-cve-scanner
version: 1.1.0
description: >
  오픈소스 취약점 분석 스킬. 사용자가 오픈소스 패키지 이름과 사용 중인 버전을 입력하면,
  NVD(NIST), OSV.dev(Google), GitHub Advisory 3개 데이터 소스에서 CVE 취약점을 조회하여
  최신 버전 정보와 함께 보안 리포트를 생성한다. 마크다운, Excel/CSV, JSON 형식으로 출력 가능하다.
  package.json, requirements.txt 등 의존성 파일 업로드를 통한 일괄 분석도 지원한다.
  "CVE", "취약점", "vulnerability", "보안 검사", "security audit", "오픈소스 보안",
  "패키지 취약점", "의존성 검사", "dependency check" 등의 키워드가 포함된 요청에서 트리거한다.
  cve-scanner라는 이름으로 직접 호출할 수도 있다.
---

# CVE Scanner - 오픈소스 취약점 분석 스킬

## 개요

CVE Scanner는 오픈소스 소프트웨어의 보안 취약점(CVE)을 분석하고 리포트를 생성하는 스킬입니다.

## 사용법

### 단일 패키지 분석

```bash
# 기본 사용법
cve-scanner "패키지명" "버전"

# 예시
cve-scanner "log4j-core" "2.14.0"
cve-scanner "openssl" "1.1.1k" --severity HIGH,CRITICAL
cve-scanner "spring-framework" "5.3.18" --output excel
```

### 파일 분석

```bash
# 의존성 파일 분석
cve-scanner --file package.json
cve-scanner --file requirements.txt --output json
cve-scanner --file pom.xml --severity CRITICAL,HIGH
```

### 옵션

| 옵션 | 설명 | 기본값 |
|------|------|--------|
| `--severity` | 심각도 필터 (CRITICAL,HIGH,MEDIUM,LOW) | 전체 |
| `--output` | 출력 형식 (markdown, excel, json, csv, sarif) | markdown |
| `--ecosystem` | 생태계 지정 (npm, pypi, maven, golang 등) | 자동 감지 |
| `--file` | 의존성 파일 경로 | - |
| `--quiet`, `-q` | 경고 메시지 억제 (JSON 출력 시 권장) | - |
| `--no-cache` | 캐시 사용 안 함 | - |
| `--max-retries` | API 호출 재시도 횟수 | 3 |
| `--nvd-key` | NVD API 키 (Rate Limit 증가) | - |
| `--github-token` | GitHub 토큰 (Rate Limit 증가) | - |
| `--fail-on` | 지정 심각도 이상 발견 시 종료 코드 2 반환 | - |
| `--ignore-file` | 취약점 ID 억제 파일 | - |

### CI/CD 예시

```bash
cve-scanner --file package.json --output sarif > cve-results.sarif
cve-scanner --file package.json --ignore-file .cveignore --fail-on HIGH
```

## 지원 파일 형식

- `package.json` / `package-lock.json` (npm)
- `requirements.txt` / `Pipfile.lock` (PyPI)
- `pom.xml` / `build.gradle` (Maven)
- `go.mod` / `go.sum` (Go)
- `Cargo.lock` (Rust)
- `composer.lock` (PHP)
- `Gemfile.lock` (Ruby)

## 데이터 소스

1. **NVD (NIST)** - 미국 국가 취약점 데이터베이스 (1차 소스)
2. **OSV.dev (Google)** - 오픈소스 전용 취약점 DB
3. **GitHub Advisory** - GitHub 보안 권고
4. **Debian Security Tracker** — NVD에 고정 버전 정보가 없을 때 대체 소스 (`https://security-tracker.debian.org/tracker/{CVE_ID}`)

### Debian Security Tracker Fallback (NVD CPE에 버전 정보 부족 시)

약 10%의 CVE는 NVD CPE 데이터에 `versionEndIncluding`/`versionEndExcluding` 필드가 없어 고정 버전을 추출할 수 없음. 이때 Debian Security Tracker에서 보강:

```python
def get_fix_from_debian(cve_id):
    """Parse Debian Security Tracker for fix version."""
    url = f"https://security-tracker.debian.org/tracker/{cve_id}"
    resp = urllib.request.urlopen(url, timeout=15)
    html = resp.read().decode('utf-8')
    
    # 방법 1: Notes 섹션의 <SPAN>Fixed in X.Y.Z</SPAN>
    notes_span = re.search(r'<pre>(.*?)</pre>', html, re.DOTALL)
    if notes_span:
        fixed_span = re.search(r'<SPAN>(Fixed\s+in\s*:?\s*([^<]+))</SPAN>', notes_span.group(1), re.IGNORECASE)
        if fixed_span:
            return re.findall(r'(\d+\.\d+(?:\.\d+)+)', fixed_span.group(2))
    
    # 방법 2: 메인 테이블에서 (unstable) 행의 Fixed Version 추출
    unstable_fix = re.search(r'<td>\s*\(unstable\)\s*</td>\s*<td>([^<]+)</td>', html)
    if unstable_fix:
        clean = re.sub(r'[-~].*$', '', unstable_fix.group(1))
        return [clean]
    
    # 방법 3: Description ���럼의 "before X.Y.Z" 텍스트
    desc_match = re.search(r'<tr><td><b>Description</b></td><td>([^<]+)</td></tr>', html)
    if desc_match:
        return re.findall(r'before\s+(\d+\.\d+(?:\.\d+)+)', desc_match.group(1))
    
    return None
```

## ⚠️ 주의사항: cve-scanner CLI 정확도 한계

`cve-scanner` CLI 도구는 NVD 키워드 검색 기반이라 npm 생태계에서 두 가지 문제가 있음:

1. **False Negative (누락)**: lodash@1.8.3에서 0건 보고했지만 실제로는 5건 존재 (Prototype Pollution). NVD CPE 매칭이 lodash 같은 오래된 패키지를 놓침.
2. **False Positive (오탐)**: jquery@3.5.1에서 9건 보고했지만 jQuery core와 무관한 JQueryForm.com 플러그인 CVE 포함. jQuery 3.5.1은 실제로 CVE 0건. moment@2.30.1도 동일 문제 (moment 카메라 등 무관 제품 CVE 포함).

**대책**: npm 패키지 분석 시 `cve-scanner` 결과를 OSV.dev API로 **반드시 교차 검증**. OSV.dev가 npm 생태계에 대해 더 정확함:

```python
# OSV.dev 직접 조회 (정확도 우선)
import urllib.request, json
OSV_URL = "https://api.osv.dev/v1/query"
body = json.dumps({
    "package": {"name": pkg_name, "ecosystem": "npm"},
    "version": version
}).encode()
req = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json"})
resp = urllib.request.urlopen(req, timeout=30)
data = json.loads(resp.read())
for v in data.get('vulns', []):
    for alias in v.get('aliases', []):
        if alias.startswith('CVE-'):
            cves.append(alias)
```

**워크플로우 우선순위**:
- **npm/PyPI/Golang 등 생태계 패키지**: OSV.dev API 우선 (생태계별 의존성 트리 기반)
- **독립 소프트웨어 (Apache HTTP Server, OpenSSL 등)**: NVD API 배치 조회 우선 (CPE 기반)
- **Debian Security Tracker**: 두 소스 모두에서 고정 버전 정보가 없을 때 fallback

## Agent-driven CVE 목록 분석 (NVD API 직접 조회)

CLI 도구 외에도, CSV 파일 또는 CVE ID 목록이 주어졌을 때 NVD API를 **직접 배치 조회**하여 분석하는 방식도 지원한다.

### 워크플로우

1. 입력 파일에서 모든 CVE ID 추출 (정규식: `CVE-\d{4}-\d{4,}`)
2. NVD API 2.0 배치 조회 (`/rest/json/cves/2.0?cveId=CVE-1,CVE-2,...`) — 최대 50개 CVE ID를 쉼표로 연결
3. 각 CVE에 대해 추출할 필드:
   - **영문 설명** → 한국어 한줄요약 생성 (취약점 유형, 소프트웨어명, 영향 추출)
   - **CVSS 심각도** (CVSS v3.1 → v3.0 → v2 순서)
   - **영향받는 버전** (CPE의 versionStart/versionEnd)
   - **조치 방법** (고정 버전 추출)
4. CSV 파일로 출력 (UTF-8 BOM 인코딩 필수)

### 한국어 출력 규칙 (필수)

- **취약점 설명**: NVD 영문 설명에서 취약점 유형과 소프트웨어를 추출하여 한국어로 생성
  - **형식**: `"{소프트웨어}에서 {원인}로 인해서 {영향}를 발생할 수 있음"` (절대 "취약점이 발견됨" 패턴 사용 금지)
  - 원인-영향이 동일할 때는 중복 제거: `"{소프트웨어}에서 {X}로 인해서 발생할 수 있음"`
  - 취약점 유형 패턴: 버퍼 오버플로우, SQL 인젝션, XSS, DoS, 권한 상승, RCE, 정보 노출, 메모리 손상 등
  - 영향 패턴: "서비스 거부(DoS)", "원격 코드 실행(RCE)", "정보 노출", "권한 상승" 등
  - 원인과 영향이 같은 용어면 한 번만 표기 (예: XSS 취약점이 XSS를 발생 → "XSS로 인해서 발생할 수 있음")
- **조치 방법**: 간단한 형식 — `"{소프트웨어명} {버전} 이상으로 업데이트"` (NVD 링크가 아님)
  - NVD CPE의 `versionEndIncluding`/`versionEndExcluding` 필드에서 고정 버전 추출
  - 고정 버전을 찾을 수 없으면 NVD 링크(`https://nvd.nist.gov/vuln/detail/{CVE_ID}`)로 대체 (절대 "해당 제조사의 보안 권고 참조" 같은 모호한 표현 금지)
- **NVD 참조 열**: CSV 마지막 열에 `https://nvd.nist.gov/vuln/detail/{CVE_ID}` 항상 포함

### CPE 버전 파싱으로 조치 방법 생성

NVD CPE 데이터의 `configurations[].nodes[].cpeMatch[]` 구조:
```python
match.get('versionStartIncluding', '')  # 취약한 시작 버전 (포함)
match.get('versionStartExcluding', '')  # 취약한 시작 버전 (미포함)
match.get('versionEndIncluding', '')    # 취약한 마지막 버전 (포함) → 고정 버전 = 이 값 + 1
match.get('versionEndExcluding', '')    # 취약한 마지막 버전 (미포함) → 고정 버전 = 이 값
```
- `versionEndIncluding`이 "2.4.60"이면 → "2.4.60 이상으로 업데이트"
- 마지막 숫자를 1 증가시켜 고정 버전 생성 (예: "2.4.60" → "2.4.61")
- CPE의 `criteria` 필드 (`cpe:2.3:a:vendor:product:version:...`)에서 product 추출

## 출력 예시

### Telegram 전달 (표 금지)

Telegram은 테이블 문법을 지원하지 않아 줄바꿈이 깨진다. **표를 절대 사용하지 말고** bullet 리스트로 대체한다:

```
📦 log4j-core 2.14.0 취약점 분석

현재 버전: 2.14.0
최신 버전: 2.23.1
발견 CVE 수: 3건

🔴 CRITICAL: 1건  🟠 HIGH: 1건  🟡 MEDIUM: 1건  🟢 LOW: 0건

① CVE-2021-44228 (CRITICAL 10.0)
  → Log4Shell 원격 코드 실행 취약점
  → 수정: 2.15.0 이상으로 업데이트

② CVE-2021-44832 (HIGH 8.8)
  → JDBC Appender를 통한 RCE
  → 수정: 2.17.0 이상으로 업데이트
```

자세한 Telegram 포맷 가이드는 `references/telegram-output.md` 참조.

### 마크다운 (웹/메신저 공유용)

```markdown
# CVE Scanner 취약점 분석 리포트

## 📦 log4j-core

**현재 버전**: 2.14.0
**최신 버전**: 2.23.1
**발견 CVE 수**: 3건

#### 취약점 목록

- **CVE-2021-44228** 🔴 CRITICAL (10.0) — Log4Shell
- **CVE-2021-44832** 🟠 HIGH (8.8) — JDBC Appender RCE
```

### CSV (한국어) 예시 — V3 포맷 (NVD 참조 열 포함)

단일 CVE 목록 분석 시 사용:

```csv
CVE ID,위험도,취약점 설명(한줄요약),영향받는 버전,조치 방법,NVD 참조
CVE-2024-0727,MEDIUM,OpenSSL의 PKCS12 파싱에서 버퍼 오버리드로 인해서 서비스 거부(DoS)를 발생할 수 있음,openssl (1.0.2~1.0.2zj),OpenSSL 1.0.2zk 이상으로 업데이트,https://nvd.nist.gov/vuln/detail/CVE-2024-0727
```

### CSV (한국어) 예시 — V4 멀티패키지 포맷

여러 오픈소스 패키지의 의존성 취약점을 한 번에 분석할 때 사용. `오픈소스 기능` 열에 패키지 용도를 한국어로 간략히 기재:

```csv
오픈소스 명,사용 버전,오픈소스 기능,최신 버전,내용(cve코드 리스트),cve코드 별 취약점 요약
axios,v1.8.3,HTTP 클라이언트 라이브러리,1.16.1,CVE-2026-42033; CVE-2026-42035,CVE-2026-42033: 프로토타입 오염(Prototype Pollution) 취약점
lodash,v1.8.3,유틸리티 함수 제공 자바스크립트 라이브러리,4.18.1,CVE-2018-16487; CVE-2018-3721; CVE-2019-10744; CVE-2021-23337; CVE-2026-2950,"CVE-2018-16487: 프로토타입 오염 취약점\nCVE-2018-3721: 프로토타입 오염 취약점\nCVE-2019-10744: 프로토타입 오염 취약점\nCVE-2021-23337: 명령 인젝션 취약점\nCVE-2026-2950: 프로토타입 오염 취약점"
```

**CVE 요약 작성 규칙** (`cve코드 별 취약점 요약` 열):
- 간결한 한국어 한 줄: `"{CVE ID}: {취약점 유형} 취약점"`
- 취약점 유형은 영문 설명의 키워드 기반으로 추출
- 고정 버전 정보는 괄호로: `"{CVE ID}: {취약점 유형} 취약점 ({고정 버전}에서 수정)"`
- False positive 의심 시 OV.dev로 교차 검증 필수

참고:
- **CSV 인코딩**: 반드시 `utf-8-sig` (UTF-8 BOM) — Excel에서 한글 깨짐 방지
- **CSV 이스케이프**: 값에 쉼표나 큰따옴표가 포함되면 큰따옴표로 감싸고 내부 큰따옴표는 `""`로 이스케이프

## API 키 설정 (선택)

```bash
# NVD API Key (Rate Limit 증가)
export NVD_API_KEY="your-api-key"

# GitHub Token (Rate Limit 증가)
export GITHUB_TOKEN="your-token"

# LLM 생태계 감지 fallback (선택)
export CVE_SCANNER_LLM_API_KEY="your-llm-api-key"
export CVE_SCANNER_LLM_BASE_URL="https://api.example.com/v1/"
export CVE_SCANNER_LLM_MODEL="glm-5"
```

## 요구사항

```bash
pip install -r requirements.txt
```

## 정확도 검증 파이프라인 (1000개 테스트 케이스)

CVE Scanner의 정확도(Precision/Recall/F1)를 검증하는 대규모 테스트 파이프라인이 포함되어 있습니다.

### 파이프라인 실행

```bash
cd scripts
python3 run_accuracy_pipeline.py [--skip-existing] [--fp-verify-sample N]
```

### 4단계 파이프라인

| 단계 | 스크립트 | 설명 | 소요 시간 |
|------|---------|------|----------|
| 1 | `generate_test_cases_1000.py` | ~1000개 테스트 케이스 생성 | ~2초 |
| 2 | `scan_1000_test_cases.py` | CVEScanner로 일괄 스캔 | ~20분* |
| 3 | `build_ground_truth.py` | OSV/NVD 기반 Ground Truth 구축 | ~5분 |
| 4 | `verify_accuracy_1000.py` | FP 2차 검증 + 정확도 계산 | ~10분 |

*NVD API Key 있을 시

### 개별 스텝 실행

```bash
# 테스트 케이스 생성
python3 scripts/generate_test_cases_1000.py

# CVE 스캔
python3 scripts/scan_1000_test_cases.py \
  --test-cases /tmp/cve_test_cases/test_cases_1000.json \
  --output-dir /tmp/cve_test_results

# Ground Truth 구축
python3 scripts/build_ground_truth.py \
  --test-cases /tmp/cve_test_cases/test_cases_1000.json \
  --output-dir /tmp/cve_ground_truth

# 정확도 검증
python3 scripts/verify_accuracy_1000.py \
  --scan-results /tmp/cve_test_results/scan_results_1000.json \
  --ground-truth /tmp/cve_ground_truth/ground_truth_1000.json \
  --output-dir /tmp/cve_accuracy
```

### 정확도 검증 방법

- **Ground Truth**: OSV API (패키지 생태계) + NVD CPE (독립 소프트웨어)
- **FP 2차 검증**: NVD direct lookup + Brave Search spot check
- **지표**: Precision, Recall, F1 Score, 생태계별 분류표

### 결과 파일

```
/tmp/cve_accuracy/accuracy_report_1000.json  # 최종 정확도 리포트
/tmp/cve_ground_truth/ground_truth_1000.json # Ground Truth 데이터
/tmp/cve_test_results/scan_results_1000.json  # 스캔 결과
```

## 연결 파일

- `references/telegram-output.md` — Telegram 전용 출력 포맷 (표 대신 bullet 리스트)
- `references/nvd-api-batch-query.md` — NVD API 배치 조회, CPE 파싱, CVSS 심각도 추출, 한국어 설명 생성 패턴 상세
- `references/debian-tracker-fallback.md` — NVD CPE에 고정 버전 정보 부족 시 Debian Security Tracker fallback 파싱 방법
- `references/osv-cross-verify.md` — OSV.dev 직접 조회 사용법 및 cve-scanner CLI 정확도 비교 (npm 누락/오탐 패턴)

## 스킬 위치

이 스킬의 소스 코드는 `~/.hermes/skills/open-cve-scanner/`에 위치합니다.
실행 스크립트: `~/.hermes/skills/open-cve-scanner/cve-scanner`

`cve-scanner` 명령어가 PATH에 없으면 다음으로 심볼릭 링크를 만드세요:
```bash
ln -sf ~/.hermes/skills/open-cve-scanner/cve-scanner ~/.local/bin/cve-scanner
```

## 주의사항

- API Rate Limit이 있어 대량 조회 시 시간이 소요될 수 있습니다
- 일부 패키지는 생태계 지정이 필요할 수 있습니다
- 버전 형식은 SemVer를 권장합니다
- 정확도 검증 파이프라인 실행 시 NVD API Key 권장 (속도 향상)

## 알려진 이슈 및 수정 내역 (2026-05-22)

### Bug 1: npm/PyPI 생태계 False Positive (NVD 키워드 fallback)
- **문제**: npm 생태계(jquery, moment)에서 NVD 키워드 검색이 실행되어 플러그인/동명 제품 CVE까지 포함됨
- **수정**: npm/PyPI/Go/crates.io는 OSV 결과를 신뢰하고 NVD 키워드 fallback 생략. 비생태계(소프트웨어)만 NVD fallback 실행
- **파일**: `scripts/cve_scanner.py` — `_fetch_cves_from_sources()` 메서드

### Bug 2: `>=0` 버전 하한 제거로 인한 major-version-jump 오탐
- **문제**: `_normalize_affected_versions()`가 `>=0`을 제거하여 `"<4.17.11"`만 남으면 `is_version_in_single_range()`의 "Major-version-jump guard"가 lodash 1.x와 4.x를 다른 제품으로 오판
- **수정**: `>=0` / `>=0.0.0` unbounded lower range 제거 코드 삭제. 하한이 명시적이면 "모든 버전"을 의미하므로 보존
- **파일**: `scripts/cve_scanner.py` — `_normalize_affected_versions()` 메서드

### Bug 3: 패키지 alias가 원래 이름보다 먼저 시도됨
- **문제**: `_expand_package_name()`이 `['lodash-es', 'lodash-ts', 'lodash']` 순서를 반환하여 lodash-es(3건)가 lodash(5건)보다 먼저 매칭
- **수정**: `fetch_cves()`에서 원래 패키지명을 항상 첫 번째로 시도, alias는 그 다음
- **파일**: `scripts/cve_scanner.py` — `fetch_cves()` 메서드

### 한국어 출력 규칙 (CSV 리포트 생성 시)

- **취약점 설명**: `"CVE-XXXX-XXXXX: {취약점 유형} 취약점"` 형식
- **취약점 유형 매핑 (영문→한글)**: prototype pollution → 프로토타입 오염(Prototype Pollution), xss → 크로스사이트 스크립팅(XSS), denial of service → 서비스 거부(DoS), command injection → 명령 인젝션, sql injection → SQL 인젝션 등
- **CSV 인코딩**: `utf-8-sig` (UTF-8 BOM) — Excel 한글 깨짐 방지
- **Telegram 전송 시**: 표(table) 문법 사용 금지, bullet list 사용
