# VulnDex 근거 자료 조사

| 항목 | 내용 |
| --- | --- |
| 조사 유형 | 2026-12-31 선별 문헌 조사. 체계적 문헌고찰이 아님 |
| 목적 | [CLI 리팩터링 명세](refactoring-spec.md)와 [취약점 탐색 명세](cve-lookup-spec.md)의 설계 결정을 뒷받침하거나 반박하는 자료 확인 |
| 구성 | 1절 요약 · 2절 논문 · 3절 CLI 저장소 · 4절 공식 규격 · 5절 취약점 스캐너의 조회 방식 · 6절 데이터 출처 비교 · 7절 조사 방법과 한계 |

## 1. 결정과 근거 요약

| 설계 결정 | 근거 | 근거의 강도와 한계 |
| --- | --- | --- |
| 한 출처나 한 도구의 결과를 정답으로 삼지 않음 | [P1](#p1), [P2](#p2) | 여러 도구 비교에서 같은 방향의 결과. P2는 동료 심사 전 |
| 잠금 파일의 설치 버전을 우선 | [P3](#p3) | 2,414개 저장소 연구. 가상환경 차이는 한계로 남음 |
| 출처가 충돌하면 해당으로 두고 충돌을 표시 | [P4](#p4) | Java 라이브러리만 대상 |
| 패키지 생태계에서 CPE 이름 추정을 쓰지 않음 | [P5](#p5), [P6](#p6), NIST 발표 | CPE 이름 불일치는 두 연구에서 확인 |
| EPSS와 CVSS로 해당 여부를 정하지 않음 | [P7](#p7) | 점수의 정의에서 직접 도출 |
| 작은 버전 변경도 설치본에서 이전 버전과 비교 | [P8](#p8) | npm 연구. Python CLI에 수치를 그대로 적용할 수 없음 |
| 기존 가져오기 경로를 파일 존재가 아니라 실행으로 검증 | [P9](#p9) | Python 라이브러리 33개. 동료 심사 전 |
| 같은 소스에서 만든 배포본을 비교 | [P10](#p10) | 재현 가능한 빌드의 정의와 사례. Python wheel 측정은 아님 |
| Python wheel을 공식 배포물로 유지 | 3절의 Black, Ruff, bat 비교 | 다른 저장소의 구성이며 VulnDex의 성능 측정이 아님 |
| API 키 없이 동작하고, 대량·오프라인 검사에는 내려받은 자료를 사용 | 5절의 스캐너 비교, 6절의 직접 호출 | 다른 도구의 구조와 2026-12-31 호출 결과. 탐지율은 비교하지 않음 |
| 설치·업데이트·복구 시험에서 `--force`를 쓰지 않음 | 3절의 pipx, uv 시험 | 고정한 커밋에서 직접 확인 |

## 2. 논문

원문을 내려받아 초록과 본문의 관련 부분, 한계 서술을 확인한 자료만 P1~P10에 넣었다. 수치는 연구 대상 안에서만 유효하며 VulnDex의 예상 성능이 아니다.

### P1

**Imtiaz, Thorn, Williams. A Comparative Study of Vulnerability Reporting by Software Composition Analysis Tools.** ESEM 2021. [arXiv 2108.12078](https://arxiv.org/abs/2108.12078)

- **내용:** 대형 웹 애플리케이션 OpenMRS를 9개 도구로 분석했다. 보고된 취약 의존성은 Maven에서 17~332개, npm에서 32~239개로 도구마다 달랐다. 저자들은 취약점 데이터베이스의 정확성을 주요 차이로 꼽았다.
- **한계:** 애플리케이션 한 개의 사례 연구다. 비교한 도구와 데이터베이스는 2021년 상태다.
- **반영:** [탐색 명세 13절](cve-lookup-spec.md#13-정확도-평가-방법)에서 도구 간 차이를 정답이 아닌 조사 목록으로 다룬다.

### P2

**Mandl 외. A Ground-Truth-Based Evaluation of Vulnerability Detection Across Multiple Ecosystems.** 2026, 동료 심사 전 원고. [arXiv 2604.21111](https://arxiv.org/abs/2604.21111)

- **내용:** npm, Maven, NuGet, PyPI의 구체적인 패키지 버전으로 도구를 비교했다. 전체 재현율은 도구에 따라 0.61~0.96이었고 생태계별 순위가 달랐다.
- **한계:** 정답을 OSV에서 만들었다. 저자들도 독립적인 수동 검증이 아니라 OSV와의 일치도를 측정한다고 밝힌다. 주로 2020년 이후 공개된 취약점을 다룬다.
- **반영:** VulnDex의 기존 측정도 OSV를 입력과 정답으로 함께 사용한다. 탐색 명세는 전달 정확도(E1)와 판정 정확도(E2)를 분리하고, E2 정답은 다른 자료로 확인하도록 정했다.

### P3

**Zhou, Dacier, Konstantinou. A Reality Check on SBOM-based Vulnerability Management: An Empirical Study and A Path Forward.** CODASPY 2026. [arXiv 2511.20313v2](https://arxiv.org/abs/2511.20313v2)

- **내용:** 4개 패키지 관리자를 쓰는 저장소 2,414개를 조사했다. 잠금 파일과 이를 지원하는 패키지 관리자를 사용하면 정확한 의존성 목록을 만들 수 있다고 보고했다. 별도 사례에서는 113건 중 9건만 실제 해당으로 확인되어 오탐이 92.0%였다. 주된 원인은 호출되지 않는 코드였으며, 함수 호출 분석으로 오탐의 61.9%를 줄였다.
- **한계:** 오탐 수치는 저장소 **4개**의 수동 검증 결과다. 고정된 실행 환경에서 잠금 파일을 만들었고, 리플렉션과 동적 로딩은 다루지 않았다. 여기서 오탐은 취약한 코드가 호출되지 않는 경우를 포함하므로 버전 판정 오류율과 다르다.
- **반영:** 잠금 파일 우선, 버전 범위를 설치 버전으로 간주하지 않음, 결과를 `악용 가능`으로 표현하지 않음.

### P4

**Chen 외. Assessing the Cross-Version Applicability of Java Library Vulnerability Exploits.** ASE 2026. [arXiv 2603.25997v2](https://arxiv.org/abs/2603.25997v2)

- **내용:** Java 라이브러리 128개, 28,150개 버전에서 259개 취약점의 재현 결과를 데이터베이스와 비교했다. 영향받는 버전의 재현율은 NVD 75.4%, GitHub 77.7%였다. 여러 수정 분기 중 일부가 빠지거나 시작 버전이 잘못된 사례를 보고했다. 누락된 영향 버전 1,400개 이상을 CPE 사전에 제출했다.
- **한계:** Maven만 대상으로 하며 재현할 수 있는 취약점으로 제한된다. 익스플로잇이 특정 버전에서 실패해도 그 버전이 안전하다는 증명은 아니다.
- **반영:** 출처의 `not_affected`를 절대적인 사실로 취급하지 않는다. 충돌을 보존하고, 다중 수정 분기를 필수 시험(A8)에 넣는다. VulnDex가 익스플로잇을 실행하는 기능은 제안하지 않는다.

### P5

**Jiang 외. VulCPE: Context-Aware Cybersecurity Vulnerability Retrieval and Management.** 2025. [arXiv 2505.13895v2](https://arxiv.org/abs/2505.13895v2)

- **내용:** NVD에서 사용된 CPE 제조사 이름의 50.38%에서 이름 불일치를 발견했다. NVD 항목의 14.56%는 실행 환경이나 모듈 같은 구성 조건을 포함하며 AND·OR 관계를 해석해야 한다.
- **한계:** 불일치 비율은 저자들이 정한 판별 방법에 따른 값이다. 이름이 불일치하면 반드시 탐지에 실패한다는 뜻은 아니다. 제안 도구의 추출·검색 성능은 VulnDex에 적용되지 않는다.
- **반영:** 확인한 CPE 대응표만 사용하고, AND 환경을 확인할 수 없으면 `undetermined`로 둔다.

### P6

**Anwar 외. Cleaning the NVD: Comprehensive Quality Assessment, Improvements, and Analyses.** 2020. [arXiv 2006.15074](https://arxiv.org/abs/2006.15074)

- **내용:** NVD의 공개일, 제조사·제품 이름, 심각도, 취약점 유형에서 불일치와 누락을 확인하고 교정 방법을 제시했다.
- **한계:** 2020년 이전 자료다. 저자들은 데이터의 일관성을 조사했으며 내용의 오류는 대상으로 삼지 않았다고 밝힌다. 이름 비교에는 휴리스틱을 사용했다.
- **반영:** 심각도와 날짜에도 출처를 함께 보존한다.

### P7

**Jacobs 외. Enhancing Vulnerability Prioritization: Data-Driven Exploit Predictions with Community-Driven Insights.** 2023, EPSS v3를 설명하는 논문. [arXiv 2302.14172](https://arxiv.org/abs/2302.14172)

- **내용:** 공개된 취약점이 앞으로 30일 안에 악용될 확률을 추정한다. CVSS만으로는 실제 악용을 잘 예측하지 못한다고 보고했다.
- **한계:** 참여 기관의 센서가 관측한 활동에 기반하며 모든 악용 시도를 볼 수 없다. 현재 제공되는 EPSS의 세부 모델은 논문의 버전과 다를 수 있다.
- **반영:** EPSS는 우선순위 정보로만 표시한다. 설치 버전의 해당 여부에는 쓰지 않는다.

### P8

**Venturini 외. I Depended on You and You Broke Me.** TOSEM 2023. [DOI 10.1145/3576037](https://doi.org/10.1145/3576037) · [arXiv 2301.04563](https://arxiv.org/abs/2301.04563)

- **내용:** npm 패키지 384개 중 11.7%, 릴리스의 13.9%가 의존 패키지의 호환성 문제로 영향을 받았다. 주 버전을 올리지 않은 변경에서도 문제가 발생했다.
- **한계:** npm만 대상으로 하며 사용자의 테스트가 실패한 경우만 잡아낸다. 약 8%의 릴리스는 외부 자원이 없어 분석하지 못했다.
- **반영:** 버전 번호만 믿지 않고 실제 설치본의 명령, 출력, 종료 코드를 이전 버전과 비교한다(T1~T4, T6).

### P9

**He, Xiao. Evolution of Deprecated APIs and Their Replacements in Python Libraries.** 2026, 동료 심사 전 원고. [arXiv 2609.32618](https://arxiv.org/abs/2609.32618)

- **내용:** Python 라이브러리 33개의 API 대응 830건을 분석했다. 지원 중단을 알린 뒤 원래 정의가 소스에 남은 비율은 56.4%, 원래 호출을 실행할 수 있는 비율은 68.6%였다. 두 비율이 다르므로 정의 위치만 보고 호환 여부를 판단할 수 없다.
- **한계:** 널리 쓰이는 라이브러리의 같은 라이브러리 안 대체만 다룬다. VulnDex 같은 CLI 앱은 포함하지 않는다.
- **반영:** 기존 `scripts.*`와 `open_cve_scanner.*`를 실제로 가져오고 호출하며, 시험에서 교체한 객체가 실행 경로에도 적용되는지 확인한다.

### P10

**Lamb, Zacchiroli. Reproducible Builds: Increasing the Integrity of Software Supply Chains.** IEEE Software 2022. [DOI 10.1109/MS.2021.3073045](https://doi.org/10.1109/MS.2021.3073045) · [arXiv 2104.06020](https://arxiv.org/abs/2104.06020)

- **내용:** 같은 소스와 빌드 의존성으로 바이트까지 같은 산출물을 만들 수 있을 때 재현 가능한 빌드로 정의한다. 시간 정보가 재현을 막는 가장 큰 원인이라고 설명한다.
- **한계:** 주로 Debian 등 배포판의 경험을 다룬다. 재현 가능하다고 소스가 안전하다는 뜻은 아니다.
- **반영:** 1차 기준은 파일 목록과 설치 동작의 일치다. 바이트 일치는 `SOURCE_DATE_EPOCH`를 고정해 측정한 뒤 필수 조건으로 삼을지 정한다.

### 본문을 확인하지 못한 자료

| 자료 | 확인 범위 | 사용 |
| --- | --- | --- |
| Parnas, 모듈 분할 기준, 1972, [DOI 10.1145/361598.361623](https://doi.org/10.1145/361598.361623) | 서지 정보와 초록 | 변경 가능성이 높은 결정을 모듈 안에 숨긴다는 배경 설명에만 사용. 설계의 근거로 세지 않음 |
| Wang 외, 2020, [DOI 10.1145/3368089.3409735](https://doi.org/10.1145/3368089.3409735) | 서지 정보와 초록 | 결론에 사용하지 않음 |
| Cao 외, 2024, [DOI 10.1016/j.scico.2024.103098](https://doi.org/10.1016/j.scico.2024.103098) | 서지 정보 | 결론에 사용하지 않음 |

## 3. CLI 저장소

파일은 모두 표시한 커밋에서 읽었다. 이후 버전의 동작은 다를 수 있다.

| 저장소와 파일 | 확인한 내용 | VulnDex에 적용 |
| --- | --- | --- |
| Black [`pypi_upload.yml`](https://github.com/psf/black/blob/25038c7b9c4febfc3a9236d4b90f083bebcf3cc2/.github/workflows/pypi_upload.yml), [`release_tests.yml`](https://github.com/psf/black/blob/25038c7b9c4febfc3a9236d4b90f083bebcf3cc2/.github/workflows/release_tests.yml) | 소스 배포본과 순수 Python wheel을 빌드해 전달하고, 별도 게시 작업에만 `id-token: write`와 `release` 환경을 부여 | 빌드와 게시 작업 분리. 시험한 파일을 그대로 게시. PR에서는 게시 권한 없이 빌드만 수행 |
| HTTPie [`setup.cfg`](https://github.com/httpie/cli/blob/5b604c37c6c67e18e7c3e9aee6c88a8c22b98345/setup.cfg) | 배포 패키지를 `httpie`, `httpie.*`로 제한하고 명령 세 개를 명시 | 포함할 패키지를 허용 목록으로 지정 |
| HTTPie [`test_output.py`](https://github.com/httpie/cli/blob/5b604c37c6c67e18e7c3e9aee6c88a8c22b98345/tests/test_output.py) | 조용한 출력, 파일 전달, 줄 끝, 출력 형식을 각각 시험 | T1~T4에서 화면과 파이프, 표준 출력과 오류, 줄 끝을 분리 |
| pipx [`test_upgrade.py`](https://github.com/pypa/pipx/blob/0804e40807c333b5fac3a3432747054ae26eed91/tests/test_upgrade.py) | 로컬 경로에서 설치한 앱을 업그레이드하면 인덱스를 확인하지 않았다고 알리고, 버전 조건을 주면 직접 설치 원본의 교체를 거부 | 기존 `pipx install .` 사용자는 제거한 뒤 인덱스에서 새로 설치 |
| pipx [`upgrade.py`](https://github.com/pypa/pipx/blob/0804e40807c333b5fac3a3432747054ae26eed91/src/pipx/commands/upgrade.py), [`install.py`](https://github.com/pypa/pipx/blob/0804e40807c333b5fac3a3432747054ae26eed91/src/pipx/commands/install.py) | 기록된 설치 원본을 다시 사용. 이미 설치된 앱은 `--force` 없이 바꾸지 않음 | 이전 버전으로 되돌릴 때 먼저 제거 |
| uv [`tool_upgrade.rs`](https://github.com/astral-sh/uv/blob/26bb5c78b06c26b55bf29f766eeb5ab703ad0f1d/crates/uv/tests/tool/tool_upgrade.rs) | `==`로 설치한 도구는 업그레이드해도 버전이 고정되고 재설치 안내를 표시 | 복구 후 버전 고정 없이 다시 설치해야 다음 버전을 받음 |
| uv [`tool_install.rs`](https://github.com/astral-sh/uv/blob/26bb5c78b06c26b55bf29f766eeb5ab703ad0f1d/crates/uv/tests/tool/tool_install.rs), [도구 문서](https://github.com/astral-sh/uv/blob/26bb5c78b06c26b55bf29f766eeb5ab703ad0f1d/docs/concepts/tools.md) | uv가 설치하지 않은 기존 실행 파일과 이름이 겹치면 기본적으로 설치를 거부하며, `--force`는 예외. 필요한 Python을 자동으로 내려받을 수 있음 | T7의 충돌 시험. Python이 없다는 이유만으로 네이티브 앱을 선택하지 않음 |
| Ruff [`pyproject.toml`](https://github.com/astral-sh/ruff/blob/48eed7024e34f9f3597f42313c880a9e98b7dcc8/pyproject.toml) | maturin의 `bindings = "bin"`으로 Rust 실행 파일을 wheel로 배포 | Rust도 PyPI로 배포할 수 있음. 언어 선택과 배포 경로를 분리해 판단 |
| bat [`CICD.yml`](https://github.com/sharkdp/bat/blob/8e3bc87e67a7b4f84b3e23a3a1e7de32dd0ab274/.github/workflows/CICD.yml) | 여러 운영체제와 CPU 조합마다 네이티브 산출물을 빌드 | Rust 전환 비용에 플랫폼별 빌드와 시험을 포함 |
| bat [`snapshot_tests.rs`](https://github.com/sharkdp/bat/blob/8e3bc87e67a7b4f84b3e23a3a1e7de32dd0ab274/tests/snapshot_tests.rs) | 출력 옵션 조합을 저장된 결과와 비교 | 여섯 형식의 기준 출력을 저장해 비교 |
| OSV-Scanner [`grouper.go`](https://github.com/google/osv-scanner/blob/7d97fe7fec8ba838f71c995101ddfbe621e332cb/internal/grouper/grouper.go) | 서로소 집합으로 별칭을 공유하는 기록을 묶음 | 도착 순서와 무관한 병합 |
| OSV-SCALIBR [`semantic/`](https://github.com/google/osv-scalibr/tree/8e972942c43504d4f8289a68f8f47e9ae1b0936f/semantic) | 생태계마다 별도의 버전 비교 구현을 사용 | Python 규칙을 다른 생태계에 적용하지 않음 |

## 4. 공식 규격과 안내

| 자료 | 사용한 내용 |
| --- | --- |
| [OSV 스키마](https://github.com/ossf/osv-schema/blob/40c23c7f09b7e4cac8ab46f7e451e232e2bd7beb/docs/schema.md) | 영향 판정 절차, `versions`와 `ranges`의 OR 관계, 별칭·상위·관련 기록의 차이, 철회 |
| OSV API [단일 질의](https://github.com/google/osv.dev/blob/7590a6c93caac0b4031db05eaabfd69d13dbeb8b/docs/api/post-v1-query.md), [일괄 질의](https://github.com/google/osv.dev/blob/7590a6c93caac0b4031db05eaabfd69d13dbeb8b/docs/api/post-v1-querybatch.md) | 이름과 생태계 요구, 페이지 처리, 일괄 응답의 필드 |
| [GitHub 전역 보안 권고 API](https://docs.github.com/en/rest/security-advisories/global-advisories) | `affects`, 페이지 처리, 응답 필드 |
| [Package-URL](https://github.com/package-url/purl-spec/blob/08c6a3bbb36acdc284fda8270c805ba76e43f16a/README.md) | 패키지 식별자. ECMA-427 표준 |
| [VERS](https://github.com/package-url/vers-spec/blob/c0b83ee3a54f60b46ef1ad837ab1a010ae143e39/docs/specification/standard/Clause-5-VERS-Specification.md) | 버전 범위 표기 검토. 내부 판정에는 OSV 이벤트를 유지하고 VERS는 도입하지 않음 |
| [NIST의 NVD 운영 변경](https://www.nist.gov/news-events/news/2026/04/nist-updates-nvd-operations-address-record-cve-growth) | 2026-04-15부터 우선순위가 높은 CVE부터 보강 |
| NVD [시작 안내](https://nvd.nist.gov/developers/start-here), [취약점 API](https://nvd.nist.gov/developers/vulnerabilities) | 자동 접근이 거부되어 검색 요약만 확인. 구현 전 원문 확인 필요 |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), [FIRST EPSS API](https://api.first.org/epss/) | 응답 필드 확인. 판정이 아닌 우선순위 정보로 사용 |
| [PEP 592](https://peps.python.org/pep-0592/) | 게시 철회(yank)된 버전은 일반 설치에서 제외되지만 정확히 고정하면 설치될 수 있음 |
| [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/) | 장기 토큰 없이 게시 |
| [Python `sys.stdout`](https://docs.python.org/3/library/sys.html#sys.stdout), [argparse](https://docs.python.org/3/library/argparse.html) | Windows의 파이프 인코딩, Python 버전에 따른 도움말 차이 |

## 5. 취약점 스캐너의 조회 방식

공개 스캐너 여섯 개의 문서와 코드를 고정한 커밋에서 확인했다. 도구의 갱신과 캐시 동작을 실행해 시험하지는 않았다.

| 도구 | 조회 방식 | 키 없는 사용 | VulnDex에 적용 |
| --- | --- | --- | --- |
| Trivy [DB 설정](https://github.com/aquasecurity/trivy/blob/acbef9ad6efb213b8e1851a54dc71d1418af9c92/docs/guide/configuration/db.md), [데이터 출처](https://github.com/aquasecurity/trivy/blob/acbef9ad6efb213b8e1851a54dc71d1418af9c92/docs/guide/scanner/vulnerability.md) | 프로젝트가 만든 데이터베이스를 받아 로컬에서 대조. 언어 패키지는 주로 GitHub 권고를 사용하고, 운영체제 패키지는 배포판 자료를 사용. 심각도의 출처를 함께 표시 | 가능 | 출처별 심각도 보존. 배포판 패키지에 상위 프로젝트의 범위를 적용하지 않음 |
| Grype [DB 갱신](https://github.com/anchore/grype/blob/be23f5f7a99846ce3ac8e3f2b9b7707e98da4e81/grype/db/v6/installation/curator.go) | 데이터베이스를 받아 로컬에서 대조. 실행할 때 마지막 확인에서 2시간이 지났으면 갱신을 확인하고, **데이터베이스를 만든 시각**에서 5일이 지났으면 거부하는 것이 기본값 | 가능 | 오래된 자료를 거부하는 규칙 |
| OSV-Scanner [오프라인 모드](https://github.com/google/osv-scanner/blob/7d97fe7fec8ba838f71c995101ddfbe621e332cb/docs/offline-mode.md) | 기본은 OSV API. 오프라인에서는 생태계별 `all.zip` 사용 | 가능 | **가장 가까운 모델.** 직접 데이터베이스를 만들어 배포할 필요가 없음 |
| pip-audit [조회 서비스](https://github.com/pypa/pip-audit/tree/a3a5b1bc33351940d78066d063bce697521f422e/pip_audit/_service) | PyPI 또는 OSV를 패키지마다 호출. 두 서비스 모두 파일 캐시를 쓰는 HTTP 세션을 사용. OSV는 POST로 조회하므로 응답이 실제로 캐시되는지는 확인하지 못함 | 가능 | 디스크 캐시를 직접 설계. 일반 HTTP 캐시에 맡기면 POST 질의가 저장되지 않을 수 있음 |
| OWASP Dependency-Check [안내](https://github.com/dependency-check/DependencyCheck/blob/223c6ac5384a6882a10414c4d79c3917a1ea7599/README.md) | NVD API로 로컬 데이터베이스 생성 | 키가 없으면 갱신이 매우 느리다고 경고 | NVD 전체 수집을 기본 동작으로 삼지 않음 |
| cve-bin-tool [설명서](https://github.com/ossf/cve-bin-tool/blob/c8d0e695f9d7736d7f33b247fdc2123478142549/doc/MANUAL.md) | 여러 출처로 로컬 데이터베이스를 만들고, 실행할 때 24시간보다 오래됐으면 갱신. NVD는 기본적으로 자체 미러 사용 | 가능 | 독립 소프트웨어의 오프라인 지원을 검토할 때 참고 |

조사한 도구 중 Trivy와 Grype는 자체 데이터베이스를 만들고 배포하는 체계를 운영한다. 탐색 명세는 그 비용을 지지 않고 OSV가 공개한 파일을 직접 사용하도록 **제안**한다. 아직 구현되지 않았다.

참고로 2026-12-31에 확인한 배포 파일의 압축 크기는 다음과 같다. 파일을 내려받지 않고 배포 정보만 조회했다.

| 배포 파일 | 만든 시각(UTC) | 크기 |
| --- | --- | --- |
| Trivy `ghcr.io/aquasecurity/trivy-db:2`, 레이어 `sha256:23f6d31ca536…` | 2026-12-30T19:42:40Z | 157,388,708바이트 |
| Grype `vulnerability-db_v6.1.11_2026-12-30T00:19:51Z_1798611626.tar.zst` | 2026-12-30T06:20:26Z | 244,111,054바이트 |

## 6. 데이터 출처 비교

2026-12-31에 키 없이 직접 호출하거나 저장소를 조회한 결과다. 한두 패키지로 응답 형식과 접근 가능 여부만 확인했으며 출처별 탐지율은 비교하지 않았다.

| 출처 | 키 없이 사용 | 확인한 내용 | 결정 |
| --- | --- | --- | --- |
| OSV API와 생태계별 zip | 가능 | 공식 안내상 호출 한도 없음 | **필수 출처** |
| [GitHub 권고 API](https://docs.github.com/en/rest/security-advisories/global-advisories) | 시간당 60회 | 이름 300개 묶음 조회 성공, 1,000개는 URL 길이 초과 | 선택적 교차 확인 |
| [CVE 공식 레코드](https://github.com/CVEProject/cvelistV5) | 가능 | ID로 조회. 발행 기관의 영향 버전과 CISA 보강 정보 포함. 전체 자료 zip은 684MB | 독립 소프트웨어의 버전 보완 |
| [CIRCL Vulnerability-Lookup](https://cve.circl.lu/.well-known/api-policy.json) | 분당 20회 | 제조사·제품 검색 제공. `f5/nginx`에서 출처별 기록 137건, 고유 CVE 48개 | 독립 소프트웨어의 선택적 후보 검색 |
| [GitLab 공개 권고 데이터](https://gitlab.com/gitlab-org/advisories-community) | 가능 | MIT 라이선스. 원본보다 약 30일 늦음 | 실행 중에는 사용하지 않고 평가(E3)에 사용 |
| npm 일괄 권고 API | 가능 | 여러 패키지를 한 번에 조회. GHSA 반환 | 도입하지 않음. OSV와 원본이 겹침 |
| PyPI JSON API, [deps.dev](https://deps.dev/) | 가능 | `requests 2.32.5`에서 OSV와 같은 두 기록 반환 | 도입하지 않음. 독립된 확인이 아님 |
| Packagist, NuGet, Go 취약점 자료 | 가능 | 각 생태계의 권고 목록 제공 | 후속 검토. OSV와의 차이를 측정한 뒤 결정 |
| [EUVD](https://euvd.enisa.europa.eu/) | 가능 | 제품 검색에서 `nginx-ui` 등 다른 제품도 반환 | 도입하지 않음 |
| nginx, OpenSSL 보안 공지 | 가능 | 제품별 영향 버전 제공. 기계가 읽는 형식인지는 확인하지 않음 | 평가 정답(E2)의 근거로 사용 |
| [CISA Vulnrichment](https://github.com/cisagov/vulnrichment) | 가능 | 2024-12-10부터 CPE를 추가하지 않음. CVE 공식 레코드에 포함됨 | 별도로 연결하지 않음 |
| Sonatype OSS Index, VulnCheck | 불가 | 인증 없이 호출하면 401 | 도입하지 않음 |

같은 원본을 다시 배포하는 출처를 늘려도 독립된 확인이 늘지 않는다. OSV, deps.dev, PyPI JSON이 같은 결과를 반환한 것을 세 번의 확인으로 세지 않는다. 재배포나 저장을 구현하기 전에는 각 출처의 이용 조건을 확인한다.

## 7. 조사 방법과 한계

- **선정:** 패키징·호환성·설치 관리자, SCA 정확도, 취약점 데이터 품질과 버전 판정이라는 주제로 자료를 찾았다. 설계 결정을 직접 바꿀 수 있는 자료를 골랐다. 검색식 전체와 제외 건수를 기록한 체계적 문헌고찰이 아니므로 빠진 연구가 있을 수 있다.
- **역할:** 초기 논문 서지 확인과 CLI 저장소 수집은 Codex가, 본문 확인과 취약점 데이터 관련 조사는 Claude가 맡았다. 서지 확인은 해당 논문이 존재하는지를 확인하며 결론의 타당성을 보증하지 않는다.
- **도구:** 초기 조사에는 Kassis 외의 Scientific Agent Skills(2026, [arXiv 2609.00065](https://arxiv.org/abs/2609.00065))를 사용했다. 이 자료는 조사 도구를 설명할 뿐 VulnDex의 설계를 뒷받침하는 근거가 아니다.
- **심사 상태:** P2와 P9는 동료 심사 전 원고로 취급했다. P5와 P7은 arXiv 원고를 읽었으며 정식 출판본과의 차이는 확인하지 않았다.
- **접근 실패:** 자동 접근을 거부한 NVD와 ACM 페이지는 우회하지 않았다. 원문을 읽지 못한 자료의 수치는 본문 근거로 사용하지 않았다.
- **시점:** API 조회 결과와 CLI 저장소는 2026-12-31 기준이다. 구현을 시작할 때 고정한 커밋과 최신 문서의 차이를 확인한다.
