# 변경 기록

## 배포 전

### 판정이 달라집니다

- **배포판 패키지와 배너의 버전:** `1:9.2p1-2+deb12u2`, `1.0.2k-fips`, `nginx/1.22.1`, `10.11.6-MariaDB` 같은 값을 넣으면 아무 범위와도 맞지 않아 0건에 종료 코드 0이었습니다. 이제 `version_unresolved`로 실패하고, 검사할 원래 버전을 알려 줍니다. 시험판(`9.0.0-M1`)과 패치 표기(`9.11.4-P2`)도 비교할 수 없으면 실패합니다.
- **Java와 운영체제는 조회에 성공해도 `partial`입니다.** NVD는 Java의 경우 권고가 나온 날 지원하던 버전만 적고, 배포판의 취약점은 패키지별로 기록합니다. 건수가 적어도 안전하다는 뜻이 아닙니다.
- **발행 기관이 `>= 2.0.0, < 2.0.13`처럼 적은 범위**를 읽습니다. 이전에는 `undetermined`였습니다. containerd, Traefik 등의 발견 건수가 늘 수 있습니다.
- 범위의 경계가 시험판(`3.8.0-rc.2`)이어도 정식 버전과 비교합니다.
- **MinIO:** `RELEASE.2023-11-20T22-40-07Z` 형식의 버전을 비교합니다. 이전에는 모든 버전이 0건이었습니다.

### 오프라인 데이터베이스

- 이름 색인이 손상된 파일을 0건으로 보고하지 않고 `database_damaged`로 실패합니다.
- 같은 생태계를 동시에 갱신하면 차례로 실행합니다. 이전에는 느린 전체 내려받기가 먼저 끝난 갱신을 되돌릴 수 있었습니다.
- 확인 시각이 1시간 넘게 미래인 데이터는 오래된 데이터(`database_stale`)로 처리하고, 갱신할 때 전체를 다시 받습니다.
- 확인 시각을 읽을 수 없으면 오류 추적 기록 대신 `damaged`로 표시하며, `vulndex db update`로 복구됩니다.

## 1.3.0 (2026-12-31)

- **큰 `Cargo.lock`이 느리던 문제:** 최신 버전을 crates.io 웹 API 대신 Cargo가 사용하는 색인에서 읽습니다.
- **하위 모듈만 있는 `pom.xml`:** 검사한 패키지가 없는데도 종료 코드 0을 반환했습니다. 이제 `input_issues`에 `modules_not_scanned`를 남기고 종료 코드 1을 반환합니다.
- 의존성을 하나도 찾지 못하면 표준 오류로 알립니다.
- **형식이 잘못된 의존성 파일:** `dependencies`나 `packages`가 문자열처럼 잘못된 자료형이면 0건이 아니라 오류로 처리합니다. `null`과 빈 배열은 빈 목록으로 봅니다. `requirements.txt`에서 파일 이름이 빠진 `-r`과 `--requiremnt` 같은 오타도 알립니다.
- **폴더 밖의 잠금 파일:** `package.json` 옆의 `package-lock.json`이 폴더 밖을 가리키는 심볼릭 링크이면 읽지 않고 `include_outside_root`로 알립니다.
- **Ctrl+C:** 응답을 기다리는 중에도 한 번에 끝납니다. `db update`는 받다 만 파일을 지우고 종료 코드 130을 반환합니다.
- `head`처럼 먼저 끝나는 명령에 결과를 넘겨도 오류 추적 기록이 나오지 않습니다.

### 정리

- 새 엔진이 사용하지 않는 옛 구현을 배포본에서 뺐습니다: `scripts.cve_sources`와, `report_generator`·`llm_ecosystem_detector`를 제외한 `scripts.utils`의 모듈. `open_cve_scanner.cli`, `open_cve_scanner.terminal`, `scripts.cve_scanner`, `scripts.parsers`는 1.x 동안 계속 사용할 수 있습니다.
- 저장소에서 직접 실행하던 `./cve-scanner`와 `scripts/cve-scanner.py`를 없앴습니다. 설치하면 생기는 `cve-scanner`나 `vulndex scan`을 사용하세요.
- 사용하지 않는 의존성 `semver`와 `python-dateutil`을 뺐습니다.

## 1.2.0 (2026-12-31)

### 판정이 달라집니다

같은 입력에서도 발견 건수와 `--fail-on` 결과가 바뀔 수 있습니다.

- **버전 비교:** 생태계마다 고유한 규칙을 사용합니다. 버전이나 범위를 해석할 수 없으면 추측하지 않고 `undetermined`에 담습니다. 발견 건수에는 넣지 않습니다.
- **식별:** 비슷한 이름으로 생태계를 추측하지 않습니다. 후보가 여럿이면 `failed`와 함께 후보를 알려 줍니다. `log4j-core`처럼 그룹이 없는 Maven 이름, `spring-framework`처럼 실제 패키지가 아닌 이름은 검사하지 않습니다.
- **설치 버전:** `latest`, `stable`, `^1.2`처럼 한 버전을 가리키지 않는 값은 0건이 아니라 `failed`입니다.
- **GitHub Advisory는 선택 출처입니다.** 토큰이 없으면 조회하지 않고, 토큰이 있어도 조회 실패만으로 종료 코드 1이 되지 않습니다. 이전처럼 반드시 확인하려면 `--cross-check github`를 지정하세요.
- **키워드 검색을 판정에 쓰지 않습니다.** 독립 소프트웨어는 NVD의 구성 정보와 CVE 공식 레코드로 판정합니다. 둘 중 하나라도 조회하지 못하면 `partial`입니다.
- **철회되거나 거부된 기록**은 `excluded_records`로 옮깁니다. 출처가 충돌하면 취약한 것으로 보고 `conflict`를 표시합니다.
- **악성 패키지 기록**은 `--fail-on` 등급과 관계없이 위반입니다. 점수가 없고 등급만 있는 기록도 정책에 반영합니다.
- **의존성 파일:** 해석할 수 없는 선언을 조용히 건너뛰지 않습니다. `failed` 항목이나 `input_issues`로 보고합니다.
- 소프트웨어 대응표에서 NVD 기록이 없던 `umami`, `docker-compose`, `amazon-linux`와 범위가 지나치게 넓은 `windows`를 뺐습니다.

### 추가

- `vulndex db update`, `vulndex db status`, `--offline`, `--max-db-age`: 네트워크 없이 검사
- **PHP와 Ruby 출처:** Packagist 보안 권고와 ruby-advisory-db를 필수 출처로 추가했습니다. OSV에 없는 취약점을 찾습니다. 조회하지 못하면 `partial`입니다.
- **독립 소프트웨어:** Go는 Go 프로젝트가 OSV에 올린 기록으로 확인합니다. .NET, Dovecot, Nexus Repository 3의 NVD 미분석 CVE를 찾습니다. .NET SDK 버전은 `failed`입니다.
- NVD와 발행 기관의 범위가 다르면 `conflict`를 표시합니다.
- `--priority`: CISA KEV와 EPSS 표시. JSON 필드 `kev`, `epss`, `priority_status`
- `--summary`: 짧은 JSON. `--cross-check github`: GitHub Advisory 필수 조회
- 패키지 URL(purl) 입력, `NVD_API_KEY`와 `GITHUB_TOKEN` 환경 변수, 디스크 캐시
- JSON 필드 `schema_version`, `error_codes`, `source_details`, `undetermined`, `excluded_records`, `input_issues`, `policy`, 발견별 `evidence`와 `severities`

### 출력

- 파이프와 파일로 보내는 표준 출력은 항상 UTF-8(BOM 없음)입니다. CSV를 Excel에서 바로 열면 한글이 깨질 수 있습니다. UTF-8을 지정해 가져오거나 `--output excel`을 사용하세요.
- CSV의 모든 줄은 CRLF로 끝나며 마지막의 빈 줄이 없어졌습니다. `=`, `+`, `-`, `@`로 시작하는 외부 문구에는 작은따옴표를 붙입니다.
- Markdown 표의 `|`, `[`, `]`와 줄바꿈을 처리해 표가 깨지지 않습니다. 터미널 제어 문자와 보이지 않는 문자를 제거합니다.
- `openpyxl`이 없을 때의 경고를 표준 오류로 옮겼습니다. 표준 출력은 항상 JSON 한 건입니다.

### 언어 모델

- 환경 변수만 설정해도 이름을 전송하던 동작을 없앴습니다. `--llm-ecosystem`을 지정해야 합니다.

### 설치

- PyPI에서 설치합니다: `pipx install vulndex` 또는 `uv tool install vulndex`
- `pipx install .` 또는 이전 이름 `open-cve-scanner`로 설치한 사용자는 [먼저 제거한 뒤 설치](docs/usage.md#이전-버전에서-옮기기)하세요.
- 구현이 `vulndex` 패키지로 옮겨졌습니다. `open_cve_scanner.cli`, `open_cve_scanner.terminal`, `scripts.cve_scanner`, `scripts.utils.report_generator`는 1.x 동안 같은 모듈을 가리킵니다. `CVEScanner`의 내부 속성(`nvd_client`, `osv_client`, `github_client`)과 `fetch_cves`, `detect_ecosystem`, `detect_software_type`, `get_latest_version`, `filter_by_version_range` 등 문서에 없던 메서드는 없어졌습니다.
- 다음 개발 모듈은 배포본에 들어가지 않으며 저장소의 `tools/`로 옮겼습니다: `scripts.analyze_ecosystem`, `scripts.build_ground_truth`, `scripts.generate_test_cases_1000`, `scripts.run_accuracy_pipeline`, `scripts.scan_1000_simple`, `scripts.scan_1000_test_cases`, `scripts.scan_production`, `scripts.scan_target_packages`, `scripts.verify_accuracy_1000`, `scripts.verify_cve_accuracy`, `scripts.verify_found_cves`
