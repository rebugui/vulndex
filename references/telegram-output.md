# Telegram 출력 포맷 (CVE 분석 결과)

## 배경

Telegram은 표(테이블) 문법을 지원하지 않는다. 파이프 테이블(`|`), 마크다운 테이블을 그대로 보내면 줄바꿈이 깨져 가독성이 심각하게 나빠진다.

## 원칙

- **표를 절대 사용하지 않는다.** bullet 리스트나 labeled key:value 쌍으로 대체한다.
- 각 CVE 정보는 한 줄로 요약하지 말고, 항목당 4-5줄 이내로 간결하게 정리한다.

## 출력 형식

### 단일 패키지 분석 결과 (예: jQuery 2.0)

```
📦 {패키지명} {버전} 취약점 분석

현재 버전: {version}
최신 버전: {latest}
최소 권장: {minimum_safe}

🔴 CRITICAL: {N}건  🟠 HIGH: {N}건  🟡 MEDIUM: {N}건  🟢 LOW: {N}건

① {CVE-ID} ({SEVERITY} {CVSS})
  → {한줄 설명}
  → 수정: {버전} 이상으로 업데이트

② {CVE-ID} ({SEVERITY} {CVSS})
  → {한줄 설명}
  → 수정: {버전} 이상으로 업데이트
```

### 취약점 상세 리포트 (고객 전달용)

심각도별 섹션으로 나누고, 각 CVE는 다음 순서로 표시:

```
## 🔴 CRITICAL ({N}건)

① CVE-XXXX-XXXXX (9.8)
  → 설명: {한줄요약}
  → 영향 버전: {범위}
  → 조치: {제품} {버전} 이상으로 업데이트
  → 참조: https://nvd.nist.gov/vuln/detail/CVE-XXXX-XXXXX

② CVE-XXXX-XXXXX (7.5)
  ...
```

## 금지 패턴

- `| CVE ID | 심각도 | 설명 |` 같은 마크다운 테이블
- 모든 정보를 한 줄에 콤마로 나열
- CSV raw 텍스트를 그대로 메시지로 전송 (파일 첨부는 CSV로 별도 전송)
