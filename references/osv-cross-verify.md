# OSV.dev 교차 검증 — cve-scanner 정확도 보완

## 배경

`cve-scanner` CLI 도구는 NVD 키워드 검색 기반으로 npm 생태계에서 두 가지 정확도 문제가 확인됨. OSV.dev API를 직접 사용하여 보완한다.

## npm 패키지 정확도 비교 (2026-05 실측)

| 패키지 | 버전 | cve-scanner | OSV.dev | 판정 |
|--------|------|-------------|---------|------|
| axios | 1.8.3 | 17건 | 17건 | ✅ 일치 |
| lodash | 1.8.3 | 0건 | 5건 | ❌ False Negative |
| jquery | 3.5.1 | 9건 | 0건 | ❌ False Positive |
| moment | 2.30.1 | 6건 | 0건 | ❌ False Positive |
| swiper | 10.3.1 | 1건 | 1건 | ✅ 일치 |
| summernote | 0.8.20 | 1건 | 1건 | ✅ 일치 |
| ag-grid-community | 29.3.5 | 0건 | 2건 | ❌ False Negative |

## OSV.dev 직접 조회 코드

```python
import urllib.request, json

OSV_URL = "https://api.osv.dev/v1/query"

def get_cves_osv(pkg_name, version):
    """Get all CVEs from OSV.dev for a specific npm version."""
    body = json.dumps({
        "package": {"name": pkg_name, "ecosystem": "npm"},
        "version": version
    }).encode()
    req = urllib.request.Request(OSV_URL, data=body,
                                 headers={"Content-Type": "application/json"})
    resp = urllib.request.urlopen(req, timeout=30)
    data = json.loads(resp.read())
    
    cves = []
    for vuln in data.get('vulns', []):
        cve_id = None
        for alias in vuln.get('aliases', []):
            if alias.startswith('CVE-'):
                cve_id = alias
                break
        if cve_id:
            cves.append({
                'cve_id': cve_id,
                'summary': vuln.get('summary', '') or '',
                'fixed': extract_fixed(vuln)  # OSV의 affected[].ranges에서 추출
            })
    return cves
```

## 워크플로우 권장

1. `cve-scanner` CLI로 1차 스캔
2. npm/PyPI/Golang 패키지는 OSV.dev API로 **반드시 교차 검증**
3. 결과 병합: OSV.dev 결과를 우선으로 사용 (NVD 결과는 보조 참조)
4. lodash처럼 CLI가 0건 보고했으나 OSV에서 발견되는 케이스 주의
5. jquery/moment처럼 CLI가 과다 보고한 케이스는 OSV 결과로 필터링

## Korean Summary 생성

OSV.dev의 `summary` 필드에서 취약점 유형 키워드 추출:

```python
VULN_MAP = {
    'prototype pollution': '프로토타입 오염(Prototype Pollution)',
    'xss': '크로스사이트 스크립팅(XSS)',
    'command injection': '명령 인젝션',
    'denial of service': '서비스 거부(DoS)',
    'remote code execution': '원격 코드 실행(RCE)',
    'sql injection': 'SQL 인젝션',
    'regular expression': '정규식 DoS(ReDoS)',
}

def kr_summary(cve_id, summary_en):
    d = summary_en.lower()
    for kw, kor in VULN_MAP.items():
        if kw in d:
            return f"{cve_id}: {kor} 취약점"
    return f"{cve_id}: {summary_en[:60]}"
```
