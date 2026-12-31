# NVD API Batch Query & CPE Parsing Reference

## API Endpoint

```
GET https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=CVE-1,CVE-2,...
```

### Batch Size Limit
- Max **100 CVE IDs** per request with the `cveIds` parameter (checked 2026-12-31: 101 IDs return HTTP 404 with an explanatory `message` header)
- For 441 CVEs → 4 batches of 100 + 1 batch of 41

### Headers
```python
req = urllib.request.Request(url, headers={"User-Agent": "Your-App-Name/1.0"})
```
Rate limit: 5 requests per rolling 30 seconds without an API key, 50 with one.

### Retry Pattern
```python
for attempt in range(3):
    try:
        resp = urllib.request.urlopen(req, timeout=60)
        break
    except HTTPError as e:
        if e.code == 403: time.sleep(10)  # rate limited
        else: time.sleep(5)
    time.sleep(1)  # mandatory delay between batches
```

## Response Structure

```python
data = json.loads(resp.read())
for vuln in data.get('vulnerabilities', []):
    cve = vuln['cve']
    cve_id = cve['id']
    descriptions = cve['descriptions']  # [{'lang': 'en', 'value': '...'}, ...]
    metrics = cve['metrics']            # cvssMetricV31, V30, V2
    configs = cve['configurations']     # CPE data
    refs = cve['references']            # Patch/Vendor Advisory URLs
```

## Severity Extraction (Safe)

Handle all three CVSS versions gracefully — structure differs:

```python
def get_severity(metrics):
    for key in ['cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2']:
        if key in metrics and metrics[key]:
            item = metrics[key][0]
            if 'cvssData' in item:
                data = item['cvssData']
                if 'baseSeverity' in data:     # v3: "CRITICAL"/"HIGH"/"MEDIUM"/"LOW"
                    return data['baseSeverity']
                if 'severity' in data:         # v2: same string but key differs
                    return data['severity']
            if 'baseScore' in item.get('cvssData', {}):
                score = item['cvssData']['baseScore']
                if score >= 9.0: return 'CRITICAL'
                elif score >= 7.0: return 'HIGH'
                elif score >= 4.0: return 'MEDIUM'
                else: return 'LOW'
    return 'N/A'
```

## CPE Configuration Parsing

Structure: `configurations[].nodes[].cpeMatch[]`

```python
for config in configs:
    for node in config.get('nodes', []):
        for match in node.get('cpeMatch', []):
            criteria = match.get('criteria', '')
            # Format: cpe:2.3:a:vendor:product:version:update:edition:...
            parts = criteria.split(':')
            vendor = parts[3]  # e.g. "apache", "openssl"
            product = parts[4]  # e.g. "http_server", "openssl"
            
            vulnerable = match.get('vulnerable', True)
            version_start_incl = match.get('versionStartIncluding', '')
            version_start_excl = match.get('versionStartExcluding', '')
            version_end_incl = match.get('versionEndIncluding', '')
            version_end_excl = match.get('versionEndExcluding', '')
```

### Extracting Fix Version for Remediation

```python
def get_fix_version(configs):
    """Given CPE configs, extract (product_name, fixed_version) pairs."""
    fixes = []
    seen = set()
    for config in configs:
        for node in config.get('nodes', []):
            for match in node.get('cpeMatch', []):
                cpe = match.get('criteria', '')
                parts = cpe.split(':')
                product = parts[4]
                if product in seen: continue
                seen.add(product)
                
                ver_end_incl = match.get('versionEndIncluding', '')
                ver_end_excl = match.get('versionEndExcluding', '')
                
                if ver_end_incl:
                    # Increment last number for fix version
                    m = re.search(r'(\d+)$', ver_end_incl)
                    if m:
                        next_ver = ver_end_incl[:m.start()] + str(int(m.group(1)) + 1)
                    else:
                        next_ver = ver_end_incl + '+1'
                    fixes.append((product, next_ver))
                elif ver_end_excl:
                    fixes.append((product, ver_end_excl))
        
        # One config node is usually enough
        if fixes:
            break
    return fixes
```

### Known Software Name Mappings (CPE → Readable Korean/English)

```python
SOFTWARE_NAMES = {
    'http_server': 'Apache HTTP Server',
    'openssl': 'OpenSSL',
    'php': 'PHP',
    'linux_kernel': 'Linux 커널',
    'glibc': 'GNU C 라이브러리',
    'curl': 'cURL',
    # ... extend as needed
}
```

## Korean Description Generation

### Vulnerability Type Detection
Scan the English description with regex patterns, extracting the vulnerability type first, then the impact:

```python
VULN_PATTERNS = [
    (r'(?i)(buffer|stack|heap)[\s-]*overflow|out.of.bounds', '버퍼 오버플로우'),
    (r'(?i)(sql|sqli)', 'SQL 인젝션'),
    (r'(?i)cross.site.script|XSS', '크로스사이트 스크립팅(XSS)'),
    (r'(?i)denial.of.service|DoS|crash|hang', '서비스 거부(DoS)'),
    (r'(?i)privilege.escalat|privilege.?elevat', '권한 상승'),
    (r'(?i)remote.code.exec|RCE|arbitrary.code', '원격 코드 실행'),
    (r'(?i)information.disclos|info.leak', '정보 노출'),
    (r'(?i)memory.corrupt|use.after.free', '메모리 손상'),
    (r'(?i)(path|directory).*travers', '경로 탐색'),
    (r'(?i)injection', '인젝션'),
    (r'(?i)bypass', '우회'),
    (r'(?i)spoof', '스푸핑'),
    (r'(?i)race.condition', '경쟁 상태'),
    (r'(?i)format.string', '포맷 스트링'),
    (r'(?i)integer.overflow', '정수 오버플로우'),
    (r'(?i)null.point|NULL.*deref', '널 포인터 역참조'),
    (r'(?i)double.free', '이중 해제'),
    (r'(?i)type.confus', '타입 혼동'),
    (r'(?i)(ssl|tls)', 'SSL/TLS'),
]
```

### Impact Detection (짧은 명사형 — "를 발생할 수 있음" 패턴에 맞춤)

```python
desc_lower = desc_en.lower()
if 'denial of service' in desc_lower or 'dos' in desc_lower:
    impact = '서비스 거부(DoS)'
elif 'arbitrary code' in desc_lower or 'code execution' in desc_lower or 'remote code' in desc_lower or 'rce' in desc_lower:
    impact = '원격 코드 실행(RCE)'
elif 'information disclos' in desc_lower or 'sensitive' in desc_lower:
    impact = '정보 노출'
elif 'privilege escal' in desc_lower:
    impact = '권한 상승'
elif 'xss' in desc_lower or 'cross-site' in desc_lower or 'cross site' in desc_lower:
    impact = '크로스사이트 스크립팅(XSS)'
elif 'memory corruption' in desc_lower or 'crash' in desc_lower:
    impact = '메모리 손상'
elif 'bypass' in desc_lower:
    impact = '보안 제한 우회'
elif 'spoof' in desc_lower:
    impact = '스푸핑'
elif 'path traversal' in desc_lower:
    impact = '경로 탐색'
else:
    impact = None  # fallback handled by caller
```

### Final Format (사용자 교정 반영)

**절대 "취약점이 발견됨" 패턴 금지.** 사용자가 명시적으로 수정한 포맷:

```
{소프트웨어}에서 {원인}로 인해서 {영향}를 발생할 수 있음
```

원인-영향이 동일하면 중복 제거:
```
{소프트웨어}에서 {X}로 인해서 발생할 수 있음
```

예시 (올바름):
- `OpenSSL의 PKCS12 파싱에서 버퍼 오버리드로 인해서 서비스 거부(DoS)를 발생할 수 있음`
- `Apache HTTP Server에서 HTTP/2 스트림 리셋 처리의 경쟁 상태로 인해서 DoS를 발생할 수 있음`
- `PHP에서 크로스사이트 스크립팅(XSS)로 인해서 발생할 수 있음`  ← 원인=영향 중복 제거됨

예시 (틀림 — 사용자 거부):
- ~~`OpenSSL에서 서비스 거부(DoS) 취약점이 발견됨. 서비스 거부를 유발할 수 있음.`~~

## Pitfalls

1. **UTF-8 BOM**: CSV must be written with `utf-8-sig` encoding for Excel to auto-detect Korean characters
2. **CVSS v2 struct differs**: v2 uses `severity` field, not `baseSeverity`. Always try both keys or fall back to `baseScore` thresholds.
3. **CPE product name**: Often has underscores (`http_server`) — map to readable names via SOFTWARE_NAMES dict
4. **Missing fix version in NVD CPE**: ~10% of CVEs lack `versionEndIncluding`/`versionEndExcluding`. Do NOT produce vague text like "해당 제조사의 보안 권고 참조" — instead:
   - Use **Debian Security Tracker** as fallback (`references/debian-tracker-fallback.md`)
   - If Debian also fails, use NVD link directly in the remediation column
5. **Duplicate CVE IDs**: Source CSV may have duplicates from being a paired-format file (column A + column C both have CVE IDs) — deduplicate before querying
6. **Description length**: Keep under 300 chars; prefer concise cause→impact without filler words
7. **CSV escaping**: Values with commas (multiple products in "영향받는 버전" or "조치 방법") must be quoted with `"`
8. **NVD 참조 열**: Always include a last column with `https://nvd.nist.gov/vuln/detail/{CVE_ID}`
