# Debian Security Tracker Fallback (NVD CPE 픽스 버전 부족 시)

## 배경

NVD CPE 데이터의 약 10%는 `versionEndIncluding`/`versionEndExcluding` 필드가 없어서 고정 버전을 추출할 수 없음.
특히 오래된 CVE(2007~2014년)나 PHP CVE에서 자주 발생. Debian Security Tracker는 대부분의 공개 CVE에 대해
Debian 패키지별 고정 버전을 추적하므로, upstream 고정 버전을 유추할 수 있음.

## Debian Tracker HTML 구조

```
URL: https://security-tracker.debian.org/tracker/{CVE_ID}
```

### Notes 섹션 (가장 정확)

```html
<pre>
https://bugs.php.net/bug.php?id=69958
https://git.php.net/?p=php-src.git;a=commit;h=bf58162...
<SPAN>Fixed in 5.6.11, 5.4.43</SPAN>
</pre>
```

→ `<pre>` 내부 `<SPAN>Fixed in X, Y</SPAN>` 파싱

### 메인 테이블 (Debian별 고정 버전)

```html
<table>
<tr><td>Package</td><td>Type</td><td>Release</td><td>Fixed Version</td>...</tr>
<tr><td>php5</td><td>source</td><td>(unstable)</td><td>5.6.11+dfsg-1</td></tr>
</table>
```

→ `(unstable)` 행의 Fixed Version에서 Debian 패키지 버전 접미사(`+dfsg`, `~debXXuYY`) 제거 후 upstream 버전 추출

### Description 열

```
<b>Description</b>...PHP before 5.4.43, 5.5.x before 5.5.27, and 5.6.x before 5.6.11...
```

→ `before X.Y.Z` 패턴으로 고정 버전 추출 가능

## Python 파싱 코드

```python
def parse_debian_fix(cve_id):
    url = f"https://security-tracker.debian.org/tracker/{cve_id}"
    req = urllib.request.Request(url, headers={"User-Agent": "CVE-Scanner/1.0"})
    resp = urllib.request.urlopen(req, timeout=15)
    html = resp.read().decode('utf-8')
    
    fix_versions = []
    
    # Method 1: Notes <SPAN>Fixed in X.Y.Z</SPAN>
    notes_span = re.search(r'<pre>(.*?)</pre>', html, re.DOTALL)
    if notes_span:
        fixed_span = re.search(r'<SPAN>(Fixed\s+in\s*:?\s*([^<]+))</SPAN>', 
                               notes_span.group(1), re.IGNORECASE)
        if fixed_span:
            fix_versions.extend(re.findall(r'(\d+\.\d+(?:\.\d+)+)', fixed_span.group(2)))
    
    # Method 2: (unstable) row in main table
    unstable_fix = re.search(r'<td>\s*\(unstable\)\s*</td>\s*<td>([^<]+)</td>', html)
    if unstable_fix:
        clean = re.sub(r'[-~].*$', '', unstable_fix.group(1))
        if re.match(r'^\d+\.\d+(?:\.\d+)*', clean):
            fix_versions.append(clean)
    
    # Method 3: Description "before X.Y.Z"
    desc_match = re.search(r'<tr><td><b>Description</b></td><td>([^<]+)</td></tr>', html)
    if desc_match and not fix_versions:
        fix_versions.extend(re.findall(r'before\s+(\d+\.\d+(?:\.\d+)+)', desc_match.group(1)))
    
    # Deduplicate
    seen = set()
    return [v for v in fix_versions if not (v in seen or seen.add(v))]
```

## 성능 통계

- 46개 NVD-버전-부족 CVE 중 **41개(89%)** Debian Tracker에서 보강 성공
- 5개 실패: `CVE-2007-3205`, `CVE-2007-4723`, `CVE-2009-3765`, `CVE-2012-4360`, `CVE-2012-1171`
  → 이들은 웹 검색으로 개별 확인 필요

## 제한사항

1. Debian 패키지 버전 ≠ upstream 버전
   - `+dfsg` 접미사 제거 필요
   - `~debXXuYY` 접미사 제거 필요
   - 예: `5.6.12+dfsg-0+deb8u1` → upstream은 `5.6.12`
2. 일부 CVE는 Debian이 추적하지 않음 (특히 2007~2008년 매우 오래된 CVE)
3. Debian 패키지명에서 upstream 소프트웨어명을 매핑해야 함 (예: `php5` → `PHP`)
