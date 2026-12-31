"""Markdown report."""

from datetime import datetime

from .text import exploitation, markdown_cell, one_line, severity_label, vulnerability_id

EMOJIS = {'CRITICAL': '🔴', 'HIGH': '🟠', 'MEDIUM': '🟡', 'LOW': '🟢', 'NONE': '⚪'}
MAX_ROWS = 20


def render(results: list[dict], now: datetime) -> str:
    totals = dict.fromkeys(EMOJIS, 0)
    for result in results:
        for severity, count in result.get('severity_summary', {}).items():
            totals[severity] = totals.get(severity, 0) + count
    undetermined = sum(len(r.get('undetermined') or []) for r in results)
    lines = [
        '# VulnDex 취약점 분석 리포트',
        '',
        f'- **분석 일시**: {now.strftime("%Y-%m-%d %H:%M:%S")}',
        f'- **분석 대상**: {len(results)}개 패키지',
        '',
        '---',
        '',
        '## 📊 요약 (Executive Summary)',
        '',
        '| 지표 | 값 |',
        '|------|-----|',
        f'| 분석 패키지 수 | {len(results)} |',
        f'| 발견된 총 CVE 수 | {sum((r.get("total_cves") or 0) for r in results)} |',
        *(f'| {EMOJIS[level]} {level} | {totals[level]} |' for level in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')),
        *([f'| 확인 필요 | {undetermined} |'] if undetermined else []),
        '',
        '---',
        '',
        '## 📦 패키지별 상세 분석',
        '',
    ]
    for result in results:
        lines += _package(result)
    return '\n'.join(lines)


def _package(result: dict) -> list[str]:
    if 'error' in result:
        return [f'### ❌ {markdown_cell(result["name"])}', '', f'**오류**: {one_line(result["error"])}', '']
    lines = [
        f'### {markdown_cell(result["name"])}',
        '',
        '| 항목 | 내용 |',
        '|------|------|',
        f'| 현재 버전 | `{markdown_cell(result["current_version"])}` |',
        f'| 최신 버전 | `{markdown_cell(result.get("latest_version", "N/A"))}` |',
        f'| 생태계 | {markdown_cell(result.get("ecosystem", "N/A"))} |',
    ]
    if result.get('scan_status') in {'partial', 'failed'}:
        lines.append(f'| 조회 상태 | {result["scan_status"]} |')
    if result.get('error_codes'):
        lines += [f'| 오류 | {markdown_cell(error)} |' for error in result.get('errors', [])]
    if result.get('scan_status') == 'failed':
        return [*lines, '| 발견 CVE 수 | 미평가 |', *([''] if result.get('error_codes') else [])]
    lines.append(f'| 발견 CVE 수 | {result["total_cves"]}건 |')
    if result.get('undetermined'):
        lines.append(f'| 확인 필요 | {len(result["undetermined"])}건 |')
    details = result.get('source_details') or {}
    if details:
        lines.append(
            '| 완료하지 않은 출처 | '
            + markdown_cell(
                ', '.join(
                    f'{source} {result["source_status"].get(source)} ({reason})' for source, reason in details.items()
                )
            )
            + ' |'
        )
    lines.append('')
    lines += _vulnerabilities(result.get('vulnerabilities', []))
    lines += _undetermined(result.get('undetermined') or [])
    lines += _upgrade(result.get('upgrade_recommendation', {}))
    return [*lines, '---', '']


def _vulnerabilities(vulnerabilities: list[dict]) -> list[str]:
    if not vulnerabilities:
        return []
    lines = [
        '#### 취약점 목록',
        '',
        '| CVE ID | 심각도 | CVSS | 영향 버전 | 수정 버전 | 설명 |',
        '|--------|--------|------|----------|----------|------|',
    ]
    for item in vulnerabilities[:MAX_ROWS]:
        score = item.get('cvss_score', 'N/A')
        score = f'{score:.1f}' if isinstance(score, (int, float)) else str(score)
        severity = severity_label(item)
        description = one_line(item.get('description') or '')
        description = description[:50] + ('...' if len(description) > 50 else '')
        cells = [
            vulnerability_id(item, 'N/A'),
            f'{EMOJIS.get(severity, "")} {severity}',
            score,
            item.get('affected_versions') or 'N/A',
            item.get('fixed_version') or 'N/A',
            description,
        ]
        lines.append('| ' + ' | '.join(markdown_cell(c) if i != 1 else c for i, c in enumerate(cells)) + ' |')
    if len(vulnerabilities) > MAX_ROWS:
        lines.append(f'| ... | ... | ... | ... | ... | (총 {len(vulnerabilities)}개 중 {MAX_ROWS}개만 표시) |')
    known = [(vulnerability_id(v, 'N/A'), exploitation(v)) for v in vulnerabilities[:MAX_ROWS] if exploitation(v)]
    if known:
        lines += ['', '**악용 정보**', '', *(f'- {markdown_cell(i)}: {markdown_cell(text)}' for i, text in known)]
    return [*lines, '']


def _undetermined(findings: list[dict]) -> list[str]:
    if not findings:
        return []
    lines = ['#### 확인 필요', '', '| ID | 이유 | 영향 버전 |', '|----|------|----------|']
    for item in findings[:MAX_ROWS]:
        cells = (item['canonical_id'], item.get('reason') or 'N/A', item.get('affected_versions') or 'N/A')
        lines.append('| ' + ' | '.join(markdown_cell(c) for c in cells) + ' |')
    if len(findings) > MAX_ROWS:
        lines.append(f'| ... | ... | (총 {len(findings)}개 중 {MAX_ROWS}개만 표시) |')
    return [*lines, '']


def _upgrade(upgrade: dict) -> list[str]:
    if not upgrade:
        return []
    urgency = upgrade.get('urgency', 'LOW')
    advice = ' - 즉시 업그레이드 권장' if urgency in ('CRITICAL', 'HIGH') else ''
    lines = ['#### 🔄 업그레이드 권고', '', f'- **긴급도**: {EMOJIS.get(urgency, "")} {urgency}{advice}']
    if upgrade.get('minimum_safe_version'):
        lines.append(f'- **최소 권장 버전**: `{one_line(upgrade["minimum_safe_version"])}`')
    if upgrade.get('latest_version'):
        lines.append(f'- **최신 버전**: `{one_line(upgrade["latest_version"])}`')
    return [*lines, '']
