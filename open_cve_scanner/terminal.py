"""Plain-text scan report for interactive terminals."""
import shutil
import textwrap


def render(results):
    width = max(1, shutil.get_terminal_size().columns)
    lines = ["CVE Lens", "─" * min(width, 60)]
    if not results:
        lines.append("No packages to scan.")
    for package in results:
        lines.append(f"{package['name']}@{package['current_version'] or 'unresolved'}  [{package.get('ecosystem') or 'unknown'}]")
        lines.append(f"Status   {package['scan_status']}")
        sources = package.get("source_status", {})
        lines.append("Sources  " + (", ".join(f"{s} {sources[s]}" for s in sorted(sources)) or "unavailable"))
        for error in package.get("errors", []):
            lines.append(f"Error    {error}")
        findings = package.get("vulnerabilities", [])
        if package["scan_status"] != "failed":
            lines.append(f"Findings {len(findings)}")
        for finding in findings:
            identifier = next((finding[k] for k in ("canonical_id", "cve_id", "ghsa_id", "osv_id")
                               if finding.get(k)), "Unknown ID")
            lines.append(f"  {identifier}  CVSS {finding['cvss_score'] if finding.get('cvss_score') is not None else 'unknown'}")
            lines.append(f"  Affected {finding.get('affected_versions') or 'unknown'}")
            lines.append(f"  Fixed    {finding.get('fixed_version') or 'unknown'}")
            evidence = finding.get("sources") or [finding.get("source") or "unknown"]
            lines.append("  Source   " + ", ".join(evidence))
        for candidate, assessment in package.get("upgrade_recommendation", {}).get("candidate_assessments", {}).items():
            lines.append(f"Candidate {candidate}")
            for outcome, identifiers in assessment.items():
                if identifiers:
                    lines.append(f"  {outcome}: {', '.join(identifiers)}")
        lines.append("")
    return "\n".join(piece for line in lines for piece in (textwrap.wrap(line, width) or [""])).rstrip()
