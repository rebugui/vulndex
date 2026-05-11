# Related Open Source Benchmark and Hardening Plan

This note compares open-source vulnerability scanners that overlap with `open-cve-scanner` and turns the comparison into concrete implementation priorities.

## Projects Reviewed

| Project | Relevant strengths | Evidence | Implication for open-cve-scanner |
|---|---|---|---|
| Trivy | Broad target coverage plus vulnerabilities, SBOM, misconfiguration, secrets, and licenses | Trivy lists container images, filesystems, Git repositories, VM images, and Kubernetes as targets, and vulnerabilities/SBOM/secrets/licenses as scanners. It also supports SARIF output for CI/code-scanning workflows. | Add CI-friendly output and policy gates first; consider SBOM/container targets later. |
| Grype | SBOM-first workflow and broad scan target auto-detection | Grype supports images, directories, files, archives, SBOMs, and PURL/CPE package scan targets; SBOM inputs include Syft JSON, SPDX, and CycloneDX. | Add SBOM input support after dependency-file coverage stabilizes. |
| OSV-Scanner | OSV-native exact dependency matching and SARIF modeled around vulnerability aliases | OSV-Scanner outputs SARIF 2.1.0; it groups vulnerabilities by aliases as rules and reports each vulnerable package as a result. | Use canonical CVE/GHSA/OSV alias IDs and add SARIF output. |
| OWASP Dependency-Check | False-positive suppression and policy-oriented CI usage | Dependency-Check documents suppression of individual CVEs, CPEs, file paths, CVSS thresholds, and expiring suppressions. | Add a simple ignore file now and evolve toward richer suppression rules. |

## Prioritized Gaps

1. **CI/code-scanning output**: Add `--output sarif` so GitHub code scanning and other SARIF consumers can ingest scanner results.
2. **Policy gate**: Add `--fail-on` so CI can fail builds on `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` findings.
3. **False-positive suppression**: Add `--ignore-file` with simple line-based global or package-scoped vulnerability IDs.
4. **SBOM input**: Add CycloneDX/SPDX parsing in a later phase, following Grype's SBOM-first pattern.
5. **Richer suppression**: Expand ignore rules with expiration dates, package URL/file selectors, and CVSS thresholds.

## Implemented in this phase

- `--output sarif` generates SARIF 2.1.0 with one rule per canonical vulnerability and one result per affected package.
- `--fail-on <severity>` exits non-zero when unsuppressed vulnerabilities meet or exceed the selected severity.
- `--ignore-file <path>` supports comment-friendly suppression lines:
  - `CVE-2024-0001`
  - `GHSA-abcd-efgh-ijkl`
  - `lodash:CVE-2024-0001`

## Sources

- Trivy repository and feature overview: https://github.com/aquasecurity/trivy
- Trivy reporting/SARIF documentation: https://trivy.dev/docs/v0.59/configuration/reporting/
- Grype supported scan targets and SBOM input documentation: https://oss.anchore.com/docs/guides/vulnerability/scan-targets/
- OSV-Scanner output/SARIF documentation: https://google.github.io/osv-scanner/output/
- OWASP Dependency-Check suppression documentation: https://dependency-check.github.io/DependencyCheck/general/suppression.html
