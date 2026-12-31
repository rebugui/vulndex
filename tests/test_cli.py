import json
import sys

import pytest

from open_cve_scanner import cli


def test_scan_aliases_produce_equivalent_reports(monkeypatch, capsys):
    result = {"package": "example", "version": "1", "vulnerabilities": []}
    monkeypatch.setattr(cli.CVEScanner, "scan_package", lambda *args: result)
    reports = []
    for entrypoint, prefix in [
        (cli.main, ["vulndex", "scan"]),
        (cli.main, ["cvelens", "scan"]),
        (cli.legacy_main, ["cve-scanner"]),
    ]:
        monkeypatch.setattr(sys, "argv", prefix + ["example", "1", "-o", "json", "-q"])
        assert entrypoint() is None
        report = json.loads(capsys.readouterr().out)
        del report["report_metadata"]["generated_at"]
        reports.append(report)
    assert reports[0] == reports[1] == reports[2]



@pytest.mark.parametrize("arguments", [
    ["lodash", "1", "--file", "requirements.txt"],
    ["--file", "requirements.txt", "-s", "HIGH,HGIH"],
    ["--file", "requirements.txt", "--max-retries", "-1"],
])
def test_invalid_inputs_rejected_before_scan(arguments, monkeypatch):
    monkeypatch.setattr(cli, "CVEScanner", lambda **kwargs: pytest.fail("unexpected scan"))
    with pytest.raises(SystemExit) as exc:
        cli.run(arguments, "vulndex scan")
    assert exc.value.code == 2


@pytest.mark.parametrize("offline, expected", [
    (set(), "complete"), ({"OSV"}, "partial"), ({"GitHub", "OSV"}, "failed"),
])
def test_source_failures_and_cache(monkeypatch, offline, expected):
    scanner = cli.CVEScanner(quiet=True, max_retries=0)
    monkeypatch.setattr(scanner, "get_latest_version", lambda *args: None)

    def lookup(source):
        def query(*args):
            if source in offline:
                raise RuntimeError("offline")
            return []
        return query

    monkeypatch.setattr(scanner.osv_client, "query", lookup("OSV"))
    monkeypatch.setattr(scanner.github_client, "search_advisories", lookup("GitHub"))
    result = scanner.scan_package("lodash", "4.17.15", "npm")
    assert result["scan_status"] == expected
    assert result["total_cves"] == (None if expected == "failed" else 0)
    assert bool(scanner.cache) == (expected == "complete")
    offline.clear()
    assert scanner.scan_package("lodash", "4.17.15", "npm")["scan_status"] == "complete"


def test_batch_failure_recovers_and_file_scan_continues(tmp_path, monkeypatch):
    scanner = cli.CVEScanner(max_retries=0)
    monkeypatch.setattr(scanner, "_expand_package_name", lambda name: [name])
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"dependencies": {"lodash": "4.17.15", "axios": "1.6.0"}}))
    monkeypatch.setattr(scanner, "get_latest_version", lambda *args: None)
    monkeypatch.setattr(scanner.osv_client.session, "post", lambda *args, **kwargs: offline())
    calls = []

    def offline():
        from requests.exceptions import ConnectionError
        raise ConnectionError("test outage")

    def lookup(name, *args):
        calls.append(name)
        if name != "axios":
            return offline()
        return []

    monkeypatch.setattr(scanner.osv_client, "query", lookup)
    monkeypatch.setattr(scanner.github_client, "search_advisories", lookup)
    results = scanner.scan_file(str(manifest))
    assert {"lodash", "axios"} <= set(calls)
    assert {r["name"]: r["scan_status"] for r in results} == {"lodash": "failed", "axios": "complete"}


@pytest.mark.parametrize("width", [38, 80])
def test_terminal_report_shows_source_failure_and_evidence(monkeypatch, capsys, width):
    result = {
        "name": "lodash", "current_version": "4.17.15", "ecosystem": "npm",
        "scan_status": "partial", "source_status": {"OSV": "complete", "GitHub": "failed"},
        "vulnerabilities": [{"cve_id": "CVE-2021-23337", "sources": ["OSV"],
                             "affected_versions": "<4.17.21", "fixed_version": "4.17.21"}],
    }
    monkeypatch.setattr(cli.CVEScanner, "scan_package", lambda *args: result)
    monkeypatch.setenv("COLUMNS", str(width))
    with pytest.raises(SystemExit) as exc:
        cli.run(["lodash", "4.17.15", "-q", "-o", "terminal"], "vulndex scan")
    assert exc.value.code == 1
    screen = capsys.readouterr().out
    for detail in ["GitHub failed", "partial", "CVE-2021-23337", "<4.17.21", "OSV"]:
        assert detail in screen
    assert max(map(len, screen.splitlines())) <= width
    assert "\x1b" not in screen


def test_display_filter_preserves_policy_and_scores(monkeypatch, capsys):
    findings = [{"cve_id": "CVE-test", "cvss_score": 7.5},
                {"cvss_score": None, "affected_versions": "<2"}]
    def scan(self, name, version, ecosystem, severity=None):
        return {"name": name, "current_version": version, "vulnerabilities":
                self.filter_by_severity(findings, severity)}
    monkeypatch.setattr(cli.CVEScanner, "scan_package", scan)
    with pytest.raises(SystemExit) as exc:
        cli.run(["demo", "1", "-s", "CRITICAL", "--fail-on", "HIGH", "-o", "json"], "vulndex scan")
    assert exc.value.code == 2
    assert json.loads(capsys.readouterr().out)["packages"][0]["vulnerabilities"] == []
    assert findings[1]["cvss_score"] is None


def test_candidate_with_unknown_fix():
    scanner = cli.CVEScanner()
    rec = scanner._get_upgrade_recommendation([
        {"cve_id": "A", "fixed_version": "2", "affected_versions": "<2"},
        {"cve_id": "B"}], "1", "2")
    assert rec["minimum_safe_version"] is None
    assert rec["candidate_assessments"]["2"] == {"resolved": ["A"], "remaining": [], "unknown": ["B"]}


def test_manifest_uses_locked_version_and_unlocked_range_is_unassessed(tmp_path, monkeypatch):
    manifest = tmp_path / "package.json"
    manifest.write_text(json.dumps({"dependencies": {"lodash": "^4.17.15"}}))
    scanner = cli.CVEScanner()
    monkeypatch.setattr(scanner, "_prefetch_osv_for_dependencies", lambda *args: {})
    monkeypatch.setattr(scanner, "scan_package", lambda name, version, *args, **kw:
                        {"name": name, "current_version": version, "errors": []})
    unresolved, = scanner.scan_file(str(manifest))
    assert unresolved["current_version"] is None and unresolved["scan_status"] == "failed"
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "packages": {"node_modules/lodash": {"version": "4.17.21"}}}))
    locked, = scanner.scan_file(str(manifest))
    assert (locked["current_version"], locked["version_source"]) == ("4.17.21", "package-lock.json")


def test_docker_product_and_explicit_npm_take_distinct_paths(monkeypatch):
    scanner = cli.CVEScanner()
    monkeypatch.setattr(scanner, "scan_software", lambda *args: {"ecosystem": "software", "errors": []})
    monkeypatch.setattr(scanner, "fetch_cves", lambda *args, **kwargs: [])
    monkeypatch.setattr(scanner, "get_latest_version", lambda *args: None)
    assert scanner.scan_package("docker", "28.1.1")["ecosystem"] == "software"
    assert scanner.scan_package("docker", "1.0.0", "npm")["ecosystem"] == "npm"


def test_zero_and_absent_cvss_remain_distinct():
    from open_cve_scanner.terminal import render
    findings = [{"cve_id": "A", "cvss_score": 0.0, "affected_versions": "<2"},
                {"cve_id": "B", "cvss_score": None, "affected_versions": "<2"}]
    assert cli.CVEScanner().filter_by_severity(findings, ["MEDIUM"]) == []
    screen = render([{"name": "test", "current_version": "1", "scan_status": "complete",
                      "vulnerabilities": findings}])
    assert screen.startswith("VulnDex")
    assert "A  CVSS 0.0" in screen and "B  CVSS unknown" in screen


def test_candidate_assessment_respects_npm_ranges():
    findings = [{"cve_id": "A", "affected_versions": ">=1.0.0, <2.0.0", "fixed_version": "2.0.0"},
                {"cve_id": "B", "affected_versions": "<3.0.0", "fixed_version": "3.0.0"}]
    rec = cli.CVEScanner()._get_upgrade_recommendation(findings, "1.0.0", "3.0.0", "npm")
    assert rec["minimum_safe_version"] == "3.0.0"
    assert rec["candidate_assessments"]["2.0.0"]["remaining"] == ["B"]
