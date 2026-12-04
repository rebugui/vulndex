"""Tests for ReportGenerator."""

import json
import pytest
from scripts.utils.report_generator import ReportGenerator


class TestSeverityLabel:

    def setup_method(self):
        self.gen = ReportGenerator()

    def test_critical(self):
        assert self.gen._get_severity_label(9.8) == 'CRITICAL'

    def test_high(self):
        assert self.gen._get_severity_label(7.5) == 'HIGH'

    def test_medium(self):
        assert self.gen._get_severity_label(5.0) == 'MEDIUM'

    def test_low(self):
        assert self.gen._get_severity_label(1.5) == 'LOW'

    def test_none(self):
        assert self.gen._get_severity_label(0) == 'NONE'

    def test_boundary_critical(self):
        assert self.gen._get_severity_label(9.0) == 'CRITICAL'

    def test_boundary_high(self):
        assert self.gen._get_severity_label(7.0) == 'HIGH'

    def test_boundary_medium(self):
        assert self.gen._get_severity_label(4.0) == 'MEDIUM'


class TestMarkdownReport:

    def setup_method(self):
        self.gen = ReportGenerator()

    def test_generates_markdown(self, sample_scan_results):
        report = self.gen.generate_markdown(sample_scan_results)
        assert '# CVE Scanner' in report
        assert 'lodash' in report
        assert '4.17.15' in report
        assert '4.17.21' in report
        assert 'CVE-2021-23369' in report
        assert 'CVE-2020-28500' in report
        assert 'HIGH' in report
        assert 'MEDIUM' in report

    def test_empty_results(self):
        report = self.gen.generate_markdown([])
        assert '# CVE Scanner' in report
        assert '0' in report

    def test_error_result(self):
        results = [{'name': 'bad-pkg', 'error': 'Package not found'}]
        report = self.gen.generate_markdown(results)
        assert 'bad-pkg' in report
        assert 'Package not found' in report


class TestJsonReport:

    def setup_method(self):
        self.gen = ReportGenerator()

    def test_generates_valid_json(self, sample_scan_results):
        report = self.gen.generate_json(sample_scan_results)
        data = json.loads(report)
        assert 'report_metadata' in data
        assert 'packages' in data
        assert data['report_metadata']['tool'] == 'cve-scanner'
        assert len(data['packages']) == 1

    def test_empty_results(self):
        report = self.gen.generate_json([])
        data = json.loads(report)
        assert data['packages'] == []


class TestCsvReport:

    def setup_method(self):
        self.gen = ReportGenerator()

    def test_generates_csv_string(self, sample_scan_results):
        csv_str = self.gen.generate_csv_string(sample_scan_results)
        lines = csv_str.strip().split('\n')
        # Header + 2 CVE rows
        assert len(lines) == 3
        assert 'Package Name' in lines[0]
        assert 'CVE-2021-23369' in lines[1]

    def test_csv_empty(self):
        csv_str = self.gen.generate_csv_string([])
        lines = csv_str.strip().split('\n')
        # Header only
        assert len(lines) == 1


class TestSarifReport:

    def setup_method(self):
        self.gen = ReportGenerator()

    def test_generates_sarif(self, sample_scan_results):
        sample_scan_results[0]['dependency_file'] = 'package.json'
        sarif_str = self.gen.generate_sarif(sample_scan_results)
        data = json.loads(sarif_str)

        assert data['version'] == '2.1.0'
        run = data['runs'][0]
        assert run['tool']['driver']['name'] == 'open-cve-scanner'
        assert len(run['tool']['driver']['rules']) == 2
        assert len(run['results']) == 2
        assert run['results'][0]['locations'][0]['physicalLocation']['artifactLocation']['uri'] == 'package.json'
        assert run['results'][0]['ruleId'] == 'CVE-2021-23369'
