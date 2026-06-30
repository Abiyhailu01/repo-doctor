"""Unit tests for data models and the classify() function."""

from __future__ import annotations

import pytest

from repo_doctor.models import (
    Finding,
    FindingClass,
    ScannerKind,
    Severity,
    VulnerabilityReport,
    classify,
)


def make_finding(scanner=ScannerKind.SNYK, severity=Severity.CRITICAL) -> Finding:
    return Finding(
        scanner=scanner,
        severity=severity,
        finding_class=classify(scanner, severity),
        title="Test Finding",
        description="desc",
    )


# ── classify ──────────────────────────────────────────────────────────────────

def test_classify_secrets_always_sic():
    for sev in Severity:
        assert classify(ScannerKind.SECRETS, sev) == FindingClass.SIC


def test_classify_terraform_always_wiz():
    for sev in Severity:
        assert classify(ScannerKind.TERRAFORM, sev) == FindingClass.WIZ


def test_classify_snyk_critical_is_v1():
    assert classify(ScannerKind.SNYK, Severity.CRITICAL) == FindingClass.V1


def test_classify_snyk_high_is_v2():
    assert classify(ScannerKind.SNYK, Severity.HIGH) == FindingClass.V2


def test_classify_lifecycle_info_is_eol():
    assert classify(ScannerKind.LIFECYCLE, Severity.INFO) == FindingClass.EOL


# ── VulnerabilityReport ───────────────────────────────────────────────────────

def make_report(*findings) -> VulnerabilityReport:
    from repo_doctor.models import ScannerResult
    r = VulnerabilityReport(
        repo_path=".", repo_name="test", branch="main", commit="abc1234"
    )
    result = ScannerResult(scanner=ScannerKind.SNYK, findings=list(findings))
    r.results = [result]
    return r


def test_report_passed_when_no_critical_or_high():
    f = make_finding(ScannerKind.SNYK, Severity.MEDIUM)
    report = make_report(f)
    assert report.passed()


def test_report_fails_when_critical():
    f = make_finding(ScannerKind.SNYK, Severity.CRITICAL)
    report = make_report(f)
    assert not report.passed()


def test_report_all_findings_sorted_by_severity():
    findings = [
        make_finding(ScannerKind.SNYK, Severity.LOW),
        make_finding(ScannerKind.SNYK, Severity.CRITICAL),
        make_finding(ScannerKind.SNYK, Severity.HIGH),
    ]
    report = make_report(*findings)
    sorted_sevs = [f.severity for f in report.all_findings]
    assert sorted_sevs == [Severity.CRITICAL, Severity.HIGH, Severity.LOW]


def test_class_counts_correct():
    report = make_report(
        make_finding(ScannerKind.SNYK, Severity.CRITICAL),
        make_finding(ScannerKind.SNYK, Severity.HIGH),
    )
    counts = report.class_counts()
    assert counts["V1"] == 1
    assert counts["V2"] == 1
