"""Unit tests for the LifecycleAI finding classifier."""

from __future__ import annotations

from repo_doctor.lifecycle_ai.classifier import FixWorkflow, classify_finding, group_by_workflow
from repo_doctor.models import Finding, FindingClass, ScannerKind, Severity, classify


def make(scanner: ScannerKind, sev: Severity, rule_id: str = "") -> Finding:
    return Finding(
        scanner=scanner,
        severity=sev,
        finding_class=classify(scanner, sev),
        title="t",
        description="d",
        rule_id=rule_id or None,
    )


def test_sic_finding_maps_to_secret_rotation():
    f = make(ScannerKind.SECRETS, Severity.CRITICAL)
    assert classify_finding(f) == FixWorkflow.SECRET_ROTATION


def test_terraform_finding_maps_to_iac_hardening():
    f = make(ScannerKind.TERRAFORM, Severity.HIGH)
    assert classify_finding(f) == FixWorkflow.IAC_HARDENING


def test_lifecycle_finding_maps_to_eol_migration():
    f = make(ScannerKind.LIFECYCLE, Severity.INFO)
    assert classify_finding(f) == FixWorkflow.EOL_MIGRATION


def test_snyk_cve_maps_to_dep_upgrade():
    f = make(ScannerKind.SNYK, Severity.CRITICAL)
    assert classify_finding(f) == FixWorkflow.DEP_UPGRADE


def test_snyk_sast_rule_maps_to_sast_fix():
    f = make(ScannerKind.SNYK, Severity.HIGH, rule_id="CWE-89")
    assert classify_finding(f) == FixWorkflow.SAST_FIX


def test_group_by_workflow_groups_correctly():
    findings = [
        make(ScannerKind.SECRETS,   Severity.CRITICAL),
        make(ScannerKind.TERRAFORM, Severity.HIGH),
        make(ScannerKind.SNYK,      Severity.CRITICAL),
    ]
    groups = group_by_workflow(findings)
    assert len(groups[FixWorkflow.SECRET_ROTATION]) == 1
    assert len(groups[FixWorkflow.IAC_HARDENING])   == 1
    assert len(groups[FixWorkflow.DEP_UPGRADE])     == 1


def test_group_by_workflow_excludes_empty():
    groups = group_by_workflow([make(ScannerKind.SECRETS, Severity.HIGH)])
    assert FixWorkflow.DEP_UPGRADE not in groups
