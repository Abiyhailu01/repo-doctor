"""
LifecycleAI — Finding classifier.

Maps each Finding to a fix workflow class that determines which agentic
remediation strategy to apply.

Fix workflow classes:
  SECRET_ROTATION   — remove secret, rotate credential, add vault reference
  DEP_UPGRADE       — bump dependency version in manifest
  IaC_HARDENING     — apply Terraform/CF misconfiguration fix
  EOL_MIGRATION     — upgrade runtime or EOL package
  SAST_FIX          — code-level security fix (injection, XSS, etc.)
"""

from __future__ import annotations

from enum import Enum

from repo_doctor.models import Finding, FindingClass, ScannerKind


class FixWorkflow(str, Enum):
    SECRET_ROTATION  = "SECRET_ROTATION"
    DEP_UPGRADE      = "DEP_UPGRADE"
    IAC_HARDENING    = "IAC_HARDENING"
    EOL_MIGRATION    = "EOL_MIGRATION"
    SAST_FIX         = "SAST_FIX"
    MANUAL_REVIEW    = "MANUAL_REVIEW"   # cannot be auto-remediated


_CLASS_TO_WORKFLOW: dict[FindingClass, FixWorkflow] = {
    FindingClass.SIC: FixWorkflow.SECRET_ROTATION,
    FindingClass.WIZ: FixWorkflow.IAC_HARDENING,
    FindingClass.EOL: FixWorkflow.EOL_MIGRATION,
    FindingClass.V1:  FixWorkflow.DEP_UPGRADE,
    FindingClass.V2:  FixWorkflow.DEP_UPGRADE,
    FindingClass.W1:  FixWorkflow.DEP_UPGRADE,
    FindingClass.W2:  FixWorkflow.DEP_UPGRADE,
}

_SAST_RULE_PREFIXES = {"CWE-", "SNYK-CC-", "javascript/"}


def classify_finding(finding: Finding) -> FixWorkflow:
    """Return the most specific FixWorkflow for this finding."""
    # SAST findings (code-level) override the dep-upgrade default
    if finding.scanner == ScannerKind.SNYK and finding.rule_id:
        if any(finding.rule_id.startswith(p) for p in _SAST_RULE_PREFIXES):
            return FixWorkflow.SAST_FIX

    return _CLASS_TO_WORKFLOW.get(finding.finding_class, FixWorkflow.MANUAL_REVIEW)


def group_by_workflow(findings: list[Finding]) -> dict[FixWorkflow, list[Finding]]:
    """Group findings by their fix workflow for batched agentic processing."""
    groups: dict[FixWorkflow, list[Finding]] = {w: [] for w in FixWorkflow}
    for f in findings:
        groups[classify_finding(f)].append(f)
    return {w: fs for w, fs in groups.items() if fs}
