"""
Canonical data models for the vulnerability report.

Finding buckets match the diagram:
  W1  — Warning level 1  (High-priority warnings: outdated deps w/ CVE)
  W2  — Warning level 2  (Medium warnings: deps approaching EOL / N-1 drift)
  V1  — Vulnerability 1  (Critical CVE / CVSS ≥ 9)
  V2  — Vulnerability 2  (High CVE / CVSS 7-8.9)
  SiC — Secret in Code   (Any hardcoded credential / token)
  Wiz — IaC / Terraform  (Infrastructure misconfiguration — checkov proxy)
  EOL — End-of-life      (Runtimes / packages past supported lifecycle)
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, computed_field


# ── Finding category (maps to columns in the vulnerability report) ──────────

class FindingClass(str, Enum):
    W1  = "W1"    # Warning — high
    W2  = "W2"    # Warning — medium
    V1  = "V1"    # Vulnerability — critical
    V2  = "V2"    # Vulnerability — high
    SIC = "SiC"   # Secret in code
    WIZ = "Wiz"   # IaC / Terraform misconfig
    EOL = "EOL"   # End-of-life


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH     = "HIGH"
    MEDIUM   = "MEDIUM"
    LOW      = "LOW"
    INFO     = "INFO"


class ScannerKind(str, Enum):
    SECRETS   = "secrets"
    SNYK      = "snyk"
    TERRAFORM = "terraform"
    LIFECYCLE = "lifecycle"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH:     1,
    Severity.MEDIUM:   2,
    Severity.LOW:      3,
    Severity.INFO:     4,
}

SEVERITY_COLOR: dict[Severity, str] = {
    Severity.CRITICAL: "bright_red",
    Severity.HIGH:     "red",
    Severity.MEDIUM:   "yellow",
    Severity.LOW:      "cyan",
    Severity.INFO:     "dim",
}

CLASS_COLOR: dict[FindingClass, str] = {
    FindingClass.V1:  "bright_red",
    FindingClass.V2:  "red",
    FindingClass.W1:  "orange3",
    FindingClass.W2:  "yellow",
    FindingClass.SIC: "magenta",
    FindingClass.WIZ: "blue",
    FindingClass.EOL: "dim",
}

# Maps a scanner + severity → canonical FindingClass
def classify(scanner: ScannerKind, severity: Severity) -> FindingClass:
    if scanner == ScannerKind.SECRETS:
        return FindingClass.SIC
    if scanner == ScannerKind.TERRAFORM:
        return FindingClass.WIZ
    if scanner == ScannerKind.LIFECYCLE:
        return FindingClass.EOL if severity in (Severity.LOW, Severity.INFO) else FindingClass.W2
    # SNYK findings → V1/V2/W1/W2
    if severity == Severity.CRITICAL:
        return FindingClass.V1
    if severity == Severity.HIGH:
        return FindingClass.V2
    if severity == Severity.MEDIUM:
        return FindingClass.W1
    return FindingClass.W2


# ── Core finding ─────────────────────────────────────────────────────────────

class Finding(BaseModel):
    scanner:      ScannerKind
    severity:     Severity
    finding_class: FindingClass
    title:        str
    description:  str
    file_path:    str | None = None
    line:         int  | None = None
    rule_id:      str  | None = None
    remediation:  str  | None = None
    cvss:         float | None = None
    cve:          str  | None = None
    package:      str  | None = None
    package_version: str | None = None
    fixed_version:   str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    # AI-generated remediation plan (populated by LifecycleAI)
    ai_fix_plan:  str  | None = None
    ai_fix_diff:  str  | None = None

    def rank(self) -> int:
        return SEVERITY_RANK[self.severity]


# ── Per-scanner result ────────────────────────────────────────────────────────

class ScannerResult(BaseModel):
    scanner:     ScannerKind
    findings:    list[Finding] = Field(default_factory=list)
    error:       str | None = None
    skipped:     bool = False
    skip_reason: str | None = None

    @property
    def count(self) -> int:
        return len(self.findings)

    def by_class(self, fc: FindingClass) -> list[Finding]:
        return [f for f in self.findings if f.finding_class == fc]

    def by_severity(self, sev: Severity) -> list[Finding]:
        return [f for f in self.findings if f.severity == sev]


# ── Canonical vulnerability report (one per repo per scan) ───────────────────

class VulnerabilityReport(BaseModel):
    repo_path:  str
    repo_name:  str
    branch:     str
    commit:     str
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    results:    list[ScannerResult] = Field(default_factory=list)

    # Remediation tracking
    pr_url:       str | None = None
    pr_number:    int | None = None
    verified:     bool = False
    verified_at:  datetime | None = None

    @property
    def all_findings(self) -> list[Finding]:
        findings = [f for r in self.results for f in r.findings]
        return sorted(findings, key=lambda f: f.rank())

    @computed_field
    @property
    def class_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {fc.value: 0 for fc in FindingClass}
        for f in self.all_findings:
            counts[f.finding_class.value] += 1
        return counts

    @computed_field
    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity}
        for f in self.all_findings:
            counts[f.severity.value] += 1
        return counts

    def by_class(self, fc: FindingClass) -> list[Finding]:
        return [f for f in self.all_findings if f.finding_class == fc]

    @property
    def total(self) -> int:
        return len(self.all_findings)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == Severity.CRITICAL)

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.all_findings if f.severity == Severity.HIGH)

    def passed(self) -> bool:
        """True when no CRITICAL or HIGH findings remain."""
        return self.critical_count == 0 and self.high_count == 0

    def scanner_result(self, kind: ScannerKind) -> ScannerResult | None:
        return next((r for r in self.results if r.scanner == kind), None)
