"""
Terraform / IaC vulnerability scanner.

Primary engine : checkov  (pip-installable, multi-framework IaC scanner)
Fallback        : tfsec   (if checkov not available)

Scans .tf files, CloudFormation, Kubernetes manifests, ARM templates, etc.

Finding class : Wiz  (infrastructure misconfiguration)
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

from repo_doctor.models import Finding, FindingClass, ScannerKind, ScannerResult, Severity

_CHECKOV_SEV_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "HIGH":     Severity.HIGH,
    "MEDIUM":   Severity.MEDIUM,
    "LOW":      Severity.LOW,
    "INFO":     Severity.INFO,
}


def _has_iac_files(repo_path: Path) -> bool:
    """True when the repo contains at least one IaC file."""
    patterns = ["**/*.tf", "**/*.yaml", "**/*.yml", "**/*.json", "**/*.template"]
    for pat in patterns:
        if next(repo_path.glob(pat), None):
            return True
    return False


# ---------------------------------------------------------------------------
# checkov
# ---------------------------------------------------------------------------

def _run_checkov(repo_path: Path) -> list[Finding] | None:
    try:
        proc = subprocess.run(
            [
                sys.executable, "-m", "checkov.main",
                "--directory", str(repo_path),
                "--output", "json",
                "--compact",
                "--quiet",
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
        raw = proc.stdout.strip()
        if not raw:
            return None
        data = json.loads(raw)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception):
        return None

    findings: list[Finding] = []

    # checkov returns either a list (multi-framework) or a dict (single)
    result_blocks = data if isinstance(data, list) else [data]

    for block in result_blocks:
        for check in block.get("results", {}).get("failed_checks", []):
            raw_sev = check.get("severity") or "MEDIUM"
            sev = _CHECKOV_SEV_MAP.get(raw_sev.upper(), Severity.MEDIUM)
            file_path = check.get("repo_file_path") or check.get("file_path", "")
            line_range = check.get("file_line_range", [None, None])
            line = line_range[0] if line_range else None

            findings.append(
                Finding(
                    scanner=ScannerKind.TERRAFORM,
                    severity=sev,
                    finding_class=FindingClass.WIZ,
                    title=check.get("check_id", "") + " — " + check.get("check_type", ""),
                    description=(
                        f"{check.get('check_id')}: {check.get('check_type')} "
                        f"failed on resource '{check.get('resource', '')}'"
                    ),
                    file_path=file_path,
                    line=line,
                    rule_id=check.get("check_id"),
                    remediation=check.get("guideline") or "Review checkov rule for remediation steps.",
                    metadata={
                        "resource":    check.get("resource"),
                        "check_type":  check.get("check_type"),
                        "framework":   block.get("check_type"),
                    },
                )
            )
    return findings


# ---------------------------------------------------------------------------
# tfsec (fallback for Terraform-only)
# ---------------------------------------------------------------------------

def _run_tfsec(repo_path: Path) -> list[Finding] | None:
    if not shutil.which("tfsec"):
        return None
    try:
        proc = subprocess.run(
            ["tfsec", str(repo_path), "--format", "json", "--no-colour"],
            capture_output=True,
            text=True,
            timeout=120,
        )
        raw = proc.stdout.strip()
        if not raw:
            return None
        data = json.loads(raw)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, Exception):
        return None

    findings: list[Finding] = []
    sev_map = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH,
               "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}

    for result in data.get("results", []):
        sev = sev_map.get(result.get("severity", "MEDIUM").upper(), Severity.MEDIUM)
        loc = result.get("location", {})
        findings.append(
            Finding(
                scanner=ScannerKind.TERRAFORM,
                severity=sev,
                finding_class=FindingClass.WIZ,
                title=result.get("rule_id", "") + " — " + result.get("rule_summary", ""),
                description=result.get("description", ""),
                file_path=loc.get("filename"),
                line=loc.get("start_line"),
                rule_id=result.get("rule_id"),
                remediation=result.get("resolution") or result.get("links", [""])[0],
            )
        )
    return findings


def scan(repo_path: Path) -> ScannerResult:
    if not _has_iac_files(repo_path):
        return ScannerResult(
            scanner=ScannerKind.TERRAFORM,
            skipped=True,
            skip_reason="No IaC files (.tf / CloudFormation / K8s) found in repository.",
        )

    findings = _run_checkov(repo_path)
    if findings is None:
        findings = _run_tfsec(repo_path)
    if findings is None:
        return ScannerResult(
            scanner=ScannerKind.TERRAFORM,
            skipped=True,
            skip_reason=(
                "Neither checkov nor tfsec is available. "
                "Install via: pip install checkov  OR  brew install tfsec"
            ),
        )

    return ScannerResult(scanner=ScannerKind.TERRAFORM, findings=findings)
