"""
Snyk SAST + SCA scanner wrapper.

Calls `snyk test --json` (SCA — dependency vulnerabilities) and
`snyk code test --json` (SAST — code-level issues).

Requires SNYK_TOKEN in environment and `snyk` CLI on PATH.
Gracefully degrades (skipped result) when Snyk is not available.

Finding classes : V1 (critical), V2 (high), W1 (medium), W2 (low)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

from repo_doctor.models import Finding, FindingClass, ScannerKind, ScannerResult, Severity, classify

_SEVERITY_MAP: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high":     Severity.HIGH,
    "medium":   Severity.MEDIUM,
    "low":      Severity.LOW,
}


def _snyk_available() -> bool:
    return shutil.which("snyk") is not None


def _token() -> str | None:
    return os.getenv("SNYK_TOKEN")


def _run_sca(repo_path: Path) -> list[Finding]:
    """Dependency vulnerability scan (snyk test)."""
    try:
        proc = subprocess.run(
            ["snyk", "test", "--json", "--all-projects"],
            capture_output=True,
            text=True,
            cwd=repo_path,
            timeout=300,
            env={**os.environ, "SNYK_TOKEN": _token() or ""},
        )
        raw = proc.stdout.strip()
        if not raw:
            return []

        # snyk test returns exit code 1 when vulnerabilities found — still valid JSON
        data = json.loads(raw)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return []

    findings: list[Finding] = []
    vulns = data.get("vulnerabilities", [])

    for v in vulns:
        raw_sev = v.get("severity", "medium").lower()
        sev = _SEVERITY_MAP.get(raw_sev, Severity.MEDIUM)
        fc = classify(ScannerKind.SNYK, sev)

        pkg = v.get("packageName", "")
        pkg_ver = v.get("version", "")
        fixed = ", ".join(v.get("fixedIn", [])) or None
        cve_ids = v.get("identifiers", {}).get("CVE", [])

        findings.append(
            Finding(
                scanner=ScannerKind.SNYK,
                severity=sev,
                finding_class=fc,
                title=v.get("title", "Dependency Vulnerability"),
                description=v.get("description", "") or f"Vulnerability in {pkg}@{pkg_ver}",
                rule_id=v.get("id", ""),
                package=pkg,
                package_version=pkg_ver,
                fixed_version=fixed,
                cvss=v.get("cvssScore"),
                cve=cve_ids[0] if cve_ids else None,
                remediation=(
                    f"Upgrade {pkg} to {fixed}."
                    if fixed
                    else f"Check Snyk advisory for {pkg}@{pkg_ver}."
                ),
                metadata={
                    "from": v.get("from", []),
                    "isPatchable": v.get("isPatchable", False),
                    "isUpgradable": v.get("isUpgradable", False),
                },
            )
        )
    return findings


def _run_sast(repo_path: Path) -> list[Finding]:
    """Static code analysis (snyk code test)."""
    try:
        proc = subprocess.run(
            ["snyk", "code", "test", "--json"],
            capture_output=True,
            text=True,
            cwd=repo_path,
            timeout=300,
            env={**os.environ, "SNYK_TOKEN": _token() or ""},
        )
        raw = proc.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
    except (subprocess.TimeoutExpired, json.JSONDecodeError, FileNotFoundError):
        return []

    findings: list[Finding] = []
    for run in data.get("runs", []):
        results = run.get("results", [])
        rules = {r["id"]: r for r in run.get("tool", {}).get("driver", {}).get("rules", [])}

        for result in results:
            rule_id = result.get("ruleId", "")
            rule = rules.get(rule_id, {})
            raw_sev = (
                result.get("properties", {}).get("priorityScore", 0)
            )
            # Map priority score 0-999 → severity
            if raw_sev >= 800:
                sev = Severity.CRITICAL
            elif raw_sev >= 600:
                sev = Severity.HIGH
            elif raw_sev >= 400:
                sev = Severity.MEDIUM
            else:
                sev = Severity.LOW

            fc = classify(ScannerKind.SNYK, sev)
            locs = result.get("locations", [])
            file_path = line = None
            if locs:
                region = locs[0].get("physicalLocation", {})
                file_path = region.get("artifactLocation", {}).get("uri")
                line = region.get("region", {}).get("startLine")

            findings.append(
                Finding(
                    scanner=ScannerKind.SNYK,
                    severity=sev,
                    finding_class=fc,
                    title=rule.get("name") or rule_id,
                    description=result.get("message", {}).get("text", ""),
                    file_path=file_path,
                    line=line,
                    rule_id=rule_id,
                    remediation=(
                        rule.get("help", {}).get("text")
                        or "Refer to Snyk Code advisory for remediation guidance."
                    ),
                )
            )
    return findings


def scan(repo_path: Path) -> ScannerResult:
    if not _snyk_available():
        return ScannerResult(
            scanner=ScannerKind.SNYK,
            skipped=True,
            skip_reason=(
                "'snyk' CLI not found on PATH. "
                "Install via: npm install -g snyk && snyk auth"
            ),
        )
    if not _token():
        return ScannerResult(
            scanner=ScannerKind.SNYK,
            skipped=True,
            skip_reason="SNYK_TOKEN not set in environment.",
        )

    findings = _run_sca(repo_path) + _run_sast(repo_path)
    return ScannerResult(scanner=ScannerKind.SNYK, findings=findings)
