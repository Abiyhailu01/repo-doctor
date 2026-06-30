"""
Secret-in-Code (SIC) scanner.

Primary engine : detect-secrets  (offline, pip-installable)
Augmented with : hand-crafted regex for enterprise credential types that
                 detect-secrets does not cover out of the box.

Finding class  : SiC
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

from repo_doctor.models import Finding, FindingClass, ScannerKind, ScannerResult, Severity, classify

# ---------------------------------------------------------------------------
# Extra patterns not covered by detect-secrets
# ---------------------------------------------------------------------------
_PATTERNS: list[tuple[str, re.Pattern[str], Severity, str]] = [
    (
        "AWS Access Key ID",
        re.compile(r"(?<![A-Z0-9])(AKIA|ABIA|ACCA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
        Severity.CRITICAL,
        "SIC-AWS-KEY",
    ),
    (
        "GitHub Personal Access Token",
        re.compile(r"ghp_[0-9a-zA-Z]{36}"),
        Severity.CRITICAL,
        "SIC-GHP-TOKEN",
    ),
    (
        "GitHub App/OAuth Token",
        re.compile(r"gh[so]_[0-9a-zA-Z]{36}"),
        Severity.CRITICAL,
        "SIC-GH-TOKEN",
    ),
    (
        "Azure Storage Connection String",
        re.compile(
            r"DefaultEndpointsProtocol=https;AccountName=[^;]+;"
            r"AccountKey=[A-Za-z0-9+/=]{88}"
        ),
        Severity.CRITICAL,
        "SIC-AZURE-STORAGE",
    ),
    (
        "GCP Service Account JSON",
        re.compile(r'"type":\s*"service_account"'),
        Severity.CRITICAL,
        "SIC-GCP-SA",
    ),
    (
        "JWT Bearer Token",
        re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
        Severity.HIGH,
        "SIC-JWT",
    ),
    (
        "Slack Bot/App Token",
        re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}"),
        Severity.HIGH,
        "SIC-SLACK",
    ),
    (
        "Stripe Live Secret Key",
        re.compile(r"sk_live_[0-9a-zA-Z]{24,}"),
        Severity.CRITICAL,
        "SIC-STRIPE",
    ),
    (
        "SendGrid API Key",
        re.compile(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"),
        Severity.HIGH,
        "SIC-SENDGRID",
    ),
    (
        "Hardcoded Password Assignment",
        re.compile(r'(?i)(password|passwd|pwd)\s*=\s*["\'][^"\']{8,}["\']'),
        Severity.HIGH,
        "SIC-HARDCODED-PW",
    ),
    (
        "Private Key (RSA/EC/OpenSSH)",
        re.compile(r"-----BEGIN (RSA|EC|OPENSSH) PRIVATE KEY-----"),
        Severity.CRITICAL,
        "SIC-PRIVATE-KEY",
    ),
    (
        "Database Connection String",
        re.compile(r"(?i)(postgresql|mysql|mongodb)://[^:]+:[^@]+@"),
        Severity.CRITICAL,
        "SIC-DB-CONN",
    ),
]

_SKIP_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot",
    ".mp4", ".zip", ".tar", ".gz", ".pdf",
    ".pyc", ".lock", ".sum",
}

_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv",
    "dist", "build", ".mypy_cache", ".pytest_cache", ".ruff_cache",
}

_SAFE_MARKERS = {"EXAMPLE", "PLACEHOLDER", "YOUR_", "XXXX", "fake", "test", "dummy", "sample"}


def _should_skip(path: Path) -> bool:
    if path.suffix in _SKIP_EXTENSIONS:
        return True
    return any(part in _SKIP_DIRS for part in path.parts)


def _is_safe_match(value: str) -> bool:
    return any(m.lower() in value.lower() for m in _SAFE_MARKERS)


# ---------------------------------------------------------------------------
# detect-secrets pass
# ---------------------------------------------------------------------------

def _run_detect_secrets(repo_path: Path) -> list[Finding]:
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "detect_secrets", "scan", str(repo_path)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        raw = proc.stdout.strip()
        if not raw:
            return []

        data = json.loads(raw)
        findings: list[Finding] = []

        for file_path, secrets in data.get("results", {}).items():
            for secret in secrets:
                stype = secret.get("type", "Unknown Secret")
                line_no = secret.get("line_number")
                sev = (
                    Severity.CRITICAL
                    if any(k in stype.lower() for k in ("key", "token", "credential"))
                    else Severity.HIGH
                )
                findings.append(
                    Finding(
                        scanner=ScannerKind.SECRETS,
                        severity=sev,
                        finding_class=FindingClass.SIC,
                        title=stype,
                        description=f"detect-secrets flagged '{stype}' in {file_path}:{line_no}",
                        file_path=file_path,
                        line=line_no,
                        rule_id=f"DS-{stype.upper().replace(' ', '_')}",
                        remediation=(
                            "Remove the secret from source code. "
                            "Rotate the credential immediately. "
                            "Store secrets in AWS Secrets Manager, HashiCorp Vault, or Azure Key Vault."
                        ),
                        metadata={"is_verified": secret.get("is_verified", False)},
                    )
                )
        return findings
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Regex pattern pass
# ---------------------------------------------------------------------------

def _run_patterns(repo_path: Path) -> list[Finding]:
    findings: list[Finding] = []

    for path in repo_path.rglob("*"):
        if not path.is_file() or _should_skip(path):
            continue
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue

        for name, pattern, severity, rule_id in _PATTERNS:
            for match in pattern.finditer(text):
                matched = match.group()
                if _is_safe_match(matched):
                    continue
                line_no = text[: match.start()].count("\n") + 1
                relative = str(path.relative_to(repo_path))
                findings.append(
                    Finding(
                        scanner=ScannerKind.SECRETS,
                        severity=severity,
                        finding_class=FindingClass.SIC,
                        title=name,
                        description=f"Pattern '{name}' matched at {relative}:{line_no}",
                        file_path=relative,
                        line=line_no,
                        rule_id=rule_id,
                        remediation=(
                            "Remove the secret. Rotate the credential. "
                            "Use environment variables or a secrets manager."
                        ),
                        metadata={"preview": matched[:12] + "…"},
                    )
                )
    return findings


def _deduplicate(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.file_path, f.line, f.rule_id)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def scan(repo_path: Path) -> ScannerResult:
    all_findings = _deduplicate(
        _run_detect_secrets(repo_path) + _run_patterns(repo_path)
    )
    return ScannerResult(scanner=ScannerKind.SECRETS, findings=all_findings)
