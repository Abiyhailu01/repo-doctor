"""Unit tests for the SIC (Secret-in-Code) scanner."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

import pytest

from repo_doctor.scanners.secrets_scanner import scan, _run_patterns
from repo_doctor.models import FindingClass, ScannerKind, Severity


@pytest.fixture()
def tmp_repo(tmp_path: Path) -> Path:
    return tmp_path


def write(repo: Path, rel: str, content: str) -> Path:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(content)
    return p


# ── regex pattern tests ───────────────────────────────────────────────────────

def test_detects_aws_key(tmp_repo):
    write(tmp_repo, "config.py", 'AWS_KEY = "AKIAIOSFODNN7NOTEXAMPLE"\n')
    findings = _run_patterns(tmp_repo)
    assert any(f.rule_id == "SIC-AWS-KEY" for f in findings)


def test_detects_github_token(tmp_repo):
    token = "ghp_" + "B" * 36
    write(tmp_repo, "deploy.sh", f'export GH_TOKEN="{token}"\n')
    findings = _run_patterns(tmp_repo)
    assert any(f.rule_id == "SIC-GHP-TOKEN" for f in findings)


def test_detects_hardcoded_password(tmp_repo):
    write(tmp_repo, "app/config.py", 'password = "mysecretpassword"\n')
    findings = _run_patterns(tmp_repo)
    assert any(f.rule_id == "SIC-HARDCODED-PW" for f in findings)


def test_detects_private_key(tmp_repo):
    write(tmp_repo, "keys/id_rsa", "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAI...")
    findings = _run_patterns(tmp_repo)
    assert any(f.rule_id == "SIC-PRIVATE-KEY" for f in findings)


def test_skips_safe_markers(tmp_repo):
    write(tmp_repo, "docs/example.py", 'key = "AKIAIOSFODNN7EXAMPLE"\n')
    findings = _run_patterns(tmp_repo)
    aws_findings = [f for f in findings if f.rule_id == "SIC-AWS-KEY"]
    assert len(aws_findings) == 0


def test_skips_binary_extensions(tmp_repo):
    (tmp_repo / "image.png").write_bytes(b"\x89PNG\r\nGHPTOKEN ghp_" + b"C" * 36)
    findings = _run_patterns(tmp_repo)
    assert not findings


def test_skips_git_dir(tmp_repo):
    git_dir = tmp_repo / ".git"
    git_dir.mkdir()
    write(tmp_repo, ".git/secret.py", 'key = "AKIAIOSFODNN7NOTEXAMPLE"\n')
    findings = _run_patterns(tmp_repo)
    assert not findings


def test_full_scan_returns_scanner_result(tmp_repo):
    write(tmp_repo, "app.py", 'token = "ghp_' + "D" * 36 + '"\n')
    result = scan(tmp_repo)
    assert result.scanner == ScannerKind.SECRETS
    assert result.count >= 1
    assert all(f.finding_class == FindingClass.SIC for f in result.findings)


def test_finding_has_severity_critical_for_private_key(tmp_repo):
    write(tmp_repo, "id_rsa.pem", "-----BEGIN EC PRIVATE KEY-----\ndata...")
    result = scan(tmp_repo)
    critical = [f for f in result.findings if f.severity == Severity.CRITICAL]
    assert critical
