"""Unit tests for the Lifecycle / N-1 strategy scanner."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from repo_doctor.scanners.lifecycle_scanner import (
    _n1_drift,
    _parse_requirements_txt,
    _parse_package_json,
    _scan_runtime_eol,
    scan,
)
from repo_doctor.models import FindingClass, ScannerKind


# ── version drift helpers ─────────────────────────────────────────────────────

def test_n1_drift_same_version():
    assert _n1_drift("3.0.0", "3.0.0") == 0


def test_n1_drift_one_minor():
    assert _n1_drift("3.0.0", "3.1.0") == 1


def test_n1_drift_two_minor():
    assert _n1_drift("3.0.0", "3.2.0") == 2


def test_n1_drift_major_counts_as_large():
    assert _n1_drift("2.0.0", "3.0.0") >= 100


def test_n1_drift_patch_only_is_zero():
    assert _n1_drift("3.1.0", "3.1.5") == 0


# ── manifest parsers ──────────────────────────────────────────────────────────

def test_parse_requirements_txt(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.20.0\nflask==1.0.0\n# comment\n-r other.txt\n")
    deps = _parse_requirements_txt(req)
    assert deps["requests"] == "2.20.0"
    assert deps["flask"] == "1.0.0"
    assert len(deps) == 2


def test_parse_package_json(tmp_path: Path):
    pj = tmp_path / "package.json"
    pj.write_text('{"dependencies": {"express": "^4.18.0"}, "devDependencies": {"jest": "~29.0.0"}}')
    deps = _parse_package_json(pj)
    assert deps["express"] == "4.18.0"
    assert deps["jest"] == "29.0.0"


# ── EOL runtime detection ─────────────────────────────────────────────────────

def test_eol_python_detected(tmp_path: Path):
    (tmp_path / ".python-version").write_text("3.8.18")
    findings = _scan_runtime_eol(tmp_path)
    assert any(f.finding_class == FindingClass.EOL and "python" in f.title.lower() for f in findings)


def test_eol_node_detected(tmp_path: Path):
    (tmp_path / ".nvmrc").write_text("16.20.0")
    findings = _scan_runtime_eol(tmp_path)
    assert any(f.finding_class == FindingClass.EOL and "node" in f.title.lower() for f in findings)


def test_supported_python_not_flagged(tmp_path: Path):
    (tmp_path / ".python-version").write_text("3.12.0")
    findings = _scan_runtime_eol(tmp_path)
    assert not any("python" in f.title.lower() for f in findings)


# ── full scan ─────────────────────────────────────────────────────────────────

def test_full_scan_with_mocked_pypi(tmp_path: Path):
    (tmp_path / "requirements.txt").write_text("requests==2.20.0\n")

    def fake_latest_pypi(pkg):
        return "2.32.0" if pkg == "requests" else None

    with patch("repo_doctor.scanners.lifecycle_scanner._latest_pypi", side_effect=fake_latest_pypi):
        result = scan(tmp_path)

    assert result.scanner == ScannerKind.LIFECYCLE
    assert result.count >= 1
    drift_finding = next(
        (f for f in result.findings if "requests" in f.title.lower()), None
    )
    assert drift_finding is not None
    assert drift_finding.fixed_version == "2.32.0"


def test_scan_empty_repo_no_crash(tmp_path: Path):
    result = scan(tmp_path)
    assert result.scanner == ScannerKind.LIFECYCLE
