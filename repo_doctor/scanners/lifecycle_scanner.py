"""
Lifecycle / N-1 strategy scanner.

Implements the N-1 dependency strategy:
  - N   = latest published version
  - N-1 = one minor version behind latest  (acceptable)
  - N-2+ = drifted — flagged as W2
  - EOL   = runtime / package past end-of-life date — flagged as EOL

Reads manifests:
  requirements.txt / pyproject.toml  → PyPI API
  package.json                       → npm registry API
  go.mod                             → Go proxy API

Finding classes : W2 (drift/N-1 violation), EOL (end-of-life)
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import requests
from packaging.version import Version, InvalidVersion

from repo_doctor.models import Finding, FindingClass, ScannerKind, ScannerResult, Severity

_PYPI_URL  = "https://pypi.org/pypi/{package}/json"
_NPM_URL   = "https://registry.npmjs.org/{package}/latest"
_GOPROXY   = "https://proxy.golang.org/{module}/@latest"

# Known EOL runtimes (runtime → last supported minor as string)
_EOL_PYTHON = {"3.7", "3.8"}    # Python 3.7 EOL Jun 2023, 3.8 EOL Oct 2024
_EOL_NODE   = {"14", "16", "18"}  # Node 14/16/18 EOL

_REQUEST_TIMEOUT = 8  # seconds per registry call


# ---------------------------------------------------------------------------
# Version helpers
# ---------------------------------------------------------------------------

def _safe_version(v: str) -> Version | None:
    try:
        return Version(v)
    except (InvalidVersion, Exception):
        return None


def _n1_drift(current: str, latest: str) -> int:
    """Return number of minor versions current is behind latest (0 = up-to-date)."""
    c = _safe_version(current)
    l = _safe_version(latest)
    if not c or not l:
        return 0
    if l.major > c.major:
        return (l.major - c.major) * 100   # major drift — treat as many minors
    if l.minor > c.minor:
        return l.minor - c.minor
    return 0


def _latest_pypi(package: str) -> str | None:
    try:
        r = requests.get(_PYPI_URL.format(package=package), timeout=_REQUEST_TIMEOUT)
        r.raise_for_status()
        return r.json()["info"]["version"]
    except Exception:
        return None


def _latest_npm(package: str) -> str | None:
    try:
        r = requests.get(_NPM_URL.format(package=package), timeout=_REQUEST_TIMEOUT)
        r.raise_for_status()
        return r.json().get("version")
    except Exception:
        return None


def _latest_go(module: str) -> str | None:
    try:
        r = requests.get(_GOPROXY.format(module=module), timeout=_REQUEST_TIMEOUT)
        r.raise_for_status()
        return r.json().get("Version", "").lstrip("v")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Manifest parsers
# ---------------------------------------------------------------------------

def _parse_requirements_txt(path: Path) -> dict[str, str]:
    """Return {package: pinned_version} from requirements.txt."""
    deps: dict[str, str] = {}
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "-")):
            continue
        # Support ==, ~=, >=, <=  — we only track == pins
        m = re.match(r"^([A-Za-z0-9_\-\.]+)==([^\s;,]+)", line)
        if m:
            deps[m.group(1).lower()] = m.group(2)
    return deps


def _parse_pyproject_toml(path: Path) -> dict[str, str]:
    try:
        import toml
        data = toml.loads(path.read_text())
        deps_raw: list[str] = (
            data.get("project", {}).get("dependencies", [])
            or data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        )
        deps: dict[str, str] = {}
        if isinstance(deps_raw, list):
            for dep in deps_raw:
                m = re.match(r"^([A-Za-z0-9_\-\.]+)==([^\s;,]+)", dep)
                if m:
                    deps[m.group(1).lower()] = m.group(2)
        return deps
    except Exception:
        return {}


def _parse_package_json(path: Path) -> dict[str, str]:
    try:
        data = json.loads(path.read_text())
        raw: dict[str, str] = {}
        raw.update(data.get("dependencies", {}))
        raw.update(data.get("devDependencies", {}))
        deps: dict[str, str] = {}
        for pkg, ver in raw.items():
            ver = ver.lstrip("^~>=<")
            if re.match(r"^\d+\.\d+", ver):
                deps[pkg] = ver
        return deps
    except Exception:
        return {}


def _parse_go_mod(path: Path) -> dict[str, str]:
    deps: dict[str, str] = {}
    in_require = False
    for line in path.read_text(errors="ignore").splitlines():
        line = line.strip()
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require and line == ")":
            in_require = False
            continue
        if in_require or line.startswith("require "):
            parts = line.replace("require ", "").split()
            if len(parts) >= 2:
                deps[parts[0]] = parts[1].lstrip("v")
    return deps


# ---------------------------------------------------------------------------
# Finding factories
# ---------------------------------------------------------------------------

def _drift_finding(
    package: str,
    current: str,
    latest: str,
    drift: int,
    ecosystem: str,
) -> Finding:
    sev = Severity.HIGH if drift >= 2 else Severity.MEDIUM
    fc = FindingClass.W2
    return Finding(
        scanner=ScannerKind.LIFECYCLE,
        severity=sev,
        finding_class=fc,
        title=f"{package} is N-{drift} behind latest ({latest})",
        description=(
            f"{ecosystem} package '{package}' is pinned at {current}, "
            f"latest is {latest} (drift = {drift} minor versions). "
            f"N-1 strategy requires staying within 1 minor version of latest."
        ),
        package=package,
        package_version=current,
        fixed_version=latest,
        remediation=f"Upgrade {package} from {current} to {latest} (or at minimum N-1: N-{drift - 1}).",
        metadata={"drift": drift, "ecosystem": ecosystem},
    )


def _eol_finding(package: str, version: str, ecosystem: str) -> Finding:
    return Finding(
        scanner=ScannerKind.LIFECYCLE,
        severity=Severity.CRITICAL,
        finding_class=FindingClass.EOL,
        title=f"{package} {version} is end-of-life",
        description=(
            f"{ecosystem} '{package}' version {version} has reached end-of-life "
            f"and no longer receives security patches."
        ),
        package=package,
        package_version=version,
        remediation=f"Upgrade {package} to a supported major/minor version immediately.",
        metadata={"ecosystem": ecosystem},
    )


# ---------------------------------------------------------------------------
# Per-ecosystem scans
# ---------------------------------------------------------------------------

def _scan_python(repo_path: Path) -> list[Finding]:
    deps: dict[str, str] = {}

    req = repo_path / "requirements.txt"
    if req.exists():
        deps.update(_parse_requirements_txt(req))

    for pp in repo_path.rglob("pyproject.toml"):
        deps.update(_parse_pyproject_toml(pp))

    findings: list[Finding] = []
    for pkg, pinned in deps.items():
        # Check EOL Python version in classifier (done separately via runtime detection)
        latest = _latest_pypi(pkg)
        if not latest:
            continue
        drift = _n1_drift(pinned, latest)
        if drift >= 1:
            findings.append(_drift_finding(pkg, pinned, latest, drift, "PyPI"))
    return findings


def _scan_npm(repo_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    for pj in repo_path.rglob("package.json"):
        if "node_modules" in str(pj):
            continue
        deps = _parse_package_json(pj)
        for pkg, pinned in deps.items():
            latest = _latest_npm(pkg)
            if not latest:
                continue
            drift = _n1_drift(pinned, latest)
            if drift >= 1:
                findings.append(_drift_finding(pkg, pinned, latest, drift, "npm"))
    return findings


def _scan_go(repo_path: Path) -> list[Finding]:
    findings: list[Finding] = []
    gm = repo_path / "go.mod"
    if not gm.exists():
        return findings
    deps = _parse_go_mod(gm)
    for mod, pinned in deps.items():
        latest = _latest_go(mod)
        if not latest:
            continue
        drift = _n1_drift(pinned, latest)
        if drift >= 1:
            findings.append(_drift_finding(mod, pinned, latest, drift, "Go"))
    return findings


def _scan_runtime_eol(repo_path: Path) -> list[Finding]:
    """Detect EOL Python/Node runtime from version files."""
    findings: list[Finding] = []

    pvf = repo_path / ".python-version"
    if pvf.exists():
        ver = pvf.read_text().strip()
        minor = ".".join(ver.split(".")[:2])
        if minor in _EOL_PYTHON:
            findings.append(_eol_finding("python", ver, "Runtime"))

    nvf = repo_path / ".nvmrc"
    if nvf.exists():
        node_ver = nvf.read_text().strip().lstrip("v")
        major = node_ver.split(".")[0]
        if major in _EOL_NODE:
            findings.append(_eol_finding("node", node_ver, "Runtime"))

    return findings


def scan(repo_path: Path) -> ScannerResult:
    findings = (
        _scan_runtime_eol(repo_path)
        + _scan_python(repo_path)
        + _scan_npm(repo_path)
        + _scan_go(repo_path)
    )
    return ScannerResult(scanner=ScannerKind.LIFECYCLE, findings=findings)
