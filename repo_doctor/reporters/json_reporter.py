"""
Canonical JSON vulnerability report emitter.

Writes one report file per scan:  <repo>-<commit>-<timestamp>.report.json

The JSON format is stable and consumed by LifecycleAI to plan remediations.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from repo_doctor.models import VulnerabilityReport


def emit(report: VulnerabilityReport, output_dir: Path | None = None) -> Path:
    """Serialize report to JSON and return the output path."""
    output_dir = output_dir or Path("reports")
    output_dir.mkdir(parents=True, exist_ok=True)

    ts = report.scanned_at.strftime("%Y%m%dT%H%M%SZ")
    filename = f"{report.repo_name}-{report.commit}-{ts}.report.json"
    out_path = output_dir / filename

    out_path.write_text(
        json.dumps(report.model_dump(mode="json"), indent=2),
        encoding="utf-8",
    )
    return out_path


def load(path: Path) -> VulnerabilityReport:
    """Deserialize a report JSON file back into a VulnerabilityReport."""
    return VulnerabilityReport.model_validate_json(path.read_text())
