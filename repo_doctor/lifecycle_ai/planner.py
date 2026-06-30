"""
LifecycleAI — Claude-powered fix planner.

For each fix workflow group, sends a structured prompt to Claude
(claude-sonnet-4-6) and receives:
  1. A human-readable fix plan (markdown)
  2. A concrete code diff / file change recommendation
  3. A PR description (title + body)

Uses the Anthropic Messages API with tool use to enforce structured output.
"""

from __future__ import annotations

import json
import os
from typing import Any

import anthropic

from repo_doctor.lifecycle_ai.classifier import FixWorkflow
from repo_doctor.models import Finding, VulnerabilityReport

_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6")

_SYSTEM_PROMPT = """\
You are LifecycleAI, an expert DevSecOps engineer specialising in autonomous \
vulnerability remediation. You receive a vulnerability report and produce precise, \
minimal, production-safe fixes. Always:
- Prefer the smallest correct change.
- Never introduce new dependencies unless strictly necessary.
- Output valid unified diff format for code changes.
- Flag anything that requires a human security review rather than guessing.
"""

_TOOL_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "emit_fix_plan",
        "description": "Emit the structured fix plan for a set of findings.",
        "input_schema": {
            "type": "object",
            "properties": {
                "summary": {
                    "type": "string",
                    "description": "1-3 sentence plain-English summary of what will be fixed.",
                },
                "pr_title": {
                    "type": "string",
                    "description": "Git PR title (under 72 chars).",
                },
                "pr_body": {
                    "type": "string",
                    "description": "Full markdown PR description including findings table and fix plan.",
                },
                "file_changes": {
                    "type": "array",
                    "description": "List of file-level changes to apply.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "file_path":   {"type": "string"},
                            "description": {"type": "string"},
                            "diff":        {"type": "string", "description": "Unified diff"},
                        },
                        "required": ["file_path", "description", "diff"],
                    },
                },
                "needs_human_review": {
                    "type": "boolean",
                    "description": "True if any finding cannot be safely auto-fixed.",
                },
                "human_review_notes": {
                    "type": "string",
                    "description": "Explains what needs manual attention.",
                },
            },
            "required": ["summary", "pr_title", "pr_body", "file_changes", "needs_human_review"],
        },
    }
]


def _findings_to_markdown(findings: list[Finding]) -> str:
    rows = []
    for f in findings:
        loc = f.file_path or f.package or "—"
        if f.line:
            loc += f":{f.line}"
        rows.append(
            f"| {f.severity.value} | {f.finding_class.value} | "
            f"{f.rule_id or '—'} | {f.title} | {loc} |"
        )
    header = "| Severity | Class | Rule | Title | Location |\n|---|---|---|---|---|"
    return header + "\n" + "\n".join(rows)


def _build_prompt(workflow: FixWorkflow, findings: list[Finding], report: VulnerabilityReport) -> str:
    return f"""\
## Repository
- Name   : {report.repo_name}
- Branch : {report.branch}
- Commit : {report.commit}

## Fix Workflow: {workflow.value}

The following findings need remediation. Produce a fix plan using the \
`emit_fix_plan` tool.

### Findings
{_findings_to_markdown(findings)}

### Remediation hints from scanners
{chr(10).join(f"- [{f.rule_id}] {f.remediation}" for f in findings if f.remediation)}

Produce the minimal correct fix. For SECRET_ROTATION, remove the secret value \
and replace it with an environment variable reference. For DEP_UPGRADE, bump \
the version in the relevant manifest. For IAC_HARDENING, apply the CIS/checkov \
recommended fix. For EOL_MIGRATION, provide the upgrade path.
"""


class FixPlan:
    def __init__(self, workflow: FixWorkflow, raw: dict[str, Any]) -> None:
        self.workflow            = workflow
        self.summary             = raw.get("summary", "")
        self.pr_title            = raw.get("pr_title", f"fix: {workflow.value.lower()} remediation")
        self.pr_body             = raw.get("pr_body", "")
        self.file_changes: list[dict[str, str]] = raw.get("file_changes", [])
        self.needs_human_review  = raw.get("needs_human_review", False)
        self.human_review_notes  = raw.get("human_review_notes", "")


def plan_fix(
    workflow: FixWorkflow,
    findings: list[Finding],
    report: VulnerabilityReport,
    api_key: str | None = None,
) -> FixPlan:
    """Call Claude to produce a structured fix plan for a group of findings."""
    key = api_key or os.getenv("ANTHROPIC_API_KEY")
    if not key:
        # Return a stub plan so the rest of the pipeline can proceed
        return FixPlan(
            workflow=workflow,
            raw={
                "summary": "ANTHROPIC_API_KEY not set — manual review required.",
                "pr_title": f"fix: {workflow.value.lower()} findings (manual review)",
                "pr_body": _findings_to_markdown(findings),
                "file_changes": [],
                "needs_human_review": True,
                "human_review_notes": "Set ANTHROPIC_API_KEY to enable AI-powered fix plans.",
            },
        )

    client = anthropic.Anthropic(api_key=key)
    prompt = _build_prompt(workflow, findings, report)

    response = client.messages.create(
        model=_MODEL,
        max_tokens=4096,
        system=_SYSTEM_PROMPT,
        tools=_TOOL_SCHEMA,
        tool_choice={"type": "any"},
        messages=[{"role": "user", "content": prompt}],
    )

    # Extract tool use result
    for block in response.content:
        if block.type == "tool_use" and block.name == "emit_fix_plan":
            return FixPlan(workflow=workflow, raw=block.input)

    # Fallback if Claude returned text instead of tool call
    text = " ".join(
        b.text for b in response.content if hasattr(b, "text")
    )
    return FixPlan(
        workflow=workflow,
        raw={
            "summary": text[:500],
            "pr_title": f"fix: {workflow.value.lower()} remediation",
            "pr_body": text,
            "file_changes": [],
            "needs_human_review": True,
            "human_review_notes": "AI did not emit a structured tool response; human review required.",
        },
    )
