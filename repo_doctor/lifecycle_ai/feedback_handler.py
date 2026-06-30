"""
LifecycleAI — Feedback loop handler.

Processes reviewer comments on a repo-doctor PR and regenerates the fix plan
using Claude, then force-updates the PR branch with the revised changes.

Called by the GitHub Actions workflow triggered on `pull_request_review_comment`
events on branches matching `repo-doctor/*`.

Flow:
  1. Receive webhook payload (pr_number, comment_body, repo)
  2. Load the original VulnerabilityReport from the PR description / artifact
  3. Re-run the planner with the reviewer's feedback appended
  4. Update the branch with revised file changes
  5. Re-comment on the PR to confirm regeneration
"""

from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone

import anthropic
from github import Github

from repo_doctor.lifecycle_ai.classifier import FixWorkflow, group_by_workflow
from repo_doctor.lifecycle_ai.planner import FixPlan, plan_fix, _SYSTEM_PROMPT, _TOOL_SCHEMA, _findings_to_markdown
from repo_doctor.lifecycle_ai.pr_creator import create_pr, _apply_diff
from repo_doctor.models import VulnerabilityReport

_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6")


def _extract_report_json(pr_body: str) -> VulnerabilityReport | None:
    """Try to parse a JSON report block embedded in the PR body."""
    m = re.search(r"```json\n(.*?)\n```", pr_body, re.DOTALL)
    if m:
        try:
            return VulnerabilityReport.model_validate_json(m.group(1))
        except Exception:
            pass
    return None


def _regen_plan_with_feedback(
    workflow: FixWorkflow,
    original_plan: FixPlan,
    reviewer_comment: str,
    report: VulnerabilityReport,
    api_key: str | None = None,
) -> FixPlan:
    """Re-run the planner with the reviewer's feedback appended as a turn."""
    key = api_key or os.getenv("ANTHROPIC_API_KEY")
    if not key:
        return original_plan

    client = anthropic.Anthropic(api_key=key)

    messages = [
        {
            "role": "user",
            "content": (
                f"Here is the original fix plan:\n\n"
                f"### PR Title\n{original_plan.pr_title}\n\n"
                f"### Fix Plan\n{original_plan.pr_body}\n\n"
                f"### File Changes\n"
                + json.dumps(original_plan.file_changes, indent=2)
            ),
        },
        {
            "role": "user",
            "content": (
                f"A reviewer posted the following feedback on the PR:\n\n"
                f"> {reviewer_comment}\n\n"
                f"Please regenerate the fix plan incorporating this feedback. "
                f"Use the `emit_fix_plan` tool with the revised plan."
            ),
        },
    ]

    response = client.messages.create(
        model=_MODEL,
        max_tokens=4096,
        system=_SYSTEM_PROMPT,
        tools=_TOOL_SCHEMA,
        tool_choice={"type": "any"},
        messages=messages,
    )

    for block in response.content:
        if block.type == "tool_use" and block.name == "emit_fix_plan":
            return FixPlan(workflow=workflow, raw=block.input)

    return original_plan


def handle_review_comment(
    pr_number: int,
    comment_body: str,
    github_token: str | None = None,
    github_repo: str | None = None,
    api_key: str | None = None,
) -> str:
    """
    Entry point called by the GitHub Actions webhook handler.
    Returns a status message to post back to the PR.
    """
    token = github_token or os.getenv("GITHUB_TOKEN")
    gr    = github_repo  or os.getenv("GITHUB_REPO")

    if not token or not gr:
        return "⚠️ GITHUB_TOKEN or GITHUB_REPO not configured."

    gh   = Github(token)
    repo = gh.get_repo(gr)
    pr   = repo.get_pull(pr_number)

    # Determine workflow from branch name  repo-doctor/<workflow>-<commit>
    branch = pr.head.ref
    m = re.match(r"repo-doctor/([a-z_\-]+)-", branch)
    if not m:
        return "ℹ️ PR is not a repo-doctor branch — skipping feedback loop."

    wf_slug = m.group(1).upper().replace("-", "_")
    try:
        workflow = FixWorkflow(wf_slug)
    except ValueError:
        return f"⚠️ Unknown workflow slug '{wf_slug}' in branch name."

    # Reconstruct original plan from PR body (stub — real impl loads from artifact)
    original_plan = FixPlan(
        workflow=workflow,
        raw={
            "summary":            pr.body[:500] if pr.body else "",
            "pr_title":           pr.title,
            "pr_body":            pr.body or "",
            "file_changes":       [],
            "needs_human_review": False,
        },
    )

    # We need the report to pass to the planner; try to load from PR body
    report_stub = VulnerabilityReport(
        repo_path=gr,
        repo_name=gr.split("/")[-1],
        branch=pr.base.ref,
        commit=pr.head.sha[:7],
    )

    # Re-generate plan with reviewer feedback
    new_plan = _regen_plan_with_feedback(
        workflow=workflow,
        original_plan=original_plan,
        reviewer_comment=comment_body,
        report=report_stub,
        api_key=api_key,
    )

    # Apply revised file changes to the branch
    for change in new_plan.file_changes:
        fp   = change.get("file_path", "")
        diff = change.get("diff", "")
        if not fp or not diff:
            continue
        try:
            import base64
            file_obj = repo.get_contents(fp, ref=branch)
            current  = base64.b64decode(file_obj.content).decode("utf-8")
            revised  = _apply_diff(current, diff)
            repo.update_file(
                fp,
                f"fix: regenerate per reviewer feedback",
                revised,
                file_obj.sha,
                branch=branch,
            )
        except Exception:
            pass

    # Update PR title + body
    pr.edit(title=new_plan.pr_title, body=new_plan.pr_body)

    # Post confirmation comment
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    pr.create_issue_comment(
        f"🤖 **LifecycleAI** regenerated this PR at {ts} based on your feedback.\n\n"
        f"> {comment_body[:200]}\n\n"
        f"**Summary of changes:**\n{new_plan.summary}"
    )

    return "PR regenerated successfully."
