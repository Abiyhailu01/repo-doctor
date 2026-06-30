"""
Repo Doctor CLI

Commands
--------
  scan       Run all scanners and emit a 360° vulnerability report
  remediate  Feed a report to LifecycleAI to plan and open a fix PR
  verify     Re-scan and check whether a previously opened PR fixed the issues
  feedback   Process a PR review comment to regenerate the fix plan
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console

from repo_doctor import __version__

app     = typer.Typer(name="repo-doctor", help=__doc__, add_completion=False)
console = Console()


# ── helpers ───────────────────────────────────────────────────────────────────

def _resolve_repo(path: Path) -> Path:
    p = path.resolve()
    if not p.is_dir():
        console.print(f"[red]Error:[/] {p} is not a directory.")
        raise typer.Exit(1)
    return p


def _load_report(report_path: Path):
    from repo_doctor.reporters import json_reporter
    try:
        return json_reporter.load(report_path)
    except Exception as e:
        console.print(f"[red]Failed to load report:[/] {e}")
        raise typer.Exit(1)


# ── version ───────────────────────────────────────────────────────────────────

@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    version: bool = typer.Option(False, "--version", "-v", help="Print version and exit."),
) -> None:
    if version:
        console.print(f"repo-doctor {__version__}")
        raise typer.Exit()
    if ctx.invoked_subcommand is None:
        console.print(ctx.get_help())


# ── scan ──────────────────────────────────────────────────────────────────────

@app.command()
def scan(
    repo: Annotated[
        Path,
        typer.Argument(help="Path to the repository to scan (default: cwd)"),
    ] = Path("."),
    output_dir: Annotated[
        Optional[Path],
        typer.Option("--output-dir", "-o", help="Directory for the JSON report (default: ./reports)"),
    ] = None,
    skip_snyk:      bool = typer.Option(False,  "--skip-snyk",      help="Skip Snyk scanner."),
    skip_terraform: bool = typer.Option(False,  "--skip-terraform",  help="Skip Terraform scanner."),
    skip_lifecycle: bool = typer.Option(False,  "--skip-lifecycle",  help="Skip lifecycle scanner."),
    skip_secrets:   bool = typer.Option(False,  "--skip-secrets",    help="Skip SIC scanner."),
    fail_on_high:   bool = typer.Option(True,   "--fail-on-high/--no-fail-on-high",
                                         help="Exit 1 if CRITICAL or HIGH findings found."),
    json_only:      bool = typer.Option(False,  "--json",            help="Print JSON report to stdout (no dashboard)."),
) -> None:
    """Run all scanners against a repository and emit a 360° vulnerability report."""
    from repo_doctor.scanners import secrets_scanner, snyk_scanner, terraform_scanner, lifecycle_scanner
    from repo_doctor.reporters import dashboard, json_reporter
    from repo_doctor.models import VulnerabilityReport
    from repo_doctor.utils import git_utils

    repo_path = _resolve_repo(repo)

    console.print(f"[bold cyan]Repo Doctor[/] — scanning [bold]{repo_path}[/] …")

    branch = git_utils.current_branch(repo_path)
    commit = git_utils.current_commit(repo_path)
    name   = git_utils.repo_name(repo_path)

    results = []

    if not skip_secrets:
        console.print("  [cyan]→[/] SIC scanner …")
        results.append(secrets_scanner.scan(repo_path))

    if not skip_snyk:
        console.print("  [cyan]→[/] Snyk SAST + SCA …")
        results.append(snyk_scanner.scan(repo_path))

    if not skip_terraform:
        console.print("  [cyan]→[/] Terraform / IaC …")
        results.append(terraform_scanner.scan(repo_path))

    if not skip_lifecycle:
        console.print("  [cyan]→[/] Lifecycle / N-1 …")
        results.append(lifecycle_scanner.scan(repo_path))

    report = VulnerabilityReport(
        repo_path  = str(repo_path),
        repo_name  = name,
        branch     = branch,
        commit     = commit,
        results    = results,
    )

    report_path = json_reporter.emit(report, output_dir)
    console.print(f"\n[green]Report saved:[/] {report_path}")

    if json_only:
        import json
        print(report.model_dump_json(indent=2))
    else:
        dashboard.render(report)

    if fail_on_high and not report.passed():
        raise typer.Exit(1)


# ── remediate ─────────────────────────────────────────────────────────────────

@app.command()
def remediate(
    report_file: Annotated[
        Path,
        typer.Argument(help="Path to a .report.json file produced by `scan`"),
    ],
    github_token: Annotated[
        Optional[str],
        typer.Option(envvar="GITHUB_TOKEN", help="GitHub personal access token"),
    ] = None,
    github_repo: Annotated[
        Optional[str],
        typer.Option(envvar="GITHUB_REPO", help="GitHub repo in owner/repo format"),
    ] = None,
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan fixes but do not open PRs."),
) -> None:
    """Feed the vulnerability report to LifecycleAI and open fix PRs on GitHub."""
    from repo_doctor.lifecycle_ai.classifier import group_by_workflow
    from repo_doctor.lifecycle_ai.planner import plan_fix
    from repo_doctor.lifecycle_ai.pr_creator import create_pr

    report = _load_report(report_file)

    if report.total == 0:
        console.print("[green]No findings in report — nothing to remediate.[/]")
        return

    console.print(f"[bold orange3]LifecycleAI[/] — classifying {report.total} findings …")
    groups = group_by_workflow(report.all_findings)

    for workflow, findings in groups.items():
        console.print(f"\n  [cyan]→[/] Workflow [bold]{workflow.value}[/] ({len(findings)} findings)")
        console.print("     Planning fix with Claude …")
        plan = plan_fix(workflow, findings, report)
        console.print(f"     PR title: [italic]{plan.pr_title}[/]")

        if dry_run:
            console.print("     [yellow][dry-run] Skipping PR creation.[/]")
            for change in plan.file_changes:
                console.print(f"       → {change['file_path']}: {change['description']}")
            continue

        pr_url = create_pr(report, plan, github_token, github_repo)
        if pr_url:
            console.print(f"     [green]PR opened:[/] {pr_url}")
        else:
            console.print(
                "     [yellow]PR creation skipped[/] — set GITHUB_TOKEN + GITHUB_REPO to enable."
            )


# ── verify ────────────────────────────────────────────────────────────────────

@app.command()
def verify(
    original_report: Annotated[
        Path,
        typer.Argument(help="Original .report.json (the scan that produced the PR)"),
    ],
    repo: Annotated[
        Path,
        typer.Argument(help="Path to the repository after the fix PR was merged"),
    ] = Path("."),
) -> None:
    """Re-scan to verify that a previously opened fix PR actually closed the findings."""
    from repo_doctor.scanners import secrets_scanner, snyk_scanner, terraform_scanner, lifecycle_scanner
    from repo_doctor.reporters import dashboard, json_reporter
    from repo_doctor.models import VulnerabilityReport
    from repo_doctor.utils import git_utils

    original = _load_report(original_report)
    repo_path = _resolve_repo(repo)

    console.print("[bold cyan]Repo Doctor[/] — verify scan …")

    branch = git_utils.current_branch(repo_path)
    commit = git_utils.current_commit(repo_path)
    name   = git_utils.repo_name(repo_path)

    results = [
        secrets_scanner.scan(repo_path),
        snyk_scanner.scan(repo_path),
        terraform_scanner.scan(repo_path),
        lifecycle_scanner.scan(repo_path),
    ]

    new_report = VulnerabilityReport(
        repo_path = str(repo_path),
        repo_name = name,
        branch    = branch,
        commit    = commit,
        results   = results,
    )

    # Check if findings that existed before are now gone
    original_keys = {(f.rule_id, f.file_path, f.line) for f in original.all_findings}
    still_open    = [
        f for f in new_report.all_findings
        if (f.rule_id, f.file_path, f.line) in original_keys
    ]

    closed = len(original.all_findings) - len(still_open)
    console.print(f"\n[bold]Verification Result[/]")
    console.print(f"  Original findings : {original.total}")
    console.print(f"  Closed            : [green]{closed}[/]")
    console.print(f"  Still open        : [{'red' if still_open else 'green'}]{len(still_open)}[/]")

    if still_open:
        console.print("\n[red]The following findings were NOT closed by the PR:[/]")
        for f in still_open:
            console.print(f"  [{f.severity.value}] {f.title} — {f.file_path}:{f.line}")
        raise typer.Exit(1)
    else:
        console.print("\n[green bold]✓ All original findings are closed. Fix verified.[/]")

    new_report.verified = True
    from datetime import datetime, timezone
    new_report.verified_at = datetime.now(timezone.utc)
    json_reporter.emit(new_report)
    dashboard.render(new_report)


# ── feedback ──────────────────────────────────────────────────────────────────

@app.command()
def feedback(
    pr_number: Annotated[int,  typer.Argument(help="GitHub PR number to regenerate")],
    comment:   Annotated[str,  typer.Argument(help="Reviewer comment text")],
    github_token: Optional[str] = typer.Option(None, envvar="GITHUB_TOKEN"),
    github_repo:  Optional[str] = typer.Option(None, envvar="GITHUB_REPO"),
) -> None:
    """Process a reviewer comment and regenerate the fix PR (closed feedback loop)."""
    from repo_doctor.lifecycle_ai.feedback_handler import handle_review_comment

    console.print(f"[bold orange3]LifecycleAI[/] — regenerating PR #{pr_number} …")
    status = handle_review_comment(pr_number, comment, github_token, github_repo)
    console.print(f"[green]{status}[/]")


if __name__ == "__main__":
    app()
