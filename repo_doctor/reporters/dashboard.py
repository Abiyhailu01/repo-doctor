"""
Rich 360° terminal dashboard.

Renders the canonical vulnerability report in the same visual layout as the
diagram:  W1 · W2 · V1 · V2 · SiC · Wiz · EOL buckets with counts + detail
tables per scanner.
"""

from __future__ import annotations

from rich import box
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from repo_doctor.models import (
    CLASS_COLOR,
    SEVERITY_COLOR,
    FindingClass,
    Severity,
    VulnerabilityReport,
)

console = Console()


# ── helpers ──────────────────────────────────────────────────────────────────

def _sev_text(sev: Severity) -> Text:
    return Text(sev.value, style=f"bold {SEVERITY_COLOR[sev]}")


def _class_badge(fc: FindingClass, count: int) -> Text:
    color = CLASS_COLOR[fc]
    bar = "█" * min(count, 10)
    t = Text()
    t.append(f"  {fc.value:<4}", style=f"bold {color}")
    t.append(f"  {bar}", style=color)
    t.append(f"  {count}", style=f"bold {color}")
    return t


# ── header ───────────────────────────────────────────────────────────────────

def _render_header(report: VulnerabilityReport) -> None:
    status = (
        Text("● PASSED", style="bold green")
        if report.passed()
        else Text("● FAILED", style="bold bright_red")
    )
    title = Text()
    title.append("REPO DOCTOR", style="bold white")
    title.append("  ·  360° Vulnerability Report\n", style="dim")
    title.append(f"  repo    : {report.repo_name}\n")
    title.append(f"  branch  : {report.branch}\n")
    title.append(f"  commit  : {report.commit}\n")
    title.append(f"  scanned : {report.scanned_at.strftime('%Y-%m-%d %H:%M UTC')}\n")
    title.append("  status  : ")
    title.append_text(status)

    console.print(Panel(title, title="[bold cyan]REPO DOCTOR[/]", border_style="cyan"))


# ── bucket summary (matches the diagram columns) ─────────────────────────────

def _render_bucket_summary(report: VulnerabilityReport) -> None:
    counts = report.class_counts()
    console.print(Rule("[bold]Vulnerability Report — Finding Buckets[/]", style="cyan"))

    table = Table(box=box.ROUNDED, show_header=False, padding=(0, 2))
    table.add_column("Bucket", no_wrap=True)
    table.add_column("Bar + Count", no_wrap=True)
    table.add_column("Description", style="dim")

    descriptions = {
        FindingClass.V1:  "Critical CVE / CVSS ≥ 9.0",
        FindingClass.V2:  "High CVE / CVSS 7.0 – 8.9",
        FindingClass.W1:  "Warning — medium severity (approaching risk)",
        FindingClass.W2:  "Warning — N-1 drift / low severity",
        FindingClass.SIC: "Secret in Code (credentials, tokens, keys)",
        FindingClass.WIZ: "IaC / Terraform misconfiguration",
        FindingClass.EOL: "End-of-life runtime or package",
    }

    for fc in FindingClass:
        count = counts.get(fc.value, 0)
        color = CLASS_COLOR[fc]
        bar = "█" * min(count, 20)
        badge = Text()
        badge.append(f"{fc.value:<4}", style=f"bold {color}")
        badge_bar = Text()
        badge_bar.append(f"{bar:<20}  ", style=color)
        badge_bar.append(str(count), style=f"bold {color}")
        table.add_row(badge, badge_bar, descriptions[fc])

    console.print(table)
    console.print()


# ── per-scanner tables ────────────────────────────────────────────────────────

def _render_findings_table(report: VulnerabilityReport, max_rows: int = 30) -> None:
    findings = report.all_findings[:max_rows]
    if not findings:
        console.print("[green]No findings.[/]\n")
        return

    console.print(Rule("[bold]All Findings[/]", style="cyan"))

    table = Table(box=box.SIMPLE_HEAD, show_lines=True)
    table.add_column("Sev",      width=8,  no_wrap=True)
    table.add_column("Class",    width=6,  no_wrap=True)
    table.add_column("Scanner",  width=10, no_wrap=True)
    table.add_column("Rule",     width=22, no_wrap=True)
    table.add_column("Title",    width=40)
    table.add_column("Location", width=35, no_wrap=True)

    for f in findings:
        color = SEVERITY_COLOR[f.severity]
        cls_color = CLASS_COLOR[f.finding_class]
        loc = (
            f"{f.file_path}:{f.line}" if f.file_path and f.line
            else f.file_path or (f.package or "—")
        )
        table.add_row(
            Text(f.severity.value, style=f"bold {color}"),
            Text(f.finding_class.value, style=f"bold {cls_color}"),
            f.scanner.value,
            f.rule_id or "—",
            f.title,
            loc,
        )

    console.print(table)
    remaining = report.total - max_rows
    if remaining > 0:
        console.print(f"[dim]… and {remaining} more findings (see JSON report)[/]\n")


# ── scanner status ────────────────────────────────────────────────────────────

def _render_scanner_status(report: VulnerabilityReport) -> None:
    console.print(Rule("[bold]Scanner Status[/]", style="cyan"))
    table = Table(box=box.ROUNDED, show_header=True)
    table.add_column("Scanner",  width=14)
    table.add_column("Status",   width=10)
    table.add_column("Findings", width=10)
    table.add_column("Note",     width=60, style="dim")

    for r in report.results:
        if r.skipped:
            status = Text("SKIPPED", style="yellow")
            note   = r.skip_reason or ""
            count  = "—"
        elif r.error:
            status = Text("ERROR",   style="red")
            note   = r.error
            count  = "—"
        else:
            status = Text("OK",      style="green")
            note   = ""
            count  = str(r.count)

        table.add_row(r.scanner.value, status, count, note)

    console.print(table)
    console.print()


# ── remediation tracker ───────────────────────────────────────────────────────

def _render_remediation(report: VulnerabilityReport) -> None:
    if not report.pr_url:
        return
    console.print(Rule("[bold]LifecycleAI — Remediation[/]", style="orange3"))
    pr_status = "[green]Verified ✓[/]" if report.verified else "[yellow]Pending review[/]"
    console.print(f"  PR      : [link={report.pr_url}]{report.pr_url}[/]")
    console.print(f"  Status  : {pr_status}")
    console.print()


# ── public entry point ────────────────────────────────────────────────────────

def render(report: VulnerabilityReport) -> None:
    """Print the full 360° dashboard to the terminal."""
    _render_header(report)
    _render_bucket_summary(report)
    _render_scanner_status(report)
    _render_findings_table(report)
    _render_remediation(report)

    # Final verdict
    if report.passed():
        console.print(Panel(
            "[bold green]✓ All checks passed — no CRITICAL or HIGH findings.[/]",
            border_style="green",
        ))
    else:
        critical = report.severity_counts().get(Severity.CRITICAL.value, 0)
        high     = report.severity_counts().get(Severity.HIGH.value, 0)
        console.print(Panel(
            f"[bold bright_red]✗ {critical} CRITICAL  {high} HIGH findings require remediation.[/]\n"
            "[dim]Run:  repo-doctor remediate  to let LifecycleAI open a fix PR.[/]",
            border_style="bright_red",
        ))
