"""
ui/views/intel_browser.py — Threat-Intel Feed Browser
Two-table view:
  1. IP Intel Summary — severity-ranked attacker IP overview (spec §4.2 C)
  2. Recent IOCs — extracted artifact feed with source IP resolved
"""
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.console import Group
from core.database import DatabaseManager


def _severity_color(score: int) -> str:
    if score >= 70:
        return "bold red"
    if score >= 40:
        return "bold yellow"
    return "green"


def render_intel_browser(db: DatabaseManager) -> Panel:
    ip_summaries = db.get_all_ip_summaries(limit=30)
    iocs = db.get_all_iocs(limit=40)

    # Build a session_id → source_ip lookup so IOC rows can show the origin IP
    sessions = db.get_all_sessions(limit=200)
    session_ip_map = {s.id: s.source_ip for s in sessions}

    # ------------------------------------------------------------------
    # Table 1: IP Intel Summary (severity-ranked)
    # ------------------------------------------------------------------
    ip_table = Table(
        title="[bold red]Attacker IP Intelligence Summary[/bold red]",
        expand=True,
        show_lines=False,
        border_style="dim red",
    )
    ip_table.add_column("Source IP", style="bold red", width=17)
    ip_table.add_column("First Seen", style="dim", width=19)
    ip_table.add_column("Last Seen", style="dim", width=19)
    ip_table.add_column("Sessions", style="yellow", justify="right", width=9)
    ip_table.add_column("Severity", style="bold white", justify="right", width=10)
    ip_table.add_column("TTPs Observed", style="cyan")
    ip_table.add_column("Sentrywatch", style="green", width=12)

    for s in ip_summaries:
        color = _severity_color(s.ioc_severity_score)
        ttp_str = ", ".join(
            f"{k}×{v}" for k, v in s.ttp_counts.items()
        ) if s.ttp_counts else "[dim]none[/dim]"
        sw_badge = (
            "[bold green]✓ PUSHED[/bold green]"
            if s.pushed_to_sentrywatch
            else "[dim]—[/dim]"
        )
        ip_table.add_row(
            s.ip,
            s.first_seen[:19].replace("T", " "),
            s.last_seen[:19].replace("T", " "),
            str(s.session_count),
            f"[{color}]{s.ioc_severity_score}/100[/{color}]",
            ttp_str,
            sw_badge,
        )

    if not ip_summaries:
        ip_table.add_row(
            "[dim]No attacker IPs captured yet[/dim]",
            "—", "—", "—", "—", "—", "—",
        )

    # ------------------------------------------------------------------
    # Table 2: Recent Extracted IOCs
    # ------------------------------------------------------------------
    ioc_table = Table(
        title="[bold cyan]Recent Extracted IOC Artifacts[/bold cyan]",
        expand=True,
        show_lines=False,
        border_style="dim cyan",
    )
    ioc_table.add_column("IOC Type", style="bold magenta", width=14)
    ioc_table.add_column("Source IP", style="bold red", width=17)
    ioc_table.add_column("Artifact Value", style="bold white")
    ioc_table.add_column("Session ID", style="dim", width=10)
    ioc_table.add_column("Extracted At", style="dim", width=19)

    for i in iocs:
        source_ip = session_ip_map.get(i.session_id, "[dim]unknown[/dim]")
        ioc_table.add_row(
            i.ioc_type.value,
            source_ip,
            i.value[:80] + ("…" if len(i.value) > 80 else ""),
            i.session_id[:8] + "…",
            i.extracted_at[:19].replace("T", " "),
        )

    if not iocs:
        ioc_table.add_row(
            "[dim]No IOCs extracted yet[/dim]",
            "—", "—", "—", "—",
        )

    # ------------------------------------------------------------------
    # Footer stats
    # ------------------------------------------------------------------
    total_ips = len(ip_summaries)
    total_iocs = len(iocs)
    pushed = sum(1 for s in ip_summaries if s.pushed_to_sentrywatch)
    high_sev = sum(1 for s in ip_summaries if s.ioc_severity_score >= 70)

    footer = Text.from_markup(
        f" [bold white]IPs tracked:[/bold white] [yellow]{total_ips}[/yellow]  |  "
        f"[bold white]IOCs extracted:[/bold white] [cyan]{total_iocs}[/cyan]  |  "
        f"[bold white]High severity (≥70):[/bold white] [bold red]{high_sev}[/bold red]  |  "
        f"[bold white]Pushed to Sentrywatch:[/bold white] [bold green]{pushed}[/bold green]"
    )

    content = Group(
        ip_table,
        ioc_table,
        Panel(footer, border_style="dim"),
    )

    return Panel(
        content,
        title="[bold white]Threat-Intel Feed Browser[/bold white]",
        border_style="magenta",
    )
