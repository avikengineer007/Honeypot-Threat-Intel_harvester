from rich.table import Table
from rich.panel import Panel
from rich.layout import Layout
from rich.text import Text
from rich.console import Group
from core.database import DatabaseManager

def render_live_dashboard(db: DatabaseManager, manager_status: dict) -> Panel:
    stats = db.get_stats_overview()
    sessions = db.get_all_sessions(limit=8)
    ip_summaries = db.get_all_ip_summaries(limit=5)

    # 1. Header / Status Bar
    ssh_st = "[bold green]ONLINE[/bold green]" if manager_status.get("ssh", {}).get("active") else "[bold red]OFFLINE[/bold red]"
    http_st = "[bold green]ONLINE[/bold green]" if manager_status.get("http", {}).get("active") else "[bold red]OFFLINE[/bold red]"
    sw_st = "[bold cyan]ENABLED[/bold cyan]" if manager_status.get("sentrywatch_hook_enabled") else "[dim]DISABLED[/dim]"

    status_text = Text.from_markup(
        f" [bold white]Services Status:[/bold white]  SSH ({manager_status.get('ssh', {}).get('port', 2222)}): {ssh_st}  |  HTTP ({manager_status.get('http', {}).get('port', 8080)}): {http_st}  |  Sentrywatch Hook: {sw_st}\n"
        f" [bold white]Metrics Overview:[/bold white] Total Sessions: [bold yellow]{stats['total_sessions']}[/bold yellow]  |  Attacker IPs: [bold magenta]{stats['total_ips']}[/bold magenta]  |  IOCs Extracted: [bold cyan]{stats['total_iocs']}[/bold cyan]  |  Pushed to Sentrywatch: [bold green]{stats['pushed_to_sentrywatch']}[/bold green]"
    )

    # 2. Live Session Table
    session_table = Table(title="[bold yellow]Recent Attacker Sessions[/bold yellow]", expand=True, show_lines=False)
    session_table.add_column("Time", style="dim", width=19)
    session_table.add_column("Protocol", style="cyan", width=8)
    session_table.add_column("Source IP", style="bold red", width=16)
    session_table.add_column("TTP Category", style="yellow")
    session_table.add_column("Status", style="green", width=8)

    for s in sessions:
        ttp_model = db.get_ttp_for_session(s.id)
        if ttp_model:
            if ttp_model.method.value == "llm_advisory":
                ttp_label = f"[italic dim yellow]{ttp_model.ttp_category.value} (LLM)[/italic dim yellow]"
            else:
                ttp_label = f"[bold green]{ttp_model.ttp_category.value}[/bold green]"
        else:
            ttp_label = "[dim]processing...[/dim]"

        session_table.add_row(
            s.started_at[:19].replace("T", " "),
            s.protocol.value.upper(),
            s.source_ip,
            ttp_label,
            s.status.value,
        )

    # 3. Top Attacker IPs Table
    ip_table = Table(title="[bold red]Top Threat IPs[/bold red]", expand=True)
    ip_table.add_column("IP Address", style="bold red")
    ip_table.add_column("Sessions", style="yellow", justify="right")
    ip_table.add_column("Severity Score", style="bold white", justify="right")
    ip_table.add_column("Sentrywatch", style="green")

    for ip_sum in ip_summaries:
        score_color = "red" if ip_sum.ioc_severity_score >= 70 else "yellow" if ip_sum.ioc_severity_score >= 40 else "green"
        sw_pushed = "[bold green]PUSHED[/bold green]" if ip_sum.pushed_to_sentrywatch else "[dim]no[/dim]"
        ip_table.add_row(
            ip_sum.ip,
            str(ip_sum.session_count),
            f"[{score_color}]{ip_sum.ioc_severity_score}/100[/{score_color}]",
            sw_pushed
        )

    content = Group(
        Panel(status_text, style="blue"),
        session_table,
        ip_table
    )

    return Panel(content, title="[bold white]Honeypot + Threat Intel Harvester — Live Dashboard[/bold white]", border_style="cyan")
