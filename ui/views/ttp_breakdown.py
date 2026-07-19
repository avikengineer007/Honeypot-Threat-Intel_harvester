from rich.table import Table
from rich.panel import Panel
from rich.progress_bar import ProgressBar
from rich.console import Group
from rich.text import Text
from core.database import DatabaseManager

def render_ttp_breakdown(db: DatabaseManager) -> Panel:
    stats = db.get_stats_overview()
    ttp_dist = stats.get("ttp_distribution", {})
    total_classified = sum(ttp_dist.values()) or 1

    table = Table(title="[bold yellow]TTP Distribution Metrics[/bold yellow]", expand=True)
    table.add_column("TTP Category", style="bold yellow", width=25)
    table.add_column("Sessions", style="bold white", justify="right", width=10)
    table.add_column("Percentage", style="cyan", justify="right", width=12)
    table.add_column("Distribution Bar", style="green")

    for cat in ["credential_stuffing", "known_cve_probe", "web_shell_attempt", "recon_scan", "unclassified"]:
        count = ttp_dist.get(cat, 0)
        pct = (count / total_classified) * 100
        bar = "█" * int(pct / 4)
        
        table.add_row(
            cat,
            str(count),
            f"{pct:.1f}%",
            f"[bold magenta]{bar}[/bold magenta]"
        )

    summary_text = Text.from_markup(
        f"[bold white]Total Classified Sessions:[/bold white] {total_classified}\n"
        f"[dim]Note: Sessions in 'unclassified' were analyzed via Claude LLM advisory second-pass.[/dim]"
    )

    return Panel(Group(table, summary_text), title="[bold white]TTP Attack Pattern Breakdown[/bold white]", border_style="yellow")
