from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.console import Group
from core.database import DatabaseManager

def render_session_detail(db: DatabaseManager, session_id: str = None) -> Panel:
    sessions = db.get_all_sessions(limit=10)
    if not sessions:
        return Panel("[yellow]No sessions captured yet.[/yellow]", title="Session Detail")

    target_session = None
    if session_id:
        target_session = db.get_session(session_id)
    if not target_session:
        target_session = sessions[0]

    iocs = db.get_iocs_for_session(target_session.id)
    ttp = db.get_ttp_for_session(target_session.id)
    ip_sum = db.get_ip_summary(target_session.source_ip)

    # Info summary header
    info_text = Text.from_markup(
        f"[bold white]Session ID:[/bold white] {target_session.id}\n"
        f"[bold white]Protocol:[/bold white] {target_session.protocol.value.upper()}   |   [bold white]Source IP:[/bold white] [bold red]{target_session.source_ip}[/bold red]\n"
        f"[bold white]Started:[/bold white] {target_session.started_at}   |   [bold white]Ended:[/bold white] {target_session.ended_at or 'Active'}\n"
    )

    # TTP Classification Card
    if ttp:
        method_badge = "[italic dim yellow]LLM Advisory (Claude)[/italic dim yellow]" if ttp.method.value == "llm_advisory" else "[bold green]Deterministic Rule[/bold green]"
        rule_info = f" (Rule: {ttp.rule_id})" if ttp.rule_id else ""
        rationale_info = f"\n[bold white]Rationale:[/bold white] {ttp.llm_rationale}" if ttp.llm_rationale else ""
        ttp_text = Text.from_markup(
            f"[bold white]Category:[/bold white] [bold yellow]{ttp.ttp_category.value}[/bold yellow]   |   [bold white]Method:[/bold white] {method_badge}{rule_info}"
            f"   |   [bold white]Confidence:[/bold white] {ttp.confidence.value}{rationale_info}"
        )
    else:
        ttp_text = Text.from_markup("[dim]No classification recorded.[/dim]")

    # Extracted IOCs Table
    ioc_table = Table(title="[bold cyan]Extracted Session IOCs[/bold cyan]", expand=True)
    ioc_table.add_column("IOC Type", style="bold magenta", width=15)
    ioc_table.add_column("Extracted Artifact Value", style="bold white")
    ioc_table.add_column("Extracted At", style="dim", width=20)

    for i in iocs:
        ioc_table.add_row(i.ioc_type.value, i.value, i.extracted_at[:19].replace("T", " "))

    # Transcript view
    transcript_panel = Panel(
        Text(target_session.raw_transcript or "<Empty transcript>", style="green"),
        title="[bold green]Raw Session Interaction Transcript[/bold green]",
        border_style="dim"
    )

    group = Group(
        Panel(info_text, title="Session Overview", border_style="blue"),
        Panel(ttp_text, title="TTP Classification Detail", border_style="yellow"),
        ioc_table,
        transcript_panel
    )

    return Panel(group, title=f"[bold white]Session Deep Dive ({target_session.id[:8]}...)[/bold white]", border_style="cyan")
