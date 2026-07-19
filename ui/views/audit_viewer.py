from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.console import Group
from core.database import DatabaseManager
from core.audit import AuditLogger

def render_audit_viewer(db: DatabaseManager) -> Panel:
    events = db.get_all_audit_events()
    is_valid, verified_cnt, error_reason = AuditLogger.verify_chain(events)

    if is_valid:
        chain_status = f"[bold green]✓ HASH CHAIN VALIDATED ({verified_cnt} events intact)[/bold green]"
    else:
        chain_status = f"[bold red]✗ TAMPERING DETECTED! Reason: {error_reason}[/bold red]"

    status_panel = Panel(Text.from_markup(f" [bold white]Audit Verification:[/bold white] {chain_status}"), border_style="green" if is_valid else "red")

    table = Table(title="[bold green]Append-Only Cryptographic Audit Log[/bold green]", expand=True)
    table.add_column("Timestamp", style="dim", width=19)
    table.add_column("Event Type", style="bold cyan", width=18)
    table.add_column("Event ID", style="dim", width=12)
    table.add_column("Prev Hash (SHA-256)", style="dim yellow", width=16)
    table.add_column("This Hash (SHA-256)", style="bold green", width=16)

    for ev in events[-15:]:
        table.add_row(
            ev.timestamp[:19].replace("T", " "),
            ev.event_type.value,
            ev.id,
            ev.prev_hash[:14] + "...",
            ev.this_hash[:14] + "..."
        )

    return Panel(Group(status_panel, table), title="[bold white]Audit Log & Integrity Verification[/bold white]", border_style="blue")
