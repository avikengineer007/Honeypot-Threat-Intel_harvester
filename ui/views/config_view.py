from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.console import Group
from config import config

def render_config_view() -> Panel:
    info = Text.from_markup(
        f"[bold white]SSH Service:[/bold white] {config.ssh_host}:{config.ssh_port} (Banner: [dim]{config.ssh_banner}[/dim])\n"
        f"[bold white]HTTP Service:[/bold white] {config.http_host}:{config.http_port} (Server: [dim]{config.http_server_header}[/dim])\n"
        f"[bold white]Sentrywatch Hook:[/bold white] Enabled={config.sentrywatch_hook_enabled} | Threshold={config.sentrywatch_severity_threshold} | DB={config.sentrywatch_db_path}\n"
        f"[bold white]Claude Model:[/bold white] {config.claude_model} (API Key: {'[green]Configured[/green]' if config.anthropic_api_key else '[yellow]Not set[/yellow]'})"
    )

    table = Table(title="[bold cyan]Active Bait Endpoints[/bold cyan]", expand=True)
    table.add_column("Path", style="bold yellow")
    table.add_column("Classification Priority", style="dim")

    for path in config.bait_endpoints:
        table.add_row(path, "High decoy value")

    return Panel(Group(Panel(info, title="System Configuration", border_style="blue"), table), title="[bold white]Active Honeypot Configuration[/bold white]", border_style="white")
