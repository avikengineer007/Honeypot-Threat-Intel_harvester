"""
ui/app.py — HoneypotTUIApp
Rich-based terminal UI with background thread keypress polling so pressing
1–6 switches the active view without blocking the live render loop.
"""
import sys
import os
import time
import threading
from typing import Dict, Any
from rich.console import Console
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.text import Text

from core.database import DatabaseManager
from ui.views.live_dashboard import render_live_dashboard
from ui.views.session_detail import render_session_detail
from ui.views.intel_browser import render_intel_browser
from ui.views.ttp_breakdown import render_ttp_breakdown
from ui.views.audit_viewer import render_audit_viewer
from ui.views.config_view import render_config_view

# ---------------------------------------------------------------------------
# Platform-aware single-character keypress read (non-blocking via thread)
# ---------------------------------------------------------------------------

def _read_key_windows() -> str:
    """Read one character on Windows using msvcrt (no Enter needed)."""
    import msvcrt
    if msvcrt.kbhit():
        ch = msvcrt.getch()
        try:
            return ch.decode("utf-8", errors="ignore")
        except Exception:
            return ""
    return ""


def _read_key_posix() -> str:
    """Read one character on POSIX using select + termios (no Enter needed)."""
    import select
    import termios
    import tty
    fd = sys.stdin.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        rlist, _, _ = select.select([sys.stdin], [], [], 0.05)
        if rlist:
            return sys.stdin.read(1)
        return ""
    except Exception:
        return ""
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)


def _get_key_reader():
    """Return the correct key-reader for the current platform."""
    if sys.platform == "win32":
        return _read_key_windows
    return _read_key_posix


# ---------------------------------------------------------------------------
# TUI Application
# ---------------------------------------------------------------------------

_VIEW_LABELS = {
    1: "Live Dashboard",
    2: "Session Detail",
    3: "Threat Intel",
    4: "TTP Breakdown",
    5: "Audit Log",
    6: "Config",
}

_BORDER_COLORS = {
    1: "cyan",
    2: "blue",
    3: "magenta",
    4: "yellow",
    5: "green",
    6: "white",
}


class HoneypotTUIApp:
    def __init__(self, db_manager: DatabaseManager, get_manager_status_cb: callable):
        self.db = db_manager
        self.get_manager_status_cb = get_manager_status_cb
        self.console = Console()
        self.current_view: int = 1
        self._running: bool = False
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    # Navigation header
    # ------------------------------------------------------------------

    def _make_nav_header(self) -> Panel:
        parts = []
        for idx, label in _VIEW_LABELS.items():
            if idx == self.current_view:
                parts.append(f"[bold black on yellow] [{idx}] {label} [/bold black on yellow]")
            else:
                parts.append(f"[bold white][[dim]{idx}[/dim]] {label}[/bold white]")
        nav_markup = "  ".join(parts) + "   [dim](q=quit)[/dim]"
        return Panel(Text.from_markup(nav_markup), style="blue", height=3)

    # ------------------------------------------------------------------
    # Active view renderer
    # ------------------------------------------------------------------

    def _render_active_view(self) -> Panel:
        status = self.get_manager_status_cb()
        view = self.current_view
        border = _BORDER_COLORS.get(view, "cyan")
        try:
            if view == 1:
                return render_live_dashboard(self.db, status)
            elif view == 2:
                return render_session_detail(self.db)
            elif view == 3:
                return render_intel_browser(self.db)
            elif view == 4:
                return render_ttp_breakdown(self.db)
            elif view == 5:
                return render_audit_viewer(self.db)
            elif view == 6:
                return render_config_view()
        except Exception as exc:
            return Panel(
                Text.from_markup(f"[bold red]Render error:[/bold red] {exc}"),
                title=f"[bold white]{_VIEW_LABELS.get(view, 'View')}[/bold white]",
                border_style=border,
            )
        return render_live_dashboard(self.db, status)

    # ------------------------------------------------------------------
    # Keypress polling (background thread)
    # ------------------------------------------------------------------

    def _key_poll_thread(self):
        """Polls for key presses in a background daemon thread."""
        read_key = _get_key_reader()
        while self._running:
            try:
                ch = read_key()
            except Exception:
                time.sleep(0.1)
                continue

            if not ch:
                time.sleep(0.05)
                continue

            if ch in ("1", "2", "3", "4", "5", "6"):
                with self._lock:
                    self.current_view = int(ch)
            elif ch.lower() in ("q", "\x03", "\x1b"):  # q / Ctrl-C / Esc
                self._running = False
                break

    # ------------------------------------------------------------------
    # Main run loop
    # ------------------------------------------------------------------

    def run(self, refresh_per_second: float = 2.0):
        layout = Layout()
        layout.split(
            Layout(name="header", size=3),
            Layout(name="body"),
        )

        self._running = True

        # Start background keypress thread
        key_thread = threading.Thread(
            target=self._key_poll_thread, daemon=True, name="tui-keypress"
        )
        key_thread.start()

        interval = 1.0 / refresh_per_second

        with Live(
            layout,
            console=self.console,
            refresh_per_second=refresh_per_second,
            screen=True,
        ) as live:
            try:
                while self._running:
                    with self._lock:
                        view_snapshot = self.current_view

                    layout["header"].update(self._make_nav_header())
                    layout["body"].update(self._render_active_view())
                    time.sleep(interval)
            except KeyboardInterrupt:
                pass
            finally:
                self._running = False

        key_thread.join(timeout=0.5)
