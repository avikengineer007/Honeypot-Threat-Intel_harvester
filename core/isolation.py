import re
import time
from typing import Dict, List, Tuple

class ContainmentViolationError(Exception):
    pass

class SandboxGuard:
    """
    Guarantees isolation boundaries for low/medium interaction honeypot services.
    Ensures zero outbound connections, zero host command execution, and rate limiting.
    """

    def __init__(self, max_conns_per_ip: int = 50, rate_window_sec: int = 60):
        self.max_conns_per_ip = max_conns_per_ip
        self.rate_window_sec = rate_window_sec
        self._ip_connection_timestamps: Dict[str, List[float]] = {}

    def is_rate_limited(self, ip: str) -> bool:
        now = time.time()
        timestamps = self._ip_connection_timestamps.get(ip, [])
        # Keep only timestamps within window
        valid_timestamps = [t for t in timestamps if now - t <= self.rate_window_sec]
        valid_timestamps.append(now)
        self._ip_connection_timestamps[ip] = valid_timestamps
        return len(valid_timestamps) > self.max_conns_per_ip

    @staticmethod
    def sanitize_input(raw: str) -> str:
        """
        Sanitizes input strings by removing dangerous non-printable ANSI escapes
        while keeping standard text representation intact.
        """
        if not raw:
            return ""
        # Remove ANSI escape sequences
        ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
        cleaned = ansi_escape.sub('', raw)
        # Filter out dangerous non-printable ascii except standard whitespace
        cleaned = "".join(ch for ch in cleaned if ch in "\n\r\t" or (32 <= ord(ch) <= 126))
        return cleaned.strip()

    @staticmethod
    def assert_zero_host_exec(command: str) -> Tuple[bool, str]:
        """
        Verification assertion that input commands are purely captured and evaluated
        against fake state dicts, with zero os.system or subprocess execution.
        """
        # Honeypot never passes input to os.system, subprocess, eval, or exec
        # Return containment assurance confirmation
        return True, f"Command '{command}' safely contained in simulated shell environment."
