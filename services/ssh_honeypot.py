import socket
import threading
import time
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional
import paramiko

from core.models import SessionModel, ProtocolEnum, SessionStatusEnum
from core.database import DatabaseManager
from core.isolation import SandboxGuard
from config import config

# Generate ephemeral RSA host key for Paramiko
HOST_KEY = paramiko.RSAKey.generate(2048)

class SimulatedSSHServer(paramiko.ServerInterface):
    def __init__(self, client_address: tuple, log_auth_callback: Callable[[str, str], None]):
        self.client_address = client_address
        self.log_auth_callback = log_auth_callback
        self.event = threading.Event()

    def check_channel_request(self, kind, chanid):
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username, password):
        # Accept all passwords to record credential stuffing/attempt data
        self.log_auth_callback(username, password)
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username, key):
        # Log publickey auth attempts
        self.log_auth_callback(username, f"PUBKEY_{key.get_name()}_{key.get_base64()[:16]}")
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_channel_pty_request(self, channel, term, modes, height, width, pixelwidth, pixelheight):
        return True

    def check_channel_shell_request(self, channel):
        self.event.set()
        return True


class SSHHoneypotServer:
    def __init__(self, db_manager: DatabaseManager, on_session_complete_cb: Optional[Callable] = None):
        self.db = db_manager
        self.on_session_complete_cb = on_session_complete_cb
        self.guard = SandboxGuard()
        self.running = False
        self._server_socket: Optional[socket.socket] = None

    def start(self, host: str = config.ssh_host, port: int = config.ssh_port):
        self.running = True
        self._server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server_socket.bind((host, port))
        self._server_socket.listen(100)
        self._server_socket.settimeout(1.0)

        threading.Thread(target=self._accept_loop, daemon=True).start()

    def stop(self):
        self.running = False
        if self._server_socket:
            try:
                self._server_socket.close()
            except Exception:
                pass

    def _accept_loop(self):
        while self.running:
            try:
                client_sock, client_addr = self._server_socket.accept()
            except socket.timeout:
                continue
            except Exception:
                break

            client_ip = client_addr[0]
            if self.guard.is_rate_limited(client_ip):
                client_sock.close()
                continue

            threading.Thread(
                target=self._handle_client,
                args=(client_sock, client_addr),
                daemon=True,
            ).start()

    def _handle_client(self, client_sock: socket.socket, client_addr: tuple):
        client_ip = client_addr[0]
        session_id = str(uuid.uuid4())
        started_at = datetime.now(timezone.utc).isoformat()

        transcript_lines = []
        auth_attempts = []

        def log_auth(user: str, pwd: str):
            clean_u = self.guard.sanitize_input(user)
            clean_p = self.guard.sanitize_input(pwd)
            auth_attempts.append(f"{clean_u}:{clean_p}")
            transcript_lines.append(f"[AUTH_ATTEMPT] username={clean_u} password={clean_p}")

        transport = paramiko.Transport(client_sock)
        transport.local_version = config.ssh_banner
        server = SimulatedSSHServer(client_addr, log_auth)
        transport.add_server_key(HOST_KEY)

        try:
            transport.start_server(server=server)
        except Exception as e:
            transport.close()
            return

        channel = transport.accept(20)
        if channel is None:
            transport.close()
            return

        server.event.wait(10)
        if not server.event.is_set():
            channel.close()
            transport.close()
            return

        # Interactive fake shell loop
        self._run_fake_shell(channel, client_ip, session_id, started_at, transcript_lines)
        channel.close()
        transport.close()

    def _run_fake_shell(self, channel, client_ip: str, session_id: str, started_at: str, transcript_lines: list):
        hostname = config.ssh_hostname
        cwd = "/root"
        prompt = f"root@{hostname}:{cwd}# "
        
        channel.sendall(f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-88-generic x86_64)\r\n\r\nLast login: {datetime.now(timezone.utc).strftime('%a %b %d %H:%M:%S %Y')} from 192.168.1.10\r\n")
        channel.sendall(prompt)

        buf = ""
        fake_files = {
            "/root": ["backup.tar.gz", "config.json", "deploy.sh", "id_rsa", "passwd.txt"],
            "/etc": ["passwd", "shadow", "hosts", "resolv.conf", "nginx"],
            "/var/log": ["auth.log", "syslog", "nginx_access.log"]
        }

        while self.running and not channel.closed:
            try:
                data = channel.recv(1024)
                if not data:
                    break
            except Exception:
                break

            for char in data.decode("utf-8", errors="ignore"):
                if char in ("\r", "\n"):
                    channel.sendall("\r\n")
                    raw_cmd = buf.strip()
                    buf = ""
                    if not raw_cmd:
                        channel.sendall(f"root@{hostname}:{cwd}# ")
                        continue

                    clean_cmd = self.guard.sanitize_input(raw_cmd)
                    transcript_lines.append(f"[CMD] {clean_cmd}")

                    if clean_cmd in ("exit", "quit", "logout"):
                        channel.sendall("logout\r\n")
                        channel.close()
                        break

                    # Dispatch simulated command execution
                    response = self._execute_fake_cmd(clean_cmd, cwd, fake_files)
                    if response:
                        channel.sendall(response.replace("\n", "\r\n") + "\r\n")

                    channel.sendall(f"root@{hostname}:{cwd}# ")
                elif char in ("\x08", "\x7f"):  # Backspace
                    if len(buf) > 0:
                        buf = buf[:-1]
                        channel.sendall("\b \b")
                else:
                    buf += char
                    channel.sendall(char)

        ended_at = datetime.now(timezone.utc).isoformat()
        full_transcript = "\n".join(transcript_lines)

        session = SessionModel(
            id=session_id,
            protocol=ProtocolEnum.SSH,
            source_ip=client_ip,
            started_at=started_at,
            ended_at=ended_at,
            raw_transcript=full_transcript,
            status=SessionStatusEnum.CLOSED,
        )

        self.db.insert_session(session)
        if self.on_session_complete_cb:
            self.on_session_complete_cb(session)

    def _execute_fake_cmd(self, cmd: str, cwd: str, fake_files: dict) -> str:
        parts = cmd.split()
        cmd_base = parts[0] if parts else ""

        if cmd_base == "ls":
            files = fake_files.get(cwd, ["backup.tar.gz", "deploy.sh", "id_rsa"])
            if "-la" in parts or "-l" in parts:
                lines = ["total 24", "drwx------ 2 root root 4096 Oct 12 10:14 .", "drwxr-xr-x 18 root root 4096 Oct 12 10:10 .."]
                for f in files:
                    lines.append(f"-rw-r--r-- 1 root root 1284 Oct 12 10:14 {f}")
                return "\n".join(lines)
            return "  ".join(files)

        elif cmd_base == "pwd":
            return cwd

        elif cmd_base == "whoami":
            return "root"

        elif cmd_base == "id":
            return "uid=0(root) gid=0(root) groups=0(root)"

        elif cmd_base == "uname":
            return "Linux prod-db-master-01 5.15.0-88-generic #98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux"

        elif cmd_base == "cat":
            if len(parts) > 1 and parts[1] == "/etc/passwd":
                return "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nadmin:x:1000:1000:Admin:/home/admin:/bin/bash"
            elif len(parts) > 1 and "shadow" in parts[1]:
                return "cat: /etc/shadow: Permission denied"
            return f"cat: {parts[1] if len(parts) > 1 else ''}: No such file or directory"

        elif cmd_base in ("curl", "wget"):
            target = parts[1] if len(parts) > 1 else "http://malicious-c2.top/shell.sh"
            return f"--{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}--  {target}\nResolving malicious-c2.top... 192.168.10.5\nConnecting to malicious-c2.top|192.168.10.5|:80... connected.\nHTTP request sent, awaiting response... 200 OK\nLength: 4096 (4.0K) [text/x-sh]\nSaving to: 'payload.sh'\n\npayload.sh           100%[===================>]   4.00K  --.-KB/s    in 0.001s\n"

        elif cmd_base == "cd":
            return ""

        elif cmd_base in ("history", "history -c"):
            return "    1  ls -la\n    2  w\n    3  systemctl status nginx\n    4  cat /etc/passwd"

        return f"bash: {cmd_base}: command not found"
