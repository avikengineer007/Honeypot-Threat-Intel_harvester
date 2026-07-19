import asyncio
import threading
from typing import Dict, Any, Optional
from core.database import DatabaseManager
from core.audit import AuditLogger
from core.models import SessionModel, AuditEventTypeEnum
from services.ssh_honeypot import SSHHoneypotServer
from services.http_honeypot import HTTPHoneypotServer
from config import config

class HoneypotManager:
    def __init__(self, db_manager: DatabaseManager, analytics_pipeline_cb: Optional[Any] = None):
        self.db = db_manager
        self.audit_logger = AuditLogger(db_manager)
        self.analytics_pipeline_cb = analytics_pipeline_cb
        
        self.ssh_server = SSHHoneypotServer(
            db_manager=self.db,
            on_session_complete_cb=self._on_session_complete
        )
        self.http_server = HTTPHoneypotServer(
            db_manager=self.db,
            on_session_complete_cb=self._on_session_complete
        )
        
        self.ssh_active = False
        self.http_active = False

    def _on_session_complete(self, session: SessionModel):
        # Audit log entry for raw session capture
        self.audit_logger.log_event(
            AuditEventTypeEnum.SESSION_CAPTURE,
            {
                "session_id": session.id,
                "protocol": session.protocol.value,
                "source_ip": session.source_ip,
                "started_at": session.started_at,
            }
        )

        # Trigger downstream IOC extraction, TTP classification, and IP intel update
        if self.analytics_pipeline_cb:
            try:
                self.analytics_pipeline_cb(session)
            except Exception as e:
                print(f"[!] Analytics pipeline error for session {session.id}: {e}")

    def start_ssh(self):
        try:
            self.ssh_server.start(config.ssh_host, config.ssh_port)
            self.ssh_active = True
        except Exception as e:
            print(f"[!] Error starting SSH honeypot: {e}")
            self.ssh_active = False

    async def start_http(self):
        try:
            await self.http_server.start(config.http_host, config.http_port)
            self.http_active = True
        except Exception as e:
            print(f"[!] Error starting HTTP honeypot: {e}")
            self.http_active = False

    async def start_all(self):
        self.start_ssh()
        await self.start_http()

    async def stop_all(self):
        self.ssh_server.stop()
        self.ssh_active = False
        await self.http_server.stop()
        self.http_active = False

    def get_status(self) -> Dict[str, Any]:
        return {
            "ssh": {
                "active": self.ssh_active,
                "host": config.ssh_host,
                "port": config.ssh_port,
            },
            "http": {
                "active": self.http_active,
                "host": config.http_host,
                "port": config.http_port,
            },
            "sentrywatch_hook_enabled": config.sentrywatch_hook_enabled,
        }
