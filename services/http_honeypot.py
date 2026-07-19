import asyncio
import json
import uuid
from datetime import datetime, timezone
from typing import Callable, Optional
from aiohttp import web

from core.models import SessionModel, ProtocolEnum, SessionStatusEnum
from core.database import DatabaseManager
from core.isolation import SandboxGuard
from config import config

class HTTPHoneypotServer:
    def __init__(self, db_manager: DatabaseManager, on_session_complete_cb: Optional[Callable] = None):
        self.db = db_manager
        self.on_session_complete_cb = on_session_complete_cb
        self.guard = SandboxGuard()
        self.app = web.Application()
        self.runner: Optional[web.AppRunner] = None
        self.site: Optional[web.TCPSite] = None
        self._setup_routes()

    def _setup_routes(self):
        # Catch-all route to intercept all paths and HTTP methods
        self.app.router.add_route("*", "/{tail:.*}", self._handle_request)

    async def _handle_request(self, request: web.Request) -> web.Response:
        client_ip = request.remote or "127.0.0.1"

        # Check rate limit
        if self.guard.is_rate_limited(client_ip):
            return web.Response(status=429, text="Too Many Requests")

        started_at = datetime.now(timezone.utc).isoformat()
        session_id = str(uuid.uuid4())

        # Read request body safely
        try:
            body_bytes = await request.read()
            body_text = body_bytes.decode("utf-8", errors="replace")
        except Exception:
            body_text = ""

        clean_body = self.guard.sanitize_input(body_text)
        path = request.path
        method = request.method
        headers_dict = dict(request.headers)

        transcript_dict = {
            "method": method,
            "path": path,
            "query_string": request.query_string,
            "headers": headers_dict,
            "body": clean_body,
            "user_agent": headers_dict.get("User-Agent", ""),
        }

        full_transcript = json.dumps(transcript_dict, indent=2)
        ended_at = datetime.now(timezone.utc).isoformat()

        session = SessionModel(
            id=session_id,
            protocol=ProtocolEnum.HTTP,
            source_ip=client_ip,
            started_at=started_at,
            ended_at=ended_at,
            raw_transcript=full_transcript,
            status=SessionStatusEnum.CLOSED,
        )

        # Offload session storage and analytics pipeline completely to background thread
        loop = asyncio.get_running_loop()
        loop.run_in_executor(None, self._process_session_background, session)

        # Return decoy response instantaneously
        return self._generate_decoy_response(path)

    def _process_session_background(self, session: SessionModel):
        try:
            self.db.insert_session(session)
            if self.on_session_complete_cb:
                if asyncio.iscoroutinefunction(self.on_session_complete_cb):
                    asyncio.run(self.on_session_complete_cb(session))
                else:
                    self.on_session_complete_cb(session)
        except Exception as e:
            print(f"[!] Session processing error: {e}")

    def _generate_decoy_response(self, path: str) -> web.Response:
        headers = {"Server": config.http_server_header}

        if path in ("/.env", "/.env.local", "/config.env"):
            content = "APP_ENV=production\nDB_HOST=127.0.0.1\nDB_USER=admin\nDB_PASSWORD=P@ssw0rd2024!\nAWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n"
            return web.Response(text=content, content_type="text/plain", headers=headers)

        elif path in ("/wp-login.php", "/wp-admin/"):
            content = "<html><head><title>WordPress Log In</title></head><body><form id='loginform'><input type='text' name='log'/><input type='password' name='pwd'/></form></body></html>"
            return web.Response(text=content, content_type="text/html", headers=headers)

        elif path.startswith("/.git"):
            content = "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = git@github.com:company/production-backend.git\n"
            return web.Response(text=content, content_type="text/plain", headers=headers)

        elif path in ("/actuator/env", "/actuator/health"):
            content = json.dumps({"status": "UP", "activeProfiles": ["production"], "propertySources": []})
            return web.Response(text=content, content_type="application/json", headers=headers)

        elif "phpmyadmin" in path.lower():
            content = "<html><head><title>phpMyAdmin</title></head><body><h1>phpMyAdmin 5.2.0</h1></body></html>"
            return web.Response(text=content, content_type="text/html", headers=headers)

        # Default 404 response
        return web.Response(
            status=404,
            text="<html><head><title>404 Not Found</title></head><body><h1>404 Not Found</h1></body></html>",
            content_type="text/html",
            headers=headers,
        )

    async def start(self, host: str = config.http_host, port: int = config.http_port):
        self.runner = web.AppRunner(self.app)
        await self.runner.setup()
        self.site = web.TCPSite(self.runner, host, port)
        await self.site.start()

    async def stop(self):
        if self.runner:
            await self.runner.cleanup()
