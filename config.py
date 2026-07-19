import os
from pathlib import Path
from typing import List, Dict, Any
from pydantic import BaseModel, Field

BASE_DIR = Path(__file__).resolve().parent

class Config(BaseModel):
    # System & Database
    db_path: str = Field(default=str(BASE_DIR / "data" / "honeypot.db"))
    audit_log_path: str = Field(default=str(BASE_DIR / "data" / "audit.log"))
    
    # Honeypot Decoy Services
    ssh_host: str = Field(default="0.0.0.0")
    ssh_port: int = Field(default=2222)
    ssh_banner: str = Field(default="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6")
    ssh_hostname: str = Field(default="prod-db-master-01")
    
    http_host: str = Field(default="0.0.0.0")
    http_port: int = Field(default=8080)
    http_server_header: str = Field(default="nginx/1.18.0 (Ubuntu)")
    
    bait_endpoints: List[str] = Field(
        default=[
            "/wp-login.php",
            "/.env",
            "/admin",
            "/wp-admin/",
            "/phpmyadmin",
            "/.git/config",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/actuator/env",
            "/api/v1/auth",
            "/shell.php",
            "/cve-2021-44228",
            "/solr/admin/info/system",
        ]
    )

    # CVE Path and Payload Signatures for Deterministic Classification
    cve_signatures: Dict[str, List[str]] = Field(
        default={
            "CVE-2021-44228": ["jndi:ldap:", "jndi:rmi:", "${jndi:"],
            "CVE-2017-5638": ["%{", "multipart/form-data"],
            "CVE-2019-19781": ["/vpn/../vpns/cfg/smb.conf"],
            "CVE-2020-3452": ["+CSCOE+/portal_inc.lua"],
            "PHPUnit Remote Code Exec": ["/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"],
            "Spring Boot Actuator Exploit": ["/actuator/env", "/actuator/heapdump"],
            "Env File Exposure": ["/.env"],
            "Git Repo Disclosure": ["/.git/config"],
        }
    )

    # Thresholds & Scoring
    credential_stuffing_threshold: int = Field(default=5, description="Distinct login attempts in 1 minute")
    sentrywatch_hook_enabled: bool = Field(default=False)
    sentrywatch_severity_threshold: int = Field(default=70)
    sentrywatch_db_path: str = Field(default=str(BASE_DIR.parent / "sentrywatch" / "sentrywatch.db"))

    # Claude Advisory Fallback
    anthropic_api_key: str = Field(default_factory=lambda: os.getenv("ANTHROPIC_API_KEY", ""))
    claude_model: str = Field(default="claude-3-5-sonnet-20241022")

config = Config()
