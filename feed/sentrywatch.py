import sqlite3
import os
from datetime import datetime, timezone
from typing import Optional, List, Tuple
from core.models import IPIntelSummaryModel, AuditEventTypeEnum
from core.database import DatabaseManager
from core.audit import AuditLogger
from config import config

class SentrywatchHook:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.audit_logger = AuditLogger(db_manager)

    def is_target_available(self) -> bool:
        sentrywatch_db = config.sentrywatch_db_path
        return os.path.exists(sentrywatch_db) or os.path.exists(os.path.dirname(sentrywatch_db))

    def push_ip(self, summary: IPIntelSummaryModel) -> Tuple[bool, str]:
        """
        Pushes a high-severity IP into Sentrywatch's ip_reputation table as a pre-seeded
        negative reputation entry. Preserves singular point-of-enforcement authority.
        """
        if not config.sentrywatch_hook_enabled:
            return False, "Sentrywatch integration hook is currently disabled in configuration."

        if summary.ioc_severity_score < config.sentrywatch_severity_threshold:
            return False, f"IP severity score ({summary.ioc_severity_score}) below threshold ({config.sentrywatch_severity_threshold})."

        target_db_path = config.sentrywatch_db_path
        os.makedirs(os.path.dirname(os.path.abspath(target_db_path)), exist_ok=True)

        try:
            conn = sqlite3.connect(target_db_path)
            with conn:
                conn.execute("""
                CREATE TABLE IF NOT EXISTS ip_reputation (
                    ip TEXT PRIMARY KEY,
                    reputation_score INTEGER NOT NULL,
                    source TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """)
                
                # Pre-seed negative reputation score (-1 * ioc_severity_score)
                rep_score = -1 * summary.ioc_severity_score
                now_str = datetime.now(timezone.utc).isoformat()

                conn.execute(
                    """
                    INSERT INTO ip_reputation (ip, reputation_score, source, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(ip) DO UPDATE SET
                        reputation_score = excluded.reputation_score,
                        updated_at = excluded.updated_at
                    """,
                    (summary.ip, rep_score, "honeypot_harvester", now_str)
                )

            # Update local state
            summary.pushed_to_sentrywatch = True
            summary.pushed_at = now_str
            self.db.upsert_ip_summary(summary)

            # Log audit event
            self.audit_logger.log_event(
                AuditEventTypeEnum.SENTRYWATCH_PUSH,
                {
                    "ip": summary.ip,
                    "severity_score": summary.ioc_severity_score,
                    "reputation_score": rep_score,
                    "target_db": target_db_path,
                }
            )
            return True, f"Successfully pushed IP {summary.ip} (score {rep_score}) to Sentrywatch."

        except Exception as e:
            return False, f"Failed to push to Sentrywatch DB: {str(e)}"

    def sync_all_high_severity_ips(self) -> List[str]:
        """
        Syncs all local IPs meeting severity threshold to Sentrywatch.
        """
        results = []
        if not config.sentrywatch_hook_enabled:
            return ["Integration hook disabled."]

        summaries = self.db.get_all_ip_summaries(limit=500)
        for s in summaries:
            if s.ioc_severity_score >= config.sentrywatch_severity_threshold:
                success, msg = self.push_ip(s)
                results.append(msg)
        return results

