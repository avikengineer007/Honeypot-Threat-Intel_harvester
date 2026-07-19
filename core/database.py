import sqlite3
import json
import os
from pathlib import Path
from typing import List, Optional, Dict, Any
from core.models import (
    SessionModel, IOCModel, TTPClassificationModel,
    IPIntelSummaryModel, AuditEventModel, ProtocolEnum,
    SessionStatusEnum, IOCTypeEnum, TTPCategoryEnum,
    ClassificationMethodEnum, ConfidenceEnum, AuditEventTypeEnum
)

class DatabaseManager:
    def __init__(self, db_path: str):
        self.db_path = db_path
        Path(os.path.dirname(self.db_path)).mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            
            # 1. sessions
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                id TEXT PRIMARY KEY,
                protocol TEXT NOT NULL,
                source_ip TEXT NOT NULL,
                started_at TEXT NOT NULL,
                ended_at TEXT,
                raw_transcript TEXT NOT NULL,
                status TEXT NOT NULL
            );
            """)

            # 2. iocs
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS iocs (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                value TEXT NOT NULL,
                extracted_at TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );
            """)

            # 3. ttp_classifications
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS ttp_classifications (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL,
                ttp_category TEXT NOT NULL,
                method TEXT NOT NULL,
                rule_id TEXT,
                llm_rationale TEXT,
                confidence TEXT NOT NULL,
                FOREIGN KEY(session_id) REFERENCES sessions(id) ON DELETE CASCADE
            );
            """)

            # 4. ip_intel_summary
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS ip_intel_summary (
                ip TEXT PRIMARY KEY,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                session_count INTEGER NOT NULL DEFAULT 0,
                ttp_counts TEXT NOT NULL DEFAULT '{}',
                ioc_severity_score INTEGER NOT NULL DEFAULT 0,
                pushed_to_sentrywatch INTEGER NOT NULL DEFAULT 0,
                pushed_at TEXT
            );
            """)

            # 5. audit_log
            cursor.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                this_hash TEXT NOT NULL
            );
            """)

            conn.commit()

    # --- Session Operations ---
    def insert_session(self, session: SessionModel):
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO sessions (id, protocol, source_ip, started_at, ended_at, raw_transcript, status)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session.id,
                    session.protocol.value if isinstance(session.protocol, ProtocolEnum) else session.protocol,
                    session.source_ip,
                    session.started_at,
                    session.ended_at,
                    session.raw_transcript,
                    session.status.value if isinstance(session.status, SessionStatusEnum) else session.status,
                ),
            )
            conn.commit()

    def update_session(self, session: SessionModel):
        with self._get_connection() as conn:
            conn.execute(
                """
                UPDATE sessions
                SET ended_at = ?, raw_transcript = ?, status = ?
                WHERE id = ?
                """,
                (
                    session.ended_at,
                    session.raw_transcript,
                    session.status.value if isinstance(session.status, SessionStatusEnum) else session.status,
                    session.id,
                ),
            )
            conn.commit()

    def get_session(self, session_id: str) -> Optional[SessionModel]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                return None
            return SessionModel(
                id=row["id"],
                protocol=ProtocolEnum(row["protocol"]),
                source_ip=row["source_ip"],
                started_at=row["started_at"],
                ended_at=row["ended_at"],
                raw_transcript=row["raw_transcript"],
                status=SessionStatusEnum(row["status"]),
            )

    def get_all_sessions(self, limit: int = 100) -> List[SessionModel]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM sessions ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                SessionModel(
                    id=row["id"],
                    protocol=ProtocolEnum(row["protocol"]),
                    source_ip=row["source_ip"],
                    started_at=row["started_at"],
                    ended_at=row["ended_at"],
                    raw_transcript=row["raw_transcript"],
                    status=SessionStatusEnum(row["status"]),
                )
                for row in rows
            ]

    # --- IOC Operations ---
    def insert_iocs(self, iocs: List[IOCModel]):
        with self._get_connection() as conn:
            for ioc in iocs:
                conn.execute(
                    """
                    INSERT INTO iocs (id, session_id, ioc_type, value, extracted_at)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        ioc.id,
                        ioc.session_id,
                        ioc.ioc_type.value if isinstance(ioc.ioc_type, IOCTypeEnum) else ioc.ioc_type,
                        ioc.value,
                        ioc.extracted_at,
                    ),
                )
            conn.commit()

    def get_iocs_for_session(self, session_id: str) -> List[IOCModel]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM iocs WHERE session_id = ?", (session_id,)).fetchall()
            return [
                IOCModel(
                    id=row["id"],
                    session_id=row["session_id"],
                    ioc_type=IOCTypeEnum(row["ioc_type"]),
                    value=row["value"],
                    extracted_at=row["extracted_at"],
                )
                for row in rows
            ]

    def get_all_iocs(self, limit: int = 500) -> List[IOCModel]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM iocs ORDER BY extracted_at DESC LIMIT ?", (limit,)
            ).fetchall()
            return [
                IOCModel(
                    id=row["id"],
                    session_id=row["session_id"],
                    ioc_type=IOCTypeEnum(row["ioc_type"]),
                    value=row["value"],
                    extracted_at=row["extracted_at"],
                )
                for row in rows
            ]

    # --- TTP Classification Operations ---
    def insert_ttp_classification(self, classification: TTPClassificationModel):
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO ttp_classifications (id, session_id, ttp_category, method, rule_id, llm_rationale, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    classification.id,
                    classification.session_id,
                    classification.ttp_category.value if isinstance(classification.ttp_category, TTPCategoryEnum) else classification.ttp_category,
                    classification.method.value if isinstance(classification.method, ClassificationMethodEnum) else classification.method,
                    classification.rule_id,
                    classification.llm_rationale,
                    classification.confidence.value if isinstance(classification.confidence, ConfidenceEnum) else classification.confidence,
                ),
            )
            conn.commit()

    def get_ttp_for_session(self, session_id: str) -> Optional[TTPClassificationModel]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM ttp_classifications WHERE session_id = ?", (session_id,)).fetchone()
            if not row:
                return None
            return TTPClassificationModel(
                id=row["id"],
                session_id=row["session_id"],
                ttp_category=TTPCategoryEnum(row["ttp_category"]),
                method=ClassificationMethodEnum(row["method"]),
                rule_id=row["rule_id"],
                llm_rationale=row["llm_rationale"],
                confidence=ConfidenceEnum(row["confidence"]),
            )

    # --- IP Intel Summary Operations ---
    def upsert_ip_summary(self, summary: IPIntelSummaryModel):
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO ip_intel_summary (ip, first_seen, last_seen, session_count, ttp_counts, ioc_severity_score, pushed_to_sentrywatch, pushed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    last_seen = excluded.last_seen,
                    session_count = excluded.session_count,
                    ttp_counts = excluded.ttp_counts,
                    ioc_severity_score = excluded.ioc_severity_score,
                    pushed_to_sentrywatch = excluded.pushed_to_sentrywatch,
                    pushed_at = excluded.pushed_at
                """,
                (
                    summary.ip,
                    summary.first_seen,
                    summary.last_seen,
                    summary.session_count,
                    json.dumps(summary.ttp_counts),
                    summary.ioc_severity_score,
                    1 if summary.pushed_to_sentrywatch else 0,
                    summary.pushed_at,
                ),
            )
            conn.commit()

    def get_ip_summary(self, ip: str) -> Optional[IPIntelSummaryModel]:
        with self._get_connection() as conn:
            row = conn.execute("SELECT * FROM ip_intel_summary WHERE ip = ?", (ip,)).fetchone()
            if not row:
                return None
            return IPIntelSummaryModel(
                ip=row["ip"],
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                session_count=row["session_count"],
                ttp_counts=json.loads(row["ttp_counts"]) if row["ttp_counts"] else {},
                ioc_severity_score=row["ioc_severity_score"],
                pushed_to_sentrywatch=bool(row["pushed_to_sentrywatch"]),
                pushed_at=row["pushed_at"],
            )

    def get_all_ip_summaries(self, limit: int = 200) -> List[IPIntelSummaryModel]:
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM ip_intel_summary ORDER BY session_count DESC, ioc_severity_score DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [
                IPIntelSummaryModel(
                    ip=row["ip"],
                    first_seen=row["first_seen"],
                    last_seen=row["last_seen"],
                    session_count=row["session_count"],
                    ttp_counts=json.loads(row["ttp_counts"]) if row["ttp_counts"] else {},
                    ioc_severity_score=row["ioc_severity_score"],
                    pushed_to_sentrywatch=bool(row["pushed_to_sentrywatch"]),
                    pushed_at=row["pushed_at"],
                )
                for row in rows
            ]

    # --- Audit Log Operations ---
    def insert_audit_event(self, event: AuditEventModel):
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_log (id, timestamp, event_type, payload, prev_hash, this_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    event.id,
                    event.timestamp,
                    event.event_type.value if isinstance(event.event_type, AuditEventTypeEnum) else event.event_type,
                    json.dumps(event.payload),
                    event.prev_hash,
                    event.this_hash,
                ),
            )
            conn.commit()

    def get_latest_audit_event(self) -> Optional[AuditEventModel]:
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT * FROM audit_log ORDER BY rowid DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            return AuditEventModel(
                id=row["id"],
                timestamp=row["timestamp"],
                event_type=AuditEventTypeEnum(row["event_type"]),
                payload=json.loads(row["payload"]),
                prev_hash=row["prev_hash"],
                this_hash=row["this_hash"],
            )

    def get_all_audit_events(self) -> List[AuditEventModel]:
        with self._get_connection() as conn:
            rows = conn.execute("SELECT * FROM audit_log ORDER BY rowid ASC").fetchall()
            return [
                AuditEventModel(
                    id=row["id"],
                    timestamp=row["timestamp"],
                    event_type=AuditEventTypeEnum(row["event_type"]),
                    payload=json.loads(row["payload"]),
                    prev_hash=row["prev_hash"],
                    this_hash=row["this_hash"],
                )
                for row in rows
            ]

    # --- Aggregations & Metrics ---
    def get_stats_overview(self) -> Dict[str, Any]:
        with self._get_connection() as conn:
            total_sessions = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            total_ips = conn.execute("SELECT COUNT(*) FROM ip_intel_summary").fetchone()[0]
            total_iocs = conn.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
            pushed_count = conn.execute(
                "SELECT COUNT(*) FROM ip_intel_summary WHERE pushed_to_sentrywatch = 1"
            ).fetchone()[0]

            ttp_rows = conn.execute(
                "SELECT ttp_category, COUNT(*) as cnt FROM ttp_classifications GROUP BY ttp_category"
            ).fetchall()
            ttp_dist = {r["ttp_category"]: r["cnt"] for r in ttp_rows}

            return {
                "total_sessions": total_sessions,
                "total_ips": total_ips,
                "total_iocs": total_iocs,
                "pushed_to_sentrywatch": pushed_count,
                "ttp_distribution": ttp_dist,
            }
