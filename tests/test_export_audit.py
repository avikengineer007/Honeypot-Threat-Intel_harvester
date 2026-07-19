import json
import sqlite3
import pytest
from core.database import DatabaseManager
from core.models import IPIntelSummaryModel, IOCModel, IOCTypeEnum, AuditEventTypeEnum
from core.audit import AuditLogger
from feed.exporter import ThreatIntelExporter
from feed.sentrywatch import SentrywatchHook
from config import config

def test_feed_exporters(tmp_path):
    ip_sum = IPIntelSummaryModel(
        ip="198.51.100.42",
        first_seen="2026-07-19T00:00:00",
        last_seen="2026-07-19T01:00:00",
        session_count=5,
        ttp_counts={"known_cve_probe": 3, "recon_scan": 2},
        ioc_severity_score=85,
        pushed_to_sentrywatch=True
    )
    iocs = [IOCModel(session_id="s1", ioc_type=IOCTypeEnum.PATH, value="http_path:/.env")]

    # Test STIX-lite export
    stix_json = ThreatIntelExporter.export_stix_lite([ip_sum], iocs)
    stix_data = json.loads(stix_json)
    assert stix_data["type"] == "bundle"
    assert len(stix_data["objects"]) == 1
    assert stix_data["objects"][0]["pattern"] == "[ipv4-addr:value = '198.51.100.42']"

    # Test CSV export
    csv_text = ThreatIntelExporter.export_csv([ip_sum], iocs)
    assert "198.51.100.42" in csv_text
    assert "85" in csv_text

def test_sentrywatch_integration_hook(tmp_path):
    db_path = str(tmp_path / "honeypot.db")
    sw_db_path = str(tmp_path / "sentrywatch.db")
    config.sentrywatch_db_path = sw_db_path
    config.sentrywatch_hook_enabled = True
    config.sentrywatch_severity_threshold = 70

    db = DatabaseManager(db_path)
    hook = SentrywatchHook(db)

    summary = IPIntelSummaryModel(
        ip="203.0.113.99",
        first_seen="2026-07-19T00:00:00",
        last_seen="2026-07-19T01:00:00",
        session_count=10,
        ttp_counts={"web_shell_attempt": 2},
        ioc_severity_score=90
    )

    success, msg = hook.push_ip(summary)
    assert success is True
    assert "Successfully pushed" in msg

    # Verify pre-seeded reputation in Sentrywatch SQLite DB
    conn = sqlite3.connect(sw_db_path)
    cursor = conn.cursor()
    row = cursor.execute("SELECT reputation_score, source FROM ip_reputation WHERE ip='203.0.113.99'").fetchone()
    assert row is not None
    assert row[0] == -90
    assert row[1] == "honeypot_harvester"

def test_hash_chain_audit_integrity(tmp_path):
    db_path = str(tmp_path / "audit_test.db")
    db = DatabaseManager(db_path)
    logger = AuditLogger(db)

    logger.log_event(AuditEventTypeEnum.SESSION_CAPTURE, {"ip": "1.1.1.1"})
    logger.log_event(AuditEventTypeEnum.IOC_EXTRACTION, {"count": 3})
    logger.log_event(AuditEventTypeEnum.CLASSIFICATION, {"ttp": "recon_scan"})

    events = db.get_all_audit_events()
    is_valid, count, reason = AuditLogger.verify_chain(events)
    assert is_valid is True
    assert count == 3

    # Tamper with event payload in database
    conn = db._get_connection()
    conn.execute("UPDATE audit_log SET payload = '{\"tampered\": true}' WHERE rowid = 2")
    conn.commit()

    tampered_events = db.get_all_audit_events()
    is_valid_tamp, count_tamp, reason_tamp = AuditLogger.verify_chain(tampered_events)
    assert is_valid_tamp is False
    assert "discrepancy" in reason_tamp or "mismatch" in reason_tamp

def test_database_stats_overview(tmp_path):
    db_path = str(tmp_path / "stats_test.db")
    db = DatabaseManager(db_path)
    stats = db.get_stats_overview()
    assert "total_sessions" in stats
    assert "total_ips" in stats
    assert "total_iocs" in stats
    assert stats["total_sessions"] == 0
