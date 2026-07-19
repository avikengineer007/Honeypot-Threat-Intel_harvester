import argparse
import asyncio
import sys
import os
from pathlib import Path

from config import config
from core.database import DatabaseManager
from core.models import SessionModel
from core.audit import AuditLogger
from services.manager import HoneypotManager
from analytics.ioc_extractor import IOCExtractor
from analytics.ttp_classifier import TTPClassifier
from analytics.severity import SeverityCalculator
from feed.exporter import ThreatIntelExporter
from feed.sentrywatch import SentrywatchHook
from ui.app import HoneypotTUIApp

def run_analytics_pipeline(session: SessionModel, db: DatabaseManager):
    """
    Automated pipeline executed when a new honeypot session completes.
    """
    # 1. Extract IOCs
    iocs = IOCExtractor.extract(session)
    if iocs:
        db.insert_iocs(iocs)

    # 2. Classify TTP
    classification = TTPClassifier.classify(session, iocs)
    db.insert_ttp_classification(classification)

    # 3. Update IP Intel Summary
    existing_sum = db.get_ip_summary(session.source_ip)
    first_seen = existing_sum.first_seen if existing_sum else session.started_at
    session_count = (existing_sum.session_count + 1) if existing_sum else 1
    
    ttp_counts = existing_sum.ttp_counts.copy() if existing_sum else {}
    cat_val = classification.ttp_category.value
    ttp_counts[cat_val] = ttp_counts.get(cat_val, 0) + 1

    all_iocs = db.get_iocs_for_session(session.id)
    severity_score = SeverityCalculator.calculate_score(session_count, ttp_counts, all_iocs)

    pushed = existing_sum.pushed_to_sentrywatch if existing_sum else False
    pushed_at = existing_sum.pushed_at if existing_sum else None

    from core.models import IPIntelSummaryModel
    ip_summary = IPIntelSummaryModel(
        ip=session.source_ip,
        first_seen=first_seen,
        last_seen=session.ended_at or session.started_at,
        session_count=session_count,
        ttp_counts=ttp_counts,
        ioc_severity_score=severity_score,
        pushed_to_sentrywatch=pushed,
        pushed_at=pushed_at
    )
    db.upsert_ip_summary(ip_summary)

    # 4. Optional Sentrywatch Hook Check
    if config.sentrywatch_hook_enabled and severity_score >= config.sentrywatch_severity_threshold:
        hook = SentrywatchHook(db)
        hook.push_ip(ip_summary)


async def main_run(db: DatabaseManager, no_tui: bool = False):
    pipeline_cb = lambda sess: run_analytics_pipeline(sess, db)
    manager = HoneypotManager(db, analytics_pipeline_cb=pipeline_cb)

    print(f"[+] Starting SSH Honeypot on {config.ssh_host}:{config.ssh_port}...")
    print(f"[+] Starting HTTP Honeypot on {config.http_host}:{config.http_port}...")

    manager.start_ssh()
    await manager.start_http()

    print("[+] Honeypot services active. Press Ctrl+C to stop.")

    if not no_tui:
        app = HoneypotTUIApp(db, get_manager_status_cb=manager.get_status)
        try:
            app.run()
        except KeyboardInterrupt:
            pass
    else:
        try:
            while True:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            pass

    print("\n[-] Shutting down honeypot services...")
    await manager.stop_all()
    print("[+] Stopped.")


def main():
    parser = argparse.ArgumentParser(description="Honeypot + Threat Intel Harvester CLI")
    subparsers = parser.add_subparsers(dest="command", help="Sub-command to execute")

    # Command: run
    run_parser = subparsers.add_parser("run", help="Start honeypot decoy services and Terminal UI")
    run_parser.add_argument("--no-tui", action="store_true", help="Run services in headless background mode without TUI")

    # Command: query
    query_parser = subparsers.add_parser("query", help="Query captured sessions and IOC feed")
    query_parser.add_argument("--ip", type=str, help="Filter by attacker IP address")
    query_parser.add_argument("--limit", type=int, default=20, help="Max results to return")

    # Command: export
    export_parser = subparsers.add_parser("export", help="Export threat intel feed")
    export_parser.add_argument("--format", choices=["json", "csv", "stix"], default="json", help="Feed export format")
    export_parser.add_argument("--output", type=str, help="Output filepath")

    # Command: audit-verify
    subparsers.add_parser("audit-verify", help="Verify SHA-256 hash-chain audit log integrity")

    # Command: sentrywatch-push
    subparsers.add_parser("sentrywatch-push", help="Trigger push of high-severity IPs to Sentrywatch")

    # Command: config
    subparsers.add_parser("config", help="Display current active configuration")

    args = parser.parse_args()

    db = DatabaseManager(config.db_path)

    if args.command == "run" or not args.command:
        no_tui = getattr(args, "no_tui", False)
        asyncio.run(main_run(db, no_tui=no_tui))

    elif args.command == "query":
        if args.ip:
            summary = db.get_ip_summary(args.ip)
            if summary:
                print(f"IP: {summary.ip}")
                print(f"  First Seen: {summary.first_seen}")
                print(f"  Last Seen:  {summary.last_seen}")
                print(f"  Sessions:   {summary.session_count}")
                print(f"  Severity:   {summary.ioc_severity_score}/100")
                print(f"  TTPs:       {summary.ttp_counts}")
                print(f"  Pushed to Sentrywatch: {summary.pushed_to_sentrywatch}")
            else:
                print(f"No records found for IP {args.ip}")
        else:
            summaries = db.get_all_ip_summaries(limit=args.limit)
            print(f"Found {len(summaries)} attacker IP summaries:")
            for s in summaries:
                print(f" - {s.ip:<16} | Sessions: {s.session_count:<3} | Score: {s.ioc_severity_score:<3}/100 | TTPs: {s.ttp_counts}")

    elif args.command == "export":
        summaries = db.get_all_ip_summaries(limit=500)
        iocs = db.get_all_iocs(limit=1000)

        if args.format == "csv":
            content = ThreatIntelExporter.export_csv(summaries, iocs)
        elif args.format == "stix":
            content = ThreatIntelExporter.export_stix_lite(summaries, iocs)
        else:
            content = ThreatIntelExporter.export_json(summaries, iocs)

        if args.output:
            ThreatIntelExporter.save_to_file(content, args.output)
            print(f"[+] Feed exported successfully to {args.output}")
        else:
            print(content)

    elif args.command == "audit-verify":
        events = db.get_all_audit_events()
        is_valid, count, reason = AuditLogger.verify_chain(events)
        if is_valid:
            print(f"[OK] Audit log hash-chain VALIDATED ({count} events verified intact).")
        else:
            print(f"[FAIL] AUDIT LOG TAMPERING DETECTED! {reason}")

    elif args.command == "sentrywatch-push":
        hook = SentrywatchHook(db)
        results = hook.sync_all_high_severity_ips()
        for r in results:
            print(f"[*] {r}")

    elif args.command == "config":
        print(f"DB Path: {config.db_path}")
        print(f"SSH Host/Port: {config.ssh_host}:{config.ssh_port}")
        print(f"HTTP Host/Port: {config.http_host}:{config.http_port}")
        print(f"Bait Endpoints: {config.bait_endpoints}")
        print(f"Sentrywatch Hook Enabled: {config.sentrywatch_hook_enabled}")
        print(f"Sentrywatch Threshold: {config.sentrywatch_severity_threshold}")

if __name__ == "__main__":
    main()
