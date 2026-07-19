import json
import csv
import io
import uuid
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from core.models import IPIntelSummaryModel, IOCModel

class ThreatIntelExporter:
    @staticmethod
    def export_json(ip_summaries: List[IPIntelSummaryModel], iocs: List[IOCModel]) -> str:
        data = {
            "generator": "Honeypot + Threat Intel Harvester",
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "indicator_count": len(ip_summaries),
            "threat_intel_feed": [
                {
                    "ip": summary.ip,
                    "first_seen": summary.first_seen,
                    "last_seen": summary.last_seen,
                    "session_count": summary.session_count,
                    "severity_score": summary.ioc_severity_score,
                    "ttp_distribution": summary.ttp_counts,
                    "pushed_to_sentrywatch": summary.pushed_to_sentrywatch,
                    "associated_iocs": [
                        {"type": i.ioc_type.value, "value": i.value, "extracted_at": i.extracted_at}
                        for i in iocs if summary.ip in i.value or i.session_id # basic match
                    ][:10]
                }
                for summary in ip_summaries
            ]
        }
        return json.dumps(data, indent=2)

    @staticmethod
    def export_csv(ip_summaries: List[IPIntelSummaryModel], iocs: List[IOCModel]) -> str:
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["IP", "First Seen", "Last Seen", "Session Count", "Severity Score", "TTP Counts", "Pushed to Sentrywatch"])
        
        for summary in ip_summaries:
            writer.writerow([
                summary.ip,
                summary.first_seen,
                summary.last_seen,
                summary.session_count,
                summary.ioc_severity_score,
                json.dumps(summary.ttp_counts),
                summary.pushed_to_sentrywatch
            ])
            
        return output.getvalue()

    @staticmethod
    def export_stix_lite(ip_summaries: List[IPIntelSummaryModel], iocs: List[IOCModel]) -> str:
        """
        Generates STIX 2.1-lite compliant JSON bundle.
        """
        bundle_id = f"bundle--{uuid.uuid4()}"
        objects = []

        for summary in ip_summaries:
            indicator_id = f"indicator--{uuid.uuid4()}"
            pattern = f"[ipv4-addr:value = '{summary.ip}']"
            labels = list(summary.ttp_counts.keys()) or ["malicious-activity"]

            indicator_obj = {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator_id,
                "created": summary.first_seen,
                "modified": summary.last_seen,
                "name": f"Honeypot Attacker IP {summary.ip}",
                "description": f"Observed {summary.session_count} honeypot attack sessions with severity score {summary.ioc_severity_score}/100.",
                "indicator_types": ["malicious-activity", "anomalous-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": summary.first_seen,
                "labels": labels,
                "confidence": min(100, summary.ioc_severity_score + 20)
            }
            objects.append(indicator_obj)

        stix_bundle = {
            "type": "bundle",
            "id": bundle_id,
            "objects": objects
        }
        return json.dumps(stix_bundle, indent=2)

    @classmethod
    def save_to_file(cls, content: str, file_path: str):
        with open(file_path, "w", encoding="utf-8") as f:
            f.write(content)
