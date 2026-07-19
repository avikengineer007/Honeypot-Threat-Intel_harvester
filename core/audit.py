import hashlib
import json
from datetime import datetime, timezone
from typing import Tuple, Optional, Dict, Any, List
from core.models import AuditEventModel, AuditEventTypeEnum
from core.database import DatabaseManager

GENESIS_HASH = "0" * 64

class AuditLogger:
    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager

    def log_event(self, event_type: AuditEventTypeEnum, payload: Dict[str, Any]) -> AuditEventModel:
        latest = self.db.get_latest_audit_event()
        prev_hash = latest.this_hash if latest else GENESIS_HASH

        now_utc = datetime.now(timezone.utc)
        event_id = str(hashlib.sha256(f"{now_utc.timestamp()}".encode()).hexdigest()[:16])
        timestamp = now_utc.isoformat()
        payload_str = json.dumps(payload, sort_keys=True)

        raw_data = f"{event_id}:{timestamp}:{event_type.value}:{payload_str}:{prev_hash}"
        this_hash = hashlib.sha256(raw_data.encode("utf-8")).hexdigest()

        event = AuditEventModel(
            id=event_id,
            timestamp=timestamp,
            event_type=event_type,
            payload=payload,
            prev_hash=prev_hash,
            this_hash=this_hash
        )

        self.db.insert_audit_event(event)
        return event

    @staticmethod
    def verify_chain(events: List[AuditEventModel]) -> Tuple[bool, int, Optional[str]]:
        """
        Verifies the cryptographic SHA-256 hash chain across all audit log events.
        Returns (is_valid, verified_count, error_reason).
        """
        if not events:
            return True, 0, None

        expected_prev_hash = GENESIS_HASH

        for idx, event in enumerate(events):
            if event.prev_hash != expected_prev_hash:
                return (
                    False,
                    idx,
                    f"Broken chain link at index {idx} (Event ID: {event.id}): prev_hash mismatch. Expected {expected_prev_hash}, got {event.prev_hash}",
                )

            payload_str = json.dumps(event.payload, sort_keys=True)
            raw_data = f"{event.id}:{event.timestamp}:{event.event_type.value}:{payload_str}:{event.prev_hash}"
            calculated_hash = hashlib.sha256(raw_data.encode("utf-8")).hexdigest()

            if calculated_hash != event.this_hash:
                return (
                    False,
                    idx,
                    f"Hash discrepancy at index {idx} (Event ID: {event.id}): calculated {calculated_hash}, stored {event.this_hash}",
                )

            expected_prev_hash = event.this_hash

        return True, len(events), None
