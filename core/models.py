import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field

class ProtocolEnum(str, Enum):
    SSH = "ssh"
    HTTP = "http"

class SessionStatusEnum(str, Enum):
    ACTIVE = "active"
    CLOSED = "closed"

class IOCTypeEnum(str, Enum):
    CREDENTIAL = "credential"
    PAYLOAD = "payload"
    HEADER = "header"
    PATH = "path"
    FINGERPRINT = "fingerprint"

class TTPCategoryEnum(str, Enum):
    CREDENTIAL_STUFFING = "credential_stuffing"
    KNOWN_CVE_PROBE = "known_cve_probe"
    WEB_SHELL_ATTEMPT = "web_shell_attempt"
    RECON_SCAN = "recon_scan"
    UNCLASSIFIED = "unclassified"

class ClassificationMethodEnum(str, Enum):
    RULE = "rule"
    LLM_ADVISORY = "llm_advisory"

class ConfidenceEnum(str, Enum):
    RULE = "rule"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

class AuditEventTypeEnum(str, Enum):
    SESSION_CAPTURE = "session_capture"
    IOC_EXTRACTION = "ioc_extraction"
    CLASSIFICATION = "classification"
    EXPORT = "export"
    SENTRYWATCH_PUSH = "sentrywatch_push"
    CONFIG_CHANGE = "config_change"

class SessionModel(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    protocol: ProtocolEnum
    source_ip: str
    started_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    ended_at: Optional[str] = None
    raw_transcript: str
    status: SessionStatusEnum = SessionStatusEnum.ACTIVE

class IOCModel(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    ioc_type: IOCTypeEnum
    value: str
    extracted_at: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

class TTPClassificationModel(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    ttp_category: TTPCategoryEnum
    method: ClassificationMethodEnum
    rule_id: Optional[str] = None
    llm_rationale: Optional[str] = None
    confidence: ConfidenceEnum = ConfidenceEnum.RULE

class IPIntelSummaryModel(BaseModel):
    ip: str
    first_seen: str
    last_seen: str
    session_count: int = 0
    ttp_counts: Dict[str, int] = Field(default_factory=dict)
    ioc_severity_score: int = 0
    pushed_to_sentrywatch: bool = False
    pushed_at: Optional[str] = None

class AuditEventModel(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    event_type: AuditEventTypeEnum
    payload: Dict[str, Any]
    prev_hash: str
    this_hash: str
