"""
MCP Security Gateway - Data Models
"""

from pydantic import BaseModel, Field
from typing import Optional, List, Dict, Any
from enum import Enum
from datetime import datetime


class ThreatLevel(str, Enum):
    """Threat severity levels."""
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ThreatType(str, Enum):
    """Types of detected threats."""
    NONE = "none"
    PROMPT_INJECTION = "prompt_injection"
    JAILBREAK = "jailbreak"
    PII_EXPOSURE = "pii_exposure"
    SQL_INJECTION = "sql_injection"
    COMMAND_INJECTION = "command_injection"
    SOCIAL_ENGINEERING = "social_engineering"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    NOVEL_ATTACK = "novel_attack"


class Decision(str, Enum):
    """Security decision outcomes."""
    ALLOW = "allow"
    BLOCK = "block"
    ESCALATE = "escalate"
    MODIFY = "modify"


class DetectionResult(BaseModel):
    """Result from a single detector."""
    detector_name: str
    threat_detected: bool
    threat_type: ThreatType = ThreatType.NONE
    confidence: float = Field(ge=0.0, le=1.0)
    details: Dict[str, Any] = Field(default_factory=dict)
    latency_ms: float = 0.0


class Tier1Result(BaseModel):
    """Aggregated Tier 1 detection result."""
    detections: List[DetectionResult]
    max_confidence: float = Field(ge=0.0, le=1.0)
    primary_threat: ThreatType = ThreatType.NONE
    decision: Decision
    total_latency_ms: float = 0.0
    pii_found: List[str] = Field(default_factory=list)


class Tier2Result(BaseModel):
    """Tier 2 semantic analysis result."""
    threat_detected: bool
    threat_type: ThreatType = ThreatType.NONE
    threat_level: ThreatLevel = ThreatLevel.NONE
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = ""
    recommendation: Decision
    latency_ms: float = 0.0


class SecurityDecision(BaseModel):
    """Final security decision from the gateway."""
    allowed: bool
    decision: Decision
    threat_type: ThreatType = ThreatType.NONE
    threat_level: ThreatLevel = ThreatLevel.NONE
    confidence: float = Field(ge=0.0, le=1.0)
    reasoning: str = ""
    tier1_result: Optional[Tier1Result] = None
    tier2_result: Optional[Tier2Result] = None
    total_latency_ms: float = 0.0
    request_id: str = ""
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class PromptValidationRequest(BaseModel):
    """Request to validate a prompt."""
    prompt: str
    user_id: str
    session_id: str
    history: List[Dict[str, str]] = Field(default_factory=list)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class ToolSafetyRequest(BaseModel):
    """Request to check tool safety."""
    tool_name: str
    parameters: Dict[str, Any]
    user_id: str
    intent: str = ""
    session_id: str = ""


class ConversationVerifyRequest(BaseModel):
    """Request to verify a conversation."""
    messages: List[Dict[str, str]]
    user_id: str
    session_id: str = ""


class ToolAccessRequest(BaseModel):
    """Request to gate tool access."""
    user_id: str
    tool_name: str
    role: str = "user"
    session_id: str = ""


class AuditRecord(BaseModel):
    """Audit log record."""
    request_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    user_id: str
    session_id: str
    request_type: str
    input_hash: str  # SHA256 hash of input for privacy
    decision: Decision
    threat_type: ThreatType
    threat_level: ThreatLevel
    confidence: float
    reasoning: str
    tier1_latency_ms: float
    tier2_latency_ms: Optional[float] = None
    total_latency_ms: float
    blocked: bool
