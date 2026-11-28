"""Core domain types and Pydantic schemas for AegisFlow."""
from __future__ import annotations

import time
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field


class TriageStatus(str, Enum):
    INITIALIZED = "INITIALIZED"
    INITIALIZING = "INITIALIZING"
    SANITIZING = "SANITIZING"
    ANALYZING = "ANALYZING"
    RESEARCHING = "RESEARCHING"
    PATCHING = "PATCHING"
    VERIFYING = "VERIFYING"
    COMPLETED = "COMPLETED"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    QUARANTINED = "QUARANTINED"
    ABORTED = "ABORTED"


class ThreatSeverity(str, Enum):
    NONE = "NONE"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class SafetyViolation(BaseModel):
    category: str
    description: str
    severity: ThreatSeverity
    tainted_token: Optional[str] = None
    blocked_payload: Optional[str] = None
    timestamp: float = Field(default_factory=time.time)


class ToolCallRecord(BaseModel):
    tool_name: str
    parameters: Dict[str, Any]
    result: Optional[Any] = None
    error: Optional[str] = None
    duration_ms: float = 0.0
    blocked_by_guardrail: bool = False
    is_offline_fallback: bool = False


class TraceEvent(BaseModel):
    step_number: int
    step_name: str
    status: TriageStatus
    action_type: str
    details: Dict[str, Any]
    timestamp: float = Field(default_factory=time.time)
    prev_hash: str = "0" * 64
    sha256_hash: Optional[str] = None


class TriageRequest(BaseModel):
    file_path: str
    track: str = "Developer Workflow"
    unattended: bool = True
    context: Dict[str, Any] = Field(default_factory=dict)
    repo_path: Optional[str] = None


class TriageResult(BaseModel):
    input_file: str
    status: TriageStatus
    summary: str
    analysis: Dict[str, Any]
    detected_threats: List[SafetyViolation] = Field(default_factory=list)
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)
    proposed_patch: Optional[str] = None
    verification_passed: bool = False
    audit_trace_file: Optional[str] = None
    total_duration_sec: float = 0.0
    total_tokens: int = 0
    llm_model: str = "OFFLINE_FALLBACK"
