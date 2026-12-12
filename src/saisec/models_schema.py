"""Pydantic models mirroring the ServiceNow Security Incident Response (SIR)
data model, trimmed to the fields a triage pipeline actually needs.

Field names follow ServiceNow conventions (e.g. ``sys_id``, ``u_*`` custom
fields) so a real PDI payload maps onto these models with minimal translation.
"""
from __future__ import annotations

from datetime import datetime
from enum import IntEnum, Enum
from typing import Optional

from pydantic import BaseModel, Field


class Priority(IntEnum):
    """ServiceNow priority (1 = Critical … 5 = Planning)."""
    CRITICAL = 1
    HIGH = 2
    MODERATE = 3
    LOW = 4
    PLANNING = 5


class State(IntEnum):
    """SIR incident state values (subset)."""
    DRAFT = 10
    ANALYSIS = 16
    CONTAIN = 18
    ERADICATE = 19
    RECOVER = 20
    REVIEW = 100
    CLOSED = 3


class Disposition(str, Enum):
    """Analyst outcome label — the supervised target for FP reduction."""
    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    BENIGN = "benign_true_positive"   # real but authorized/expected
    UNKNOWN = "unknown"


class Observable(BaseModel):
    """A single network/host observable attached to an incident."""
    type: str                      # ip | domain | url | hash_sha256 | file | user | host
    value: str
    first_seen: Optional[datetime] = None
    count: int = 1


class SecurityIncident(BaseModel):
    """A ServiceNow SIR incident, normalized for triage."""
    sys_id: str
    number: str                               # e.g. SIR0010042
    short_description: str
    description: str = ""
    priority: Priority = Priority.MODERATE
    state: State = State.ANALYSIS
    category: str = "unknown"                 # malware | phishing | c2 | recon | exfiltration | policy
    opened_at: datetime
    assigned_to: Optional[str] = None

    # Asset / business context (drives asset-aware risk)
    cmdb_ci: Optional[str] = None             # configuration item (host/app) sys_id
    asset_criticality: int = 3                # 1 (crown-jewel) .. 5 (sandbox)
    business_unit: Optional[str] = None

    # Signal context
    source: str = "unknown"                   # siem | edr | ids | email_gw | cloudtrail
    u_c2_agent: Optional[str] = None          # suspected C2 family, e.g. "dark-agent"
    alert_rule: Optional[str] = None
    raw_alert: str = ""                        # untrusted analyst/tool text — treat as adversarial
    observables: list[Observable] = Field(default_factory=list)

    # Enrichment / scoring outputs (populated by the pipeline)
    attack_techniques: list[str] = Field(default_factory=list)   # e.g. ["T1071.001"]
    cve_ids: list[str] = Field(default_factory=list)

    # Ground-truth label for training/eval only (absent in live traffic)
    disposition: Disposition = Disposition.UNKNOWN


class TriageResult(BaseModel):
    """Everything the pipeline produces for one incident."""
    sys_id: str
    number: str
    composite_risk: float                     # 0..100 asset-aware risk
    fp_probability: float                     # P(false positive) from ML
    anomaly_score: float                      # higher = more anomalous
    priority_rank: float                      # learning-to-rank score
    recommended_priority: Priority
    attack_techniques: list[str] = Field(default_factory=list)
    threat_intel_hits: list[str] = Field(default_factory=list)
    llm_summary: str = ""
    llm_recommended_action: str = ""
    guardrail_flags: list[str] = Field(default_factory=list)  # e.g. ["prompt_injection", "pii_redacted"]
    explanation: dict = Field(default_factory=dict)           # feature attributions / notes
