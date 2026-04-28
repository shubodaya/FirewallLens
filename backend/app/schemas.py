from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Vendor = Literal["generic", "fortinet", "sonicwall", "cisco", "paloalto", "checkpoint"]
Severity = Literal["low", "medium", "high", "critical"]


class NormalizedRule(BaseModel):
    rule_id: str
    name: str = ""
    action: str = "allow"
    source_zone: str = ""
    source: str = "any"
    destination_zone: str = ""
    destination: str = "any"
    service: str = "any"
    protocol: str = "any"
    port: str = "any"
    enabled: bool = True
    logging: bool = False
    description: str = ""
    hit_count: int | None = None
    last_used: str = ""
    created_by: str = ""
    created_date: str = ""
    risk_score: int = 0


class Finding(BaseModel):
    finding_id: str
    finding_type: str
    title: str
    severity: Severity
    affected_rule_ids: list[str]
    evidence: str
    explanation: str
    impact: str
    recommended_fix: str
    safer_example_rule: str | None = None
    confidence: float = Field(default=0.9, ge=0, le=1)


class AuditAnalysisRequest(BaseModel):
    title: str | None = None
    vendor: Vendor = "generic"
    rules_text: str


class AuditSummary(BaseModel):
    id: int
    title: str
    vendor: str
    created_at: datetime
    total_rules: int
    total_findings: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    average_risk_score: float

    model_config = ConfigDict(from_attributes=True)


class AuditResult(AuditSummary):
    executive_summary: str
    rules: list[dict[str, Any]]
    findings: list[dict[str, Any]]
    remediation_plan: list[dict[str, Any]]
    highest_risk_rules: list[dict[str, Any]]
