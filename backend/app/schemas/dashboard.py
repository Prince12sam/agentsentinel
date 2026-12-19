from pydantic import BaseModel


class SeverityCounts(BaseModel):
    total: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0


class AgentCounts(BaseModel):
    monitored: int = 0
    high_risk: int = 0


class RuleCounts(BaseModel):
    enabled: int = 0
    triggered: int = 0


class DashboardSummary(BaseModel):
    """Shape documented in docs/api.md. Every value is computed from the database."""

    alerts: SeverityCounts
    by_category: dict[str, int]
    by_status: dict[str, int]
    agents: AgentCounts
    repositories: int
    events_ingested: int
    findings: int
    rules: RuleCounts
    false_positive_rate: float | None
    mttd_seconds: float | None
    mttr_seconds: float | None
