"""Runtime settings (docs/dashboard-design-system.md §4h): defaults from config and YAML, overrides in
the app_settings table. Every save is validated and audited with before/after values.

Sections:
  detection     alert minimum confidence, correlation window
  sla           acknowledge / contain targets per severity, compliance target
  allowlists    egress hosts (glob patterns)
  response      response policy matrix, overrides, manual actions, approval toggle
  integrations  webhook outage simulation (the webhook URL and secret stay in the environment)
"""

from __future__ import annotations

import copy
import re
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, ValidationError, field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.detection import policy
from app.models import AppSetting
from app.services import audit

SEVERITIES = ("critical", "high", "medium", "low")
ACTIONS = ("quarantine_flag", "soc_webhook", "audit_log", "analyst_queue")
MANUAL_ACTIONS = ("quarantine_flag", "soc_webhook")
HOST = re.compile(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9*]([a-z0-9-]*[a-z0-9])?)*$")
POLICY_FILE = Path(__file__).resolve().parents[1] / "response" / "response_policy.yaml"


class InvalidSettings(ValueError):
    def __init__(self, message: str, details: list | None = None):
        super().__init__(message)
        self.details = details or []


# ----------------------------------------------------------------------------- schemas


class DetectionSettings(BaseModel):
    alert_min_confidence: int = Field(ge=0, le=100)
    correlation_window_seconds: int = Field(ge=60, le=86_400)


class SlaSettings(BaseModel):
    acknowledge: dict[str, int | None]
    contain: dict[str, int | None]
    target: float = Field(ge=0.5, le=1.0)

    @field_validator("acknowledge", "contain")
    @classmethod
    def _per_severity(cls, v: dict[str, int | None]) -> dict[str, int | None]:
        if set(v) != set(SEVERITIES):
            raise ValueError(f"needs exactly {', '.join(SEVERITIES)}")
        for sev, secs in v.items():
            if secs is not None and not 60 <= secs <= 30 * 86_400:
                raise ValueError(f"{sev}: between 1 minute and 30 days, or null for no target")
        return v


class AllowlistSettings(BaseModel):
    egress_hosts: list[str] = Field(max_length=200)

    @field_validator("egress_hosts")
    @classmethod
    def _hosts(cls, v: list[str]) -> list[str]:
        out = []
        for h in v:
            h = h.strip().lower()
            if not h:
                continue
            if h in ("*", "*.*") or not HOST.match(h) or len(h) > 253:
                raise ValueError(f"'{h}' is not a host or *.domain pattern")
            if h not in out:
                out.append(h)
        return out


class SeverityPolicy(BaseModel):
    actions: list[Literal["quarantine_flag", "soc_webhook", "audit_log", "analyst_queue"]]
    set_status: Literal["contained"] | None = None


class PolicyOverride(BaseModel):
    rule_id: str = Field(pattern=r"^AS-\d{3}$")
    when_result: Literal["blocked", "success", "failure"] | None = None
    actions: list[Literal["quarantine_flag", "soc_webhook", "audit_log", "analyst_queue"]]


class ResponseSettings(BaseModel):
    severities: dict[str, SeverityPolicy]
    overrides: list[PolicyOverride] = Field(default_factory=list, max_length=20)
    manual_allowed: list[Literal["quarantine_flag", "soc_webhook"]]
    require_approval_for_quarantine: bool = False

    @field_validator("severities")
    @classmethod
    def _all(cls, v: dict[str, SeverityPolicy]) -> dict[str, SeverityPolicy]:
        if set(v) != set(SEVERITIES):
            raise ValueError(f"needs exactly {', '.join(SEVERITIES)}")
        for sev, p in v.items():
            if "audit_log" not in p.actions:
                raise ValueError(f"{sev}: audit_log cannot be removed; every alert is recorded")
            if p.set_status == "contained" and "quarantine_flag" not in p.actions:
                raise ValueError(f"{sev}: set_status contained needs quarantine_flag")
        return v


class IntegrationSettings(BaseModel):
    simulate_webhook_failure: bool = False


SCHEMAS: dict[str, type[BaseModel]] = {
    "detection": DetectionSettings,
    "sla": SlaSettings,
    "allowlists": AllowlistSettings,
    "response": ResponseSettings,
    "integrations": IntegrationSettings,
}


# ----------------------------------------------------------------------------- defaults


def defaults(cfg: Settings) -> dict[str, dict[str, Any]]:
    with POLICY_FILE.open(encoding="utf-8") as fh:
        response = yaml.safe_load(fh)
    return {
        "detection": {"alert_min_confidence": cfg.alert_min_confidence,
                      "correlation_window_seconds": cfg.correlation_window_seconds},
        # docs/soc-operating-model.md §3. Seconds; null = no target.
        "sla": {"acknowledge": {"critical": 15 * 60, "high": 3600, "medium": 24 * 3600, "low": None},
                "contain": {"critical": 4 * 3600, "high": 24 * 3600, "medium": 72 * 3600, "low": None},
                "target": 0.9},
        "allowlists": {"egress_hosts": list(policy.load("allowlist").get("egress_hosts", []))},
        "response": response,
        "integrations": {"simulate_webhook_failure": False},
    }


# ----------------------------------------------------------------------------- read / write


def get_all(db: Session, cfg: Settings) -> dict[str, dict[str, Any]]:
    out = defaults(cfg)
    for row in db.scalars(select(AppSetting)):
        if row.section in out:
            out[row.section] = row.value
    return out


def get(db: Session, cfg: Settings, section: str) -> dict[str, Any]:
    return get_all(db, cfg)[section]


def apply_runtime(db: Session, cfg: Settings) -> None:
    """Push values that other modules read without a DB session (the egress allowlist)."""
    policy.clear_overrides()
    policy.set_override("allowlist", "egress_hosts", get(db, cfg, "allowlists")["egress_hosts"])


def save(db: Session, cfg: Settings, section: str, value: dict[str, Any], *, actor: str) -> dict[str, Any]:
    if section not in SCHEMAS:
        raise KeyError(section)
    try:
        clean = SCHEMAS[section].model_validate(value).model_dump(mode="json")
    except ValidationError as exc:
        details = [{"loc": list(e["loc"]), "message": e["msg"]} for e in exc.errors()]
        raise InvalidSettings(f"invalid {section} settings", details) from None
    before = copy.deepcopy(get(db, cfg, section))
    if clean == before:
        return clean
    row = db.get(AppSetting, section)
    if row is None:
        row = AppSetting(section=section, value=clean, updated_by=actor)
        db.add(row)
    else:
        row.value = clean
        row.updated_by = actor
    audit.record(db, action="settings.changed", target_type="settings", target_id=section, actor=actor,
                 details={"before": before, "after": clean})
    db.flush()
    if section == "allowlists":
        policy.set_override("allowlist", "egress_hosts", clean["egress_hosts"])
    return clean


def reset(db: Session, cfg: Settings, section: str, *, actor: str) -> dict[str, Any]:
    return save(db, cfg, section, defaults(cfg)[section], actor=actor)
