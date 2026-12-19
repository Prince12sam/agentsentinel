"""SOC metrics for the Reports screen (docs/soc-operating-model.md §3–4).

SLA targets mirror the operating model. They become editable in Settings (milestone 5); until then
they are constants here, and the API returns them so the UI never hard-codes a target.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.detection import mitre as mitre_catalogue
from app.detection.rules import RULES
from app.models import Alert, AuditLog, Response
from app.services import trends
from app.services.alerts import _rule_mitre
from app.services.dashboard import build_summary

SEVERITIES = ("critical", "high", "medium", "low")
# Seconds. None = no target (low alerts are reviewed weekly, not on a clock).
SLA_ACK = {"critical": 15 * 60, "high": 3600, "medium": 24 * 3600, "low": None}
SLA_CONTAIN = {"critical": 4 * 3600, "high": 24 * 3600, "medium": 72 * 3600, "low": None}
SLA_TARGET = 0.9
FP_REVIEW_THRESHOLD = 0.2


def _utc(dt: datetime | None) -> datetime | None:
    return None if dt is None else (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc))


def _naive(dt: datetime) -> datetime:
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def _transitions(db: Session, alert_ids: list[str]) -> dict[str, list[AuditLog]]:
    out: dict[str, list[AuditLog]] = defaultdict(list)
    if not alert_ids:
        return out
    for row in db.scalars(select(AuditLog).where(AuditLog.target_type == "alert",
                                                 AuditLog.action.in_(("alert.status_changed", "alert.assigned")),
                                                 AuditLog.target_id.in_(alert_ids))
                          .order_by(AuditLog.audit_id)):
        out[row.target_id].append(row)
    return out


def _sla(alerts: list[Alert], reached: dict[str, datetime | None], targets: dict, now: datetime,
         target_ratio: float = SLA_TARGET) -> dict:
    per: dict[str, dict] = {}
    for sev in SEVERITIES:
        target = targets.get(sev)
        met = breached = pending = 0
        for a in (a for a in alerts if a.severity == sev):
            if target is None:
                continue
            created = _utc(a.created_at)
            at = reached.get(a.alert_id)
            if at is not None:
                met += (at - created).total_seconds() <= target
                breached += (at - created).total_seconds() > target
            elif (now - created).total_seconds() > target:
                breached += 1
            else:
                pending += 1
        decided = met + breached
        per[sev] = {"target_seconds": target, "met": met, "breached": breached, "pending": pending,
                    "compliance": round(met / decided, 3) if decided else None}
    met = sum(v["met"] for v in per.values())
    decided = met + sum(v["breached"] for v in per.values())
    return {"by_severity": per, "compliance": round(met / decided, 3) if decided else None, "target": target_ratio}


def build(db: Session, start: datetime, end: datetime, *, repository: str | None = None,
          agent_id: str | None = None, interval: str = "week", now: datetime | None = None,
          sla_config: dict | None = None) -> dict:
    """sla_config: the Settings → SLA section (acknowledge/contain seconds per severity, target)."""
    sla_config = sla_config or {"acknowledge": SLA_ACK, "contain": SLA_CONTAIN, "target": SLA_TARGET}
    now = now or datetime.now(timezone.utc)
    conds = [Alert.created_at >= _naive(start), Alert.created_at <= _naive(end)]
    if repository:
        conds.append(Alert.repository == repository)
    if agent_id:
        conds.append(Alert.agent_id == agent_id)
    alerts = list(db.scalars(select(Alert).where(*conds)))
    ids = [a.alert_id for a in alerts]
    transitions = _transitions(db, ids)

    # Acknowledged = first analyst action on the alert (status change or assignment); automatic containment
    # does not count, because MTTA measures the people. Contained = first move to contained or resolved,
    # by anyone (automation included).
    acked: dict[str, datetime | None] = {}
    contained: dict[str, datetime | None] = {}
    contained_by_system: set[str] = set()
    for a in alerts:
        for t in transitions.get(a.alert_id, []):
            ts = _utc(t.timestamp)
            if a.alert_id not in acked and t.actor_type == "analyst":
                acked[a.alert_id] = ts
            if t.action != "alert.status_changed":
                continue
            if a.alert_id not in contained and t.details.get("to") in ("contained", "resolved"):
                contained[a.alert_id] = ts
                if t.actor_type == "system" and t.details.get("to") == "contained":
                    contained_by_system.add(a.alert_id)

    def mean(pairs) -> float | None:
        vals = [(b - _utc(a)).total_seconds() for a, b in pairs if b is not None]
        return round(sum(vals) / len(vals), 1) if vals else None

    crit = [a for a in alerts if a.severity == "critical"]
    summary = build_summary(db, start, end) if not (repository or agent_id) else None
    resolved = [a for a in alerts if a.disposition]
    fps = [a for a in resolved if a.disposition == "false_positive"]

    fp_by_rule = []
    for rule in RULES:
        r_res = [a for a in resolved if a.rule_id == rule.rule_id]
        r_fp = [a for a in r_res if a.disposition == "false_positive"]
        fp_by_rule.append({"rule_id": rule.rule_id, "name": rule.name,
                           "alerts": sum(a.rule_id == rule.rule_id for a in alerts),
                           "resolved": len(r_res), "false_positives": len(r_fp),
                           "rate": round(len(r_fp) / len(r_res), 3) if r_res else None})

    # Coverage by tactic: rules that can detect it, techniques, and alerts in the period.
    tactics: dict[str, dict] = {}
    for rule in RULES:
        for tid in _rule_mitre(rule):
            tactic = mitre_catalogue.TACTICS.get(tid, "Other")
            row = tactics.setdefault(tactic, {"tactic": tactic, "rules": set(), "techniques": set(), "alerts": 0})
            row["rules"].add(rule.rule_id)
            row["techniques"].add(tid)
    for a in alerts:
        seen = set()
        for m in a.mitre or []:
            tactic = mitre_catalogue.TACTICS.get(m["technique_id"], "Other")
            if tactic in tactics and tactic not in seen:
                tactics[tactic]["alerts"] += 1
                seen.add(tactic)
    coverage = sorted(({**v, "rules": sorted(v["rules"]), "techniques": sorted(v["techniques"])}
                       for v in tactics.values()), key=lambda r: (-r["alerts"], r["tactic"]))

    responses: dict[tuple[str, str], int] = defaultdict(int)
    if ids:
        for action, status in db.execute(select(Response.action, Response.status).where(Response.alert_id.in_(ids))):
            responses[(action, status)] += 1

    by_category: dict[str, int] = defaultdict(int)
    by_severity: dict[str, int] = defaultdict(int)
    for a in alerts:
        by_category[a.category] += 1
        by_severity[a.severity] += 1

    weekly = trends.series(db, metric="alerts", interval=interval, group_by="severity", start=start, end=end)
    if repository or agent_id:  # trends has no repo/agent filter; rebuild from the filtered set
        keys = trends.buckets(start, end, interval)
        counts: dict[str, dict[datetime, int]] = defaultdict(lambda: defaultdict(int))
        for a in alerts:
            counts[a.severity][trends.floor(a.created_at, interval)] += 1
        weekly["series"] = [{"key": sev, "points": [[k.isoformat() + "Z", per.get(k, 0)] for k in keys]}
                            for sev, per in sorted(counts.items())]

    sla = {"acknowledge": _sla(alerts, acked, sla_config["acknowledge"], now, sla_config["target"]),
           "contain": _sla(alerts, contained, sla_config["contain"], now, sla_config["target"])}
    return {
        "period": {"from": start, "to": end, "repository": repository, "agent_id": agent_id},
        "alerts": len(alerts),
        "by_severity": {s: by_severity.get(s, 0) for s in SEVERITIES},
        "by_category": dict(sorted(by_category.items(), key=lambda kv: -kv[1])),
        "kpis": {
            "mttd_seconds": summary.mttd_seconds if summary else None,
            "mtta_seconds": mean((a.created_at, acked.get(a.alert_id)) for a in alerts),
            "mtta_critical_seconds": mean((a.created_at, acked.get(a.alert_id)) for a in crit),
            "mttr_seconds": mean((a.created_at, _utc(a.resolved_at)) for a in alerts),
            "sla_compliance": sla["acknowledge"]["compliance"],
            "automated_containment_rate": round(len(contained_by_system & {a.alert_id for a in crit}) / len(crit), 3)
            if crit else None,
            "false_positive_rate": round(len(fps) / len(resolved), 3) if resolved else None,
            "resolved": len(resolved),
        },
        "sla": sla,
        "false_positive_by_rule": fp_by_rule,
        "fp_review_threshold": FP_REVIEW_THRESHOLD,
        "alerts_over_time": weekly,
        "coverage_by_tactic": coverage,
        "response_actions": [{"action": a, "status": s, "count": n} for (a, s), n in sorted(responses.items())],
    }
