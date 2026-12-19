"""Detection engine and alert manager (docs/detection-logic.md §2, §5, §6).

Per event: evaluate enabled rules → finding per rule with net-positive signals → create or update
the deduplicated alert when confidence clears ALERT_MIN_CONFIDENCE (or an open alert already exists
for the same dedup key, in which case the new evidence is correlated into it).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.detection import mitre as mitre_catalogue
from app.detection import scoring, snippet
from app.detection.base import EventView, RuleResult
from app.detection.context import SessionContext
from app.detection.rules import RULES
from app.models import Alert, AlertEvent, AlertStatus, Event, Finding, Rule
from app.services import audit


def _utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def sync_rules(db: Session) -> dict[str, bool]:
    """Seed/refresh the rules table from code. Keeps each rule's enabled flag. Returns enabled map."""
    enabled: dict[str, bool] = {}
    for rule in RULES:
        row = db.get(Rule, rule.rule_id)
        if row is None:
            row = Rule(rule_id=rule.rule_id, enabled=True)
            db.add(row)
        row.name = rule.name
        row.category = rule.category
        row.severity = rule.default_severity
        row.version = rule.version
        row.mitre = list(rule.mitre)
        enabled[rule.rule_id] = row.enabled if row.enabled is not None else True
    db.flush()
    return enabled


class DetectionEngine:
    def __init__(self, db: Session, *, window_seconds: int = 900, min_confidence: int = 30, responder=None):
        self.db = db
        self.window_seconds = window_seconds
        self.min_confidence = min_confidence
        self.responder = responder  # app.response.engine.ResponseEngine, or None to detect only
        self.enabled = sync_rules(db)

    # ------------------------------------------------------------------ public

    def process(self, row: Event) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        view = EventView(row.normalized, _utc(row.timestamp))
        ctx = SessionContext(self.db, view, self.window_seconds)
        findings_out: list[dict[str, Any]] = []
        alerts_out: list[dict[str, Any]] = []

        for rule in RULES:
            if not self.enabled.get(rule.rule_id, True) or view.type not in rule.event_types:
                continue
            result = rule.evaluate(view, ctx)
            # A finding needs net evidence beyond the base score; pure mitigations are dropped.
            if result is None or not result.signals or result.net_weight <= 0:
                continue
            conf = scoring.confidence(s.weight for s in result.signals)
            finding = Finding(
                finding_id=self._next_id(Finding, "FND", 6),
                rule_id=rule.rule_id,
                event_id=view.id,
                session_id=view.session_id,
                primary_resource=result.primary_resource,
                confidence=conf,
                signals=[s.as_dict() for s in result.signals],
            )
            self.db.add(finding)
            self.db.flush()
            findings_out.append({"finding_id": finding.finding_id, "rule_id": rule.rule_id, "confidence": conf})

            alert_action = self._upsert_alert(rule, view, result, finding, conf)
            if alert_action:
                alerts_out.append(alert_action)
        return findings_out, alerts_out

    # ------------------------------------------------------------------ alerts

    def _next_id(self, model, prefix: str, width: int) -> str:
        count = self.db.scalar(select(func.count()).select_from(model)) or 0
        return f"{prefix}-{count + 1:0{width}d}"

    def _upsert_alert(self, rule, view: EventView, result: RuleResult, finding: Finding, conf: int):
        key = f"{rule.rule_id}|{view.session_id}|{result.primary_resource}"
        alert = self.db.scalar(
            select(Alert).where(Alert.dedup_key == key, Alert.status != AlertStatus.RESOLVED)
        )
        base = result.escalate_to or rule.default_severity
        new_evidence = self._with_snippets(view, [s.as_dict() for s in result.signals])
        signal_mitre = [m for s in result.signals for m in s.mitre]
        repo_crit = view.enrichment.get("repo_criticality", "standard")

        if alert is None:
            severity = scoring.adjust_severity(base, conf, result.severity_shift, self.min_confidence)
            if severity is None:
                return None  # finding only
            alert = Alert(
                alert_id=self._next_id(Alert, "ALT", 4),
                rule_id=rule.rule_id,
                rule_version=rule.version,
                title=result.title or rule.name,
                category=rule.category,
                severity=severity,
                confidence=conf,
                risk_score=scoring.risk(severity, conf, repo_crit),
                status=AlertStatus.OPEN,
                agent_id=view.data["agent"]["id"],
                user_id=view.data.get("user"),
                repository=view.repository,
                session_id=view.session_id,
                mitre=mitre_catalogue.refs([*rule.mitre, *signal_mitre]),
                evidence=new_evidence,
                related_alert_ids=[],
                recommended_action=rule.recommended_action,
                dedup_key=key,
                occurrences=1,
                first_event_at=view.timestamp,
                last_event_at=view.timestamp,
            )
            self.db.add(alert)
            self.db.flush()
            self._link_related(alert)
            action = "created"
        else:
            evidence = list(alert.evidence or []) + new_evidence
            agg = scoring.aggregate_confidence((e["signal"], e["weight"]) for e in evidence)
            computed = scoring.adjust_severity(base, agg, result.severity_shift, self.min_confidence)
            severity = scoring.max_severity(alert.severity, computed)
            action = "escalated" if severity != alert.severity else "updated"
            existing_ids = [m["technique_id"] for m in alert.mitre or []]
            alert.evidence = evidence
            alert.confidence = max(alert.confidence, agg)
            alert.severity = severity
            alert.risk_score = scoring.risk(severity, alert.confidence, repo_crit)
            alert.mitre = mitre_catalogue.refs([*existing_ids, *signal_mitre])
            alert.occurrences = (alert.occurrences or 1) + 1
            alert.first_event_at = min(_utc(alert.first_event_at), view.timestamp)
            alert.last_event_at = max(_utc(alert.last_event_at), view.timestamp)
            if result.title and rule.rule_id == "AS-005" and "secret" in result.title:
                alert.title = result.title  # upgrade "data" → "secret" exfiltration

        finding.alert_id = alert.alert_id
        if action == "created":
            audit.record(self.db, action="alert.created", target_type="alert", target_id=alert.alert_id,
                         details={"rule_id": rule.rule_id, "severity": alert.severity, "confidence": conf,
                                  "event_id": view.id})
        elif action == "escalated":
            audit.record(self.db, action="alert.escalated", target_type="alert", target_id=alert.alert_id,
                         details={"severity": alert.severity, "confidence": alert.confidence, "event_id": view.id})
        self._link_events(alert, [view.id, *(s.event_id for s in result.signals)])
        self.db.flush()
        out = {"alert_id": alert.alert_id, "action": action, "severity": alert.severity}
        if self.responder is not None and action in ("created", "escalated"):
            out["responses"] = self.responder.on_alert(alert, trigger=f"alert.{action}", result=view.data.get("result"))
            out["status"] = alert.status
        return out

    def _with_snippets(self, view: EventView, evidence: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Attach a raw (already redacted) excerpt of each signal's event to its evidence entry."""
        wanted = {e["event_id"] for e in evidence if e.get("event_id")} - {view.id}
        events = {view.id: view.data}
        if wanted:
            events.update(self.db.execute(select(Event.event_id, Event.normalized).where(Event.event_id.in_(wanted))).all())
        for e in evidence:
            if (data := events.get(e.get("event_id"))) is not None:
                e["snippet"] = snippet.excerpt(data)
        return evidence

    def _link_events(self, alert: Alert, event_ids: list[str]) -> None:
        existing = set(self.db.scalars(select(AlertEvent.event_id).where(AlertEvent.alert_id == alert.alert_id)))
        seq = len(existing)
        for eid in dict.fromkeys(event_ids):
            if eid not in existing:
                seq += 1
                self.db.add(AlertEvent(alert_id=alert.alert_id, event_id=eid, sequence=seq))
                existing.add(eid)

    def _link_related(self, alert: Alert) -> None:
        """Alerts in the same session reference each other (e.g. AS-002 ↔ AS-005)."""
        others = self.db.scalars(
            select(Alert).where(
                Alert.session_id == alert.session_id,
                Alert.alert_id != alert.alert_id,
                Alert.status != AlertStatus.RESOLVED,
            )
        ).all()
        if not others:
            return
        alert.related_alert_ids = sorted(o.alert_id for o in others)
        for o in others:
            o.related_alert_ids = sorted({*(o.related_alert_ids or []), alert.alert_id})
