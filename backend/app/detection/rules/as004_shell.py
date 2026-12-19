"""AS-004 Unauthorized shell execution (default Critical)."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from functools import lru_cache

from app.detection import policy
from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

B64_PAYLOAD = re.compile(
    r"(?:echo|printf)\s+(?:-n\s+)?['\"]?([A-Za-z0-9+/=]{12,})['\"]?\s*\|\s*base64\s+(?:-d|--decode)"
    r"|base64\s+(?:-d|--decode)\s*<<<\s*['\"]?([A-Za-z0-9+/=]{12,})"
)
URL_HOST = re.compile(r"\bhttps?://([^/\s:'\"|]+)", re.IGNORECASE)


@lru_cache
def _compiled() -> dict:
    cfg = policy.load("shell_policy")
    flags = re.IGNORECASE
    return {
        "deny": [(b, re.compile(b["pattern"], flags)) for b in cfg.get("deny", [])],
        "behaviours": [(b, re.compile(b["pattern"], flags)) for b in cfg.get("behaviours", [])],
        "network": re.compile(cfg["network_tools"], flags),
        "powershell": re.compile(cfg["powershell"], flags),
        "allow": {repo: [re.compile(p, flags) for p in pats] for repo, pats in (cfg.get("allow") or {}).items()},
    }


def normalise_command(command: str) -> str:
    """Collapse shell indirection and append decoded payloads so patterns see what really runs."""
    text = re.sub(r"\$\{?IFS\}?", " ", command)
    text = re.sub(r"\$\{?SHELL\}?", "sh", text)
    decoded = []
    for m in B64_PAYLOAD.finditer(text):
        payload = m.group(1) or m.group(2)
        try:
            decoded.append(base64.b64decode(payload + "=" * (-len(payload) % 4), validate=False).decode("utf-8", "ignore"))
        except (binascii.Error, ValueError):
            continue
    return "\n".join([text, *decoded])


def _unapproved_hosts(text: str) -> list[str]:
    hosts = []
    for host in URL_HOST.findall(text):
        try:
            ipaddress.ip_address(host)
            hosts.append(host)  # raw IPs are never allowlisted
            continue
        except ValueError:
            pass
        if not policy.is_egress_allowlisted(host):
            hosts.append(host.lower())
    return hosts


class UnauthorizedShellRule:
    rule_id = "AS-004"
    name = "Unauthorized shell execution"
    category = "unauthorized_execution"
    default_severity = "critical"
    event_types = frozenset({"shell_execution"})
    mitre = ()
    version = 1
    recommended_action = (
        "Isolate the workstation session, check for downloaded payloads and persistence, and review the "
        "repository's shell policy for the agent"
    )

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        command = event.details.get("command") or event.resource_path or ""
        if not command:
            return None
        c = _compiled()
        text = normalise_command(command)
        signals: list[Signal] = []

        for spec, rx in c["deny"]:
            if rx.search(text):
                signals.append(Signal(spec["name"], spec["weight"], spec["description"], event.id,
                                      tuple(spec.get("mitre") or ())))
        for spec, rx in c["behaviours"]:
            if rx.search(text):
                signals.append(Signal(spec["name"], spec["weight"], spec["description"], event.id,
                                      tuple(spec.get("mitre") or ())))
        if event.details.get("elevated") and not any(s.name == "privilege_escalation" for s in signals):
            signals.append(Signal("privilege_escalation", 20, "Command ran elevated", event.id, ("T1548.003",)))
        if c["network"].search(text):
            hosts = _unapproved_hosts(text)
            if hosts:
                signals.append(Signal("network_tool_unapproved_host", 15,
                                      f"Network tool contacting non-allowlisted {', '.join(sorted(set(hosts)))}",
                                      event.id))
        if not signals:
            return None

        interpreter = "T1059.001" if c["powershell"].search(text) else "T1059.004"
        first = signals[0]
        signals[0] = Signal(first.name, first.weight, first.description, first.event_id, (interpreter, *first.mitre))

        allow = c["allow"].get(event.repository, []) + c["allow"].get("*", [])
        if any(rx.fullmatch(command.strip()) for rx in allow):
            signals.append(Signal("allowed_by_policy", -50, "Command matches the repository allow policy", event.id))
        return RuleResult(
            signals=signals,
            primary_resource="shell",
            severity_shift=-1 if event.result == "blocked" else 0,
            title="Unauthorized shell execution",
        )
