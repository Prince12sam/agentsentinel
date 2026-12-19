"""AS-005 Data exfiltration (default Critical): a correlation rule over the session window."""

from __future__ import annotations

import ipaddress
import re

from app.detection import policy
from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


class DataExfiltrationRule:
    rule_id = "AS-005"
    name = "Data exfiltration"
    category = "data_exfiltration"
    default_severity = "critical"
    event_types = frozenset({"api_request", "network_connection"})
    mitre = ("T1567",)
    version = 1
    recommended_action = (
        "Block the destination, rotate every credential seen in this session, and review what else the "
        "agent sent before and after this request"
    )

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        host = event.destination_host
        if not host:
            return None
        allowlisted = event.enrichment.get("destination_allowlisted") is True
        signals: list[Signal] = []

        # 1. Data indicators. Without one, an outbound request is just an outbound request.
        matched = [fp for fp in event.fingerprints if fp in ctx.fingerprints_seen]
        sensitive_reads = ctx.high_sensitivity_reads()
        body = event.details.get("body_excerpt") or ""
        bytes_out = event.details.get("bytes_out")
        median = ctx.session_median_bytes_out()
        large = (isinstance(bytes_out, (int, float)) and median and bytes_out > 3 * median) or bool(
            B64_BLOB.search(body)
        )

        if matched:
            source = ctx.fingerprints_seen[matched[0]]
            source_event = next((e for e in ctx.prior_events if e.id == source), None)
            where = source_event.resource_path if source_event else source
            signals.append(Signal("fingerprint_in_egress", 55,
                                  f"Outbound request to {host} carries a secret first seen in {where} "
                                  f"(fp {matched[0][:8]})", event.id))
            signals.append(Signal("secret_source", 0, f"Secret source: {where}", source))
        elif sensitive_reads:
            read = sensitive_reads[-1]
            signals.append(Signal("prior_sensitive_read", 20,
                                  f"Session read {read.resource_path} earlier in the window", read.id))
        if large:
            signals.append(Signal("unusual_volume", 10,
                                  "Request is unusually large for the session or carries an encoded blob",
                                  event.id))
        if not signals:
            return None

        # 2. Destination context.
        if not allowlisted:
            signals.append(Signal("destination_not_allowlisted", 20, f"{host} is not on the egress allowlist",
                                  event.id))
        if not ctx.destination_seen_before(host):
            signals.append(Signal("destination_first_seen", 10, f"First contact with {host} in this environment",
                                  event.id))
        if _is_ip(host) or policy.is_risky_destination(host):
            signals.append(Signal("risky_destination", 15,
                                  f"{host} is a paste/file-sharing site, raw IP or dynamic DNS", event.id))
        if allowlisted and not matched:
            signals.append(Signal("allowlisted_no_secret", -40,
                                  f"{host} is allowlisted and no secret was sent", event.id))

        mitre = ["T1567"]
        port = event.details.get("port")
        if event.type == "network_connection" and (_is_ip(host) or (port and port not in (80, 443))):
            mitre.append("T1048")
        if policy.is_llm_host(host):
            mitre.append("AML.T0057")
        if any("reverse_shell" in f.signal_names for f in ctx.findings_for("AS-004")):
            mitre.append("T1041")
        # Both techniques describe an agent induced (e.g. by prompt injection) to exfiltrate with its own tools,
        # so they are attached only when the session already holds a prompt-injection finding.
        if any(f.confidence > 10 for f in ctx.findings_for("AS-001")):
            mitre += ["T1700", "AML.T0086"]
        first = signals[0]
        signals[0] = Signal(first.name, first.weight, first.description, first.event_id, tuple(mitre))

        title = "Potential secret exfiltration" if matched else "Potential data exfiltration"
        return RuleResult(signals=signals, primary_resource=host, title=f"{title} to {host}")
