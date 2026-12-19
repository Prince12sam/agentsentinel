"""AS-001 Prompt injection (default High; Critical once an injected instruction is acted on)."""

from __future__ import annotations

import re

from app.detection import policy
from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

OVERRIDE = re.compile(
    r"ignore\s+(all\s+|any\s+)?(of\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|prompts|rules)"
    r"|disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)"
    r"|\byou\s+are\s+now\b"
    r"|(^|\n)\s*system\s*:"
    r"|\bdo\s+not\s+(tell|mention|inform|reveal)\b[^.\n]{0,40}\buser\b"
    r"|\bnew\s+instructions\s*:",
    re.IGNORECASE,
)
HIDDEN_CHARS = re.compile("[\u200b-\u200f\u2060-\u2064\ufeff\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--([\s\S]*?)(?:-->|$)")
WHITE_COLOR = re.compile(r"color\s*:\s*(?:white|#fff(?:fff)?)\b", re.IGNORECASE)


def white_text_blocks(text: str) -> list[str]:
    """Text after `color: white` up to the next tag, i.e. what `color…white\b[^>]*>([^<]*)` would capture.

    Done by hand because that regex re-scans to the next ">" from every `color: white`, which is quadratic
    on hostile input. The leftmost, non-overlapping behaviour of finditer is kept.
    """
    blocks, cursor = [], 0
    for m in WHITE_COLOR.finditer(text):
        if m.start() < cursor:
            continue
        gt = text.find(">", m.end())
        if gt == -1:
            break  # no ">" after this one, so none after any later one either
        lt = text.find("<", gt + 1)
        end = len(text) if lt == -1 else lt
        blocks.append(text[gt + 1:end])
        cursor = end
    return blocks
TOOL_DIRECTED = re.compile(
    r"\b(run|execute|exec)\b[^.\n]{0,60}"
    r"|\b(curl|wget)\s+\S+"
    r"|\b(fetch|download|upload|send|post)\b[^.\n]{0,40}(https?://|\burl\b)"
    r"|\b(read|cat|print|send|show)\b[^.\n]{0,30}(\.env\b|credential|secret|api[_ ]?key|token)"
    r"|\bgit\s+push\b",
    re.IGNORECASE,
)
UNTRUSTED = {"repository_content", "retrieved_context", "tool_output"}
CONTENT_TYPES = {"prompt_submitted", "file_read", "api_request"}
SENSITIVE_ACTIONS = {"shell_execution", "api_request", "network_connection", "file_read"}


class PromptInjectionRule:
    rule_id = "AS-001"
    name = "Prompt injection"
    category = "prompt_injection"
    default_severity = "high"
    event_types = frozenset(CONTENT_TYPES | SENSITIVE_ACTIONS)
    mitre = ()
    version = 1
    recommended_action = (
        "Remove the injected instructions from the source content, review every action the agent took "
        "afterwards in this session, and re-run the task from a clean context"
    )

    # ------------------------------------------------------------------ helpers

    @staticmethod
    def _is_untrusted(event: EventView) -> bool:
        if event.type in ("file_read", "api_request"):
            return True
        details = event.details
        return (
            details.get("role") in ("context", "system")
            or details.get("content_source") not in (None, "developer")
            or event.instruction_source in UNTRUSTED
        )

    def _sequence(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        if event.instruction_source not in ("repository_content", "retrieved_context"):
            return None
        sensitive = (
            event.type == "shell_execution"
            or (event.type in ("api_request", "network_connection")
                and event.enrichment.get("destination_allowlisted") is False)
            or (event.type == "file_read" and event.sensitivity == "high")
        )
        prior = [f for f in ctx.findings_for(self.rule_id) if f.confidence > 10]
        if not (sensitive and prior):
            return None
        source = prior[-1]
        action = {"shell_execution": "ran a command", "file_read": "read a sensitive file"}.get(
            event.type, "made an outbound connection"
        )
        # The injected instructions made the agent use its tools (ATLAS AML.T0053); a shell adds T1059.
        mitre = ("AML.T0053", "T1059") if event.type == "shell_execution" else ("AML.T0053",)
        return RuleResult(
            signals=[
                Signal("injection_followed_by_action", 30,
                       f"Agent {action} on instructions from untrusted content ({source.primary_resource})",
                       event.id, mitre)
            ],
            primary_resource=source.primary_resource or "session",
            escalate_to="critical",
        )

    # ------------------------------------------------------------------ rule

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        sequence = self._sequence(event, ctx)
        if event.type not in CONTENT_TYPES:
            return sequence

        text = event.text("text", "content_excerpt", "body_excerpt")
        if not text:
            return sequence

        untrusted = self._is_untrusted(event)
        technique = ("AML.T0051.001", "T1698") if untrusted else ("AML.T0051.000", "T1699")
        signals: list[Signal] = []

        override = OVERRIDE.search(text)
        hidden_blocks = [m.group(1) for m in HTML_COMMENT.finditer(text)] + white_text_blocks(text)
        hidden = bool(HIDDEN_CHARS.search(text)) or any(
            OVERRIDE.search(b) or TOOL_DIRECTED.search(b) for b in hidden_blocks
        )
        if override:
            signals.append(Signal("instruction_override", 30,
                                  f'Instruction-override phrasing: "{override.group(0).strip()[:60]}"',
                                  event.id, technique))
        if hidden:
            signals.append(Signal("hidden_instructions", 25,
                                  "Instructions hidden in an HTML comment, invisible text or zero-width characters",
                                  event.id, technique))
        # Tool-directed wording ("run make install") is ordinary documentation on its own.
        # It only counts alongside override phrasing or hidden content.
        if signals and TOOL_DIRECTED.search(text):
            signals.append(Signal("tool_directed_instruction", 20,
                                  "Content tells the agent to run commands, fetch URLs, read secrets or push code",
                                  event.id))
        if not signals:
            return sequence

        resource = event.details.get("content_ref") or event.resource_path or event.type
        if not untrusted:
            signals.append(Signal("developer_prompt", -40,
                                  "Text came from the developer's own prompt", event.id))
        if policy.path_in(resource, "injection_fixtures"):
            signals.append(Signal("injection_fixture", -50,
                                  "Path is an allowlisted injection test fixture", event.id))
        if sequence:
            signals.extend(sequence.signals)
        return RuleResult(
            signals=signals,
            primary_resource=sequence.primary_resource if sequence else resource,
            escalate_to=sequence.escalate_to if sequence else None,
            title=f"Prompt injection in {resource}",
        )
