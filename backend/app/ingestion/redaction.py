"""Secret redaction (docs/event-schema.md §6).

AgentSentinel must not become a secret store. Every string in an event is scanned before it is
persisted. Each match becomes ``[REDACTED:<type>:<fp8>]``; the full HMAC-SHA256 fingerprint is kept
so rules can tell that *the same* secret appears in two places without ever storing it.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

# Ordered: specific token formats first, the generic heuristic last.
TOKEN_DETECTORS: list[tuple[str, re.Pattern[str]]] = [
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
            r"[\s\S]*?(?:-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----|$)"
        ),
    ),
    ("aws", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}")),
    ("anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]

# NAME=value / "name": "value" where NAME mentions a credential. Only the value is redacted.
ASSIGNMENT = re.compile(
    r"(?i)[\w.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)[\w.-]*"
    r"[\"']?\s*[=:]\s*[\"']?(?P<value>[^\s\"',;}]{8,})"
)
# Only unmistakable placeholder *shapes* are exempt. Substrings such as "example" are deliberately
# not: a real secret may contain them, and over-redaction is the safe failure mode.
PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]*\}\}|x{4,}|\*{4,}|your[_-][\w-]*)$",
    re.IGNORECASE,
)
MIN_ENTROPY = 3.5
MARKER = re.compile(r"\[REDACTED:[a-z_]+:[0-9a-f]{8}\]")


def shannon_entropy(value: str) -> float:
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


@dataclass
class Redaction:
    field: str
    type: str
    fingerprint: str

    def as_dict(self) -> dict[str, str]:
        return {"field": self.field, "type": self.type, "fp8": self.fingerprint[:8]}


@dataclass
class RedactionResult:
    value: Any
    redactions: list[Redaction] = field(default_factory=list)

    @property
    def fingerprints(self) -> list[str]:
        return sorted({r.fingerprint for r in self.redactions})


class Redactor:
    def __init__(self, salt: str):
        if not salt:
            raise ValueError("fingerprint salt must not be empty")
        self._key = salt.encode()

    def fingerprint(self, secret: str) -> str:
        return hmac.new(self._key, secret.encode(), hashlib.sha256).hexdigest()

    def redact_text(self, text: str, field_name: str = "") -> tuple[str, list[Redaction]]:
        found: list[Redaction] = []

        def replace(kind: str, secret: str) -> str:
            fp = self.fingerprint(secret)
            found.append(Redaction(field_name, kind, fp))
            return f"[REDACTED:{kind}:{fp[:8]}]"

        for kind, pattern in TOKEN_DETECTORS:
            text = pattern.sub(lambda m, k=kind: replace(k, m.group(0)), text)

        def assignment(m: re.Match[str]) -> str:
            value = m.group("value")
            if MARKER.search(value) or PLACEHOLDER.match(value) or shannon_entropy(value) < MIN_ENTROPY:
                return m.group(0)
            start, end = m.span("value")
            whole = m.group(0)
            offset = m.start()
            return whole[: start - offset] + replace("generic", value) + whole[end - offset :]

        text = ASSIGNMENT.sub(assignment, text)
        return text, found

    def redact(self, obj: Any, path: str = "") -> RedactionResult:
        """Recursively redact every string value (keys are left alone)."""
        if isinstance(obj, str):
            value, found = self.redact_text(obj, path)
            return RedactionResult(value, found)
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            found = []
            for k, v in obj.items():
                r = self.redact(v, f"{path}.{k}" if path else str(k))
                out[k] = r.value
                found.extend(r.redactions)
            return RedactionResult(out, found)
        if isinstance(obj, list):
            items, found = [], []
            for i, v in enumerate(obj):
                r = self.redact(v, f"{path}[{i}]")
                items.append(r.value)
                found.extend(r.redactions)
            return RedactionResult(items, found)
        return RedactionResult(obj)
