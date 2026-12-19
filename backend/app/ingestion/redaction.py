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
    ("github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{22,}+)")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}")),
    ("anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}")),
    ("openai", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    # Starts only where a run of token characters starts (checking ahead for an "eyJ" header in it), so each
    # run is scanned once. A prefix such as "x-" before the header is redacted with the token.
    ("jwt", re.compile(r"(?<![A-Za-z0-9_-])(?=[A-Za-z0-9_-]*?\beyJ[A-Za-z0-9_-]{8})[A-Za-z0-9_-]++\.eyJ[A-Za-z0-9_-]{8,}+\.[A-Za-z0-9_-]{8,}+")),
]

# NAME=value / "name": "value" where NAME mentions a credential. Only the value is redacted.
# Matching is anchored on each "=" / ":" and walks back over the name, so the cost is linear in the input.
# (A single regex with a free-floating [\w.-]* name took minutes on a few KB of "tokentoken…", which
# would let one crafted event stall ingestion.)
CREDENTIAL_NAME = re.compile(r"(?i)password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key")
SEPARATOR = re.compile(r"[=:]")
VALUE_AFTER = re.compile(r"\s*[\"']?(?P<value>[^\s\"',;}]{8,})")
# Only unmistakable placeholder *shapes* are exempt. Substrings such as "example" are deliberately
# not: a real secret may contain them, and over-redaction is the safe failure mode.
PLACEHOLDER = re.compile(
    r"^(?:<[^>]*>|\$\{[^}]*\}|\$[A-Z_][A-Z0-9_]*|\{\{[^}]*\}\}|x{4,}|\*{4,}|your[_-][\w-]*)$",
    re.IGNORECASE,
)
MIN_ENTROPY = 3.5
MARKER = re.compile(r"\[REDACTED:[a-z_]+:[0-9a-f]{8}\]")


def _name_before(text: str, i: int, lo: int) -> str:
    """The [\\w.-]+ name ending just before text[i], allowing a closing quote and whitespace in between.

    The walk stops at the first character that cannot be part of a name, and every separator is such a
    character, so walks for different separators never overlap: the total work stays linear.
    """
    j = i
    while j > lo and text[j - 1].isspace():
        j -= 1
    if j > lo and text[j - 1] in "\"'":
        j -= 1
    end = j
    while j > lo and (text[j - 1].isalnum() or text[j - 1] in "_.-"):
        j -= 1
    return text[j:end]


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

        text = self._redact_assignments(text, replace)
        return text, found

    @staticmethod
    def _redact_assignments(text: str, replace) -> str:
        out: list[str] = []
        done = 0  # text[:done] is already in out
        pos = 0
        while (sep := SEPARATOR.search(text, pos)) is not None:
            i = sep.start()
            pos = i + 1
            if i < done:
                continue
            name = _name_before(text, i, done)
            if not name or not CREDENTIAL_NAME.search(name):
                continue
            m = VALUE_AFTER.match(text, i + 1)
            if not m:
                continue
            value = m.group("value")
            vstart, vend = m.span("value")
            pos = vend  # whatever happens, never rescan this value: keeps the loop linear
            if MARKER.search(value) or PLACEHOLDER.match(value) or shannon_entropy(value) < MIN_ENTROPY:
                continue
            out.append(text[done:vstart])
            out.append(replace("generic", value))
            done = vend
        out.append(text[done:])
        return "".join(out)

    def redact(self, obj: Any, path: str = "") -> RedactionResult:
        """Recursively redact every string, keys included: a secret pasted as a JSON key is still a secret."""
        if isinstance(obj, str):
            value, found = self.redact_text(obj, path)
            return RedactionResult(value, found)
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            found = []
            for k, v in obj.items():
                key, key_found = self.redact_text(k, f"{path}.<key>" if path else "<key>") if isinstance(k, str) \
                    else (k, [])
                found.extend(key_found)
                r = self.redact(v, f"{path}.{key}" if path else str(key))
                out[key] = r.value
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
