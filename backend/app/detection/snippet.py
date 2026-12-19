"""Raw evidence snippets for alerts (docs/alerting-and-response.md §1).

A snippet is a short verbatim excerpt of the event that produced a signal: the command that ran, the request
line and body, the injected instruction, the package that was installed. It is cut from the *normalized* event,
which is redacted at ingestion, so a credential only ever appears as ``[REDACTED:<type>:<fingerprint>]``.
"""

from __future__ import annotations

from typing import Any

MAX_CHARS = 320


def _clip(text: str, limit: int = MAX_CHARS) -> str:
    text = text.strip()
    return text if len(text) <= limit else text[: limit - 1].rstrip() + "…"


def excerpt(event: dict[str, Any]) -> str:
    """The most telling raw text of one normalized event."""
    d: dict[str, Any] = event.get("details") or {}
    path = (event.get("resource") or {}).get("path")
    kind = event.get("event_type")

    def field(*names: str) -> str | None:
        return next((v for n in names if isinstance(v := d.get(n), str) and v.strip()), None)

    match kind:
        case "shell_execution":
            text = field("command") or path or ""
        case "api_request":
            line = f"{d.get('method', 'REQUEST')} {d.get('url') or path or ''}".strip()
            body = field("body_excerpt")
            text = f"{line}\n{body}" if body else line
        case "network_connection":
            host = d.get("destination_host") or path or ""
            text = f"connect {host}:{d['port']}" if d.get("port") else f"connect {host}"
        case "prompt_submitted":
            text = field("text") or ""
        case "file_read" | "file_write":
            body = field("content_excerpt", "diff_excerpt")
            text = f"{path}\n{body}" if body and path else (body or path or "")
        case "git_operation":
            line = " ".join(str(x) for x in ["git", d.get("operation") or event.get("action"), d.get("remote"), d.get("ref"),
                                              *(d.get("flags") or [])] if x)
            body = field("diff_excerpt", "content_excerpt")
            text = f"{line}\n{body}" if body else line
        case "dependency_operation":
            text = f"{event.get('action') or 'install'} {d.get('package')}@{d.get('version')} from {d.get('registry')}"
            if d.get("has_install_scripts"):
                text += " (runs install scripts)"
        case "secret_detected":
            text = f"{d.get('secret_type', 'secret')} at {d.get('location') or path}"
        case _:
            text = field("text", "content_excerpt", "diff_excerpt", "body_excerpt", "command") or f"{kind} {path or ''}"
    return _clip(text)


def strongest(evidence: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The snippet behind the highest-weight signal: the headline raw evidence of an alert."""
    with_snippet = [e for e in evidence if e.get("snippet")]
    if not with_snippet:
        return None
    best = max(with_snippet, key=lambda e: e.get("weight", 0))
    return {"event_id": best.get("event_id"), "signal": best.get("signal"), "text": best["snippet"]}
