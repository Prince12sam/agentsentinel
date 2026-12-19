"""Payload parsing and size limits for single, JSON-array and NDJSON bodies."""

from __future__ import annotations

import json
from typing import Any


class PayloadTooLarge(Exception):
    pass


class MalformedPayload(Exception):
    pass


def check_size(body: bytes, max_bytes: int) -> None:
    if len(body) > max_bytes:
        raise PayloadTooLarge(f"body is {len(body)} bytes; the limit is {max_bytes}")


def parse_single(body: bytes) -> Any:
    try:
        return json.loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MalformedPayload(f"body is not valid JSON: {exc}") from None


def parse_batch(body: bytes, content_type: str, max_events: int) -> tuple[list[tuple[int, Any]], list[dict]]:
    """Return ([(line, payload)], [parse errors]). NDJSON lines are 1-based; array items too."""
    try:
        text = body.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise MalformedPayload("body is not UTF-8") from None

    items: list[tuple[int, Any]] = []
    errors: list[dict] = []
    stripped = text.lstrip()
    is_ndjson = "ndjson" in content_type or "jsonlines" in content_type or not stripped.startswith("[")

    if not is_ndjson:
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise MalformedPayload(f"body is not a valid JSON array: {exc}") from None
        if not isinstance(data, list):
            raise MalformedPayload("expected a JSON array of events")
        items = [(i + 1, item) for i, item in enumerate(data)]
    else:
        for n, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append((n, json.loads(line)))
            except json.JSONDecodeError as exc:
                errors.append({"line": n, "message": f"invalid JSON: {exc.msg}"})

    if len(items) + len(errors) > max_events:
        raise PayloadTooLarge(f"batch has {len(items) + len(errors)} events; the limit is {max_events}")
    return items, errors
