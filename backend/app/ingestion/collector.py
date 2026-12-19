"""Payload parsing and size limits for single, JSON-array and NDJSON bodies."""

from __future__ import annotations

import json
from typing import Any


class PayloadTooLarge(Exception):
    pass


class MalformedPayload(Exception):
    pass


# Real events nest a few levels (details, metadata). Deeper input is refused before it reaches the
# recursive redaction and detection code. json.loads itself raises RecursionError on extreme nesting.
MAX_DEPTH = 32


class TooDeep(ValueError):
    pass


def _depth_ok(value: Any, limit: int) -> bool:
    stack = [(value, 1)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict):
            children = node.values()
        elif isinstance(node, list):
            children = node
        else:
            continue
        if depth > limit:
            return False
        stack.extend((child, depth + 1) for child in children)
    return True


def _loads(text: str | bytes, limit: int = MAX_DEPTH) -> Any:
    try:
        value = json.loads(text)
    except RecursionError:
        raise TooDeep(f"JSON is nested deeper than {limit} levels") from None
    if not _depth_ok(value, limit):
        raise TooDeep(f"JSON is nested deeper than {limit} levels")
    return value


def check_size(body: bytes, max_bytes: int) -> None:
    if len(body) > max_bytes:
        raise PayloadTooLarge(f"body is {len(body)} bytes; the limit is {max_bytes}")


def parse_single(body: bytes) -> Any:
    try:
        return _loads(body)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MalformedPayload(f"body is not valid JSON: {exc}") from None
    except TooDeep as exc:
        raise MalformedPayload(str(exc)) from None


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
            data = _loads(text, MAX_DEPTH + 1)  # +1 for the array itself
        except json.JSONDecodeError as exc:
            raise MalformedPayload(f"body is not a valid JSON array: {exc}") from None
        except TooDeep as exc:
            raise MalformedPayload(str(exc)) from None
        if not isinstance(data, list):
            raise MalformedPayload("expected a JSON array of events")
        items = [(i + 1, item) for i, item in enumerate(data)]
    else:
        for n, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                items.append((n, _loads(line)))
            except json.JSONDecodeError as exc:
                errors.append({"line": n, "message": f"invalid JSON: {exc.msg}"})
            except TooDeep as exc:
                errors.append({"line": n, "message": str(exc)})

    if len(items) + len(errors) > max_events:
        raise PayloadTooLarge(f"batch has {len(items) + len(errors)} events; the limit is {max_events}")
    return items, errors
