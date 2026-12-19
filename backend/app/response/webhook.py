"""Signed SOC webhook (docs/alerting-and-response.md §4) and the built-in mock receiver.

Every request carries `X-AgentSentinel-Signature: sha256=<hex HMAC-SHA256 of the raw body>`.
Delivery: WEBHOOK_ATTEMPTS attempts (default 3), WEBHOOK_TIMEOUT_SECONDS each, exponential back-off.
A failure is returned to the caller as a result and never raised.

The default WEBHOOK_URL points at the backend's own /mock/webhook. Those deliveries are handed to the
mock in-process instead of over HTTP, so nothing leaves the machine and a single-worker server cannot
deadlock on itself. The mock keeps the last 100 receipts in memory for the Settings screen.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any
from urllib.parse import urlsplit

import httpx

SIGNATURE_HEADER = "X-AgentSentinel-Signature"
MOCK_PATH = "/mock/webhook"
LOCAL_HOSTS = {"backend", "localhost", "127.0.0.1", "::1"}


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def verify(secret: str, body: bytes, signature: str | None) -> bool:
    return bool(signature) and hmac.compare_digest(sign(secret, body), signature)


def encode(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()


def is_mock_url(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme in ("http", "https") and parts.hostname in LOCAL_HOSTS and parts.path.rstrip("/") == MOCK_PATH


# ----------------------------------------------------------------------------- mock receiver


class MockReceiver:
    def __init__(self, size: int = 100):
        self._items: deque[dict[str, Any]] = deque(maxlen=size)
        self._lock = Lock()

    def receive(self, body: bytes, signature: str | None, *, secret: str, fail: bool) -> int:
        """Returns the HTTP status the mock answers with."""
        if fail:
            return 503  # simulated outage (Settings → Integrations)
        if not verify(secret, body, signature):
            return 401
        try:
            payload = json.loads(body)
        except ValueError:
            return 400
        with self._lock:
            self._items.appendleft({"received_at": datetime.now(timezone.utc).isoformat(), "signature_valid": True,
                                    "payload": payload})
        return 202

    def items(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._items)

    def clear(self) -> None:
        with self._lock:
            self._items.clear()


MOCK = MockReceiver()


# ----------------------------------------------------------------------------- client


@dataclass
class Delivery:
    ok: bool
    attempts: int
    status_code: int | None = None
    error: str | None = None
    log: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class WebhookClient:
    url: str
    secret: str
    timeout: float = 5.0
    attempts: int = 3
    backoff: float = 0.5
    simulate_failure: bool = False
    sleep: Callable[[float], None] = time.sleep
    transport: httpx.BaseTransport | None = None  # tests inject a mock transport

    def send(self, payload: dict[str, Any]) -> Delivery:
        body = encode(payload)
        signature = sign(self.secret, body)
        log: list[dict[str, Any]] = []
        status: int | None = None
        error: str | None = None
        for attempt in range(1, max(1, self.attempts) + 1):
            status, error = self._post(body, signature)
            log.append({"attempt": attempt, "status": status, "error": error})
            if status is not None and 200 <= status < 300:
                return Delivery(True, attempt, status, None, log)
            if attempt < self.attempts and self.backoff > 0:
                self.sleep(self.backoff * 2 ** (attempt - 1))
        return Delivery(False, len(log), status, error or f"HTTP {status}", log)

    def _post(self, body: bytes, signature: str) -> tuple[int | None, str | None]:
        if is_mock_url(self.url) and self.transport is None:
            return MOCK.receive(body, signature, secret=self.secret, fail=self.simulate_failure), None
        headers = {"Content-Type": "application/json", SIGNATURE_HEADER: signature,
                   "User-Agent": "AgentSentinel-webhook/0.1"}
        try:
            with httpx.Client(timeout=self.timeout, transport=self.transport, follow_redirects=False) as client:
                return client.post(self.url, content=body, headers=headers).status_code, None
        except httpx.HTTPError as exc:
            return None, f"{type(exc).__name__}: {exc}"[:200]
