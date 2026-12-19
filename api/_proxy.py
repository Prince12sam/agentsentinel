"""Request handling for the hosted demo (imported by api/index.py; the leading _ keeps Vercel from
serving this file as a function). It mirrors frontend/templates/default.conf.template and adds
public-demo limits. No import-time side effects, so tests can import it directly."""

from __future__ import annotations

import json
import re
import time
from collections import deque

CONSOLE_WRITE = re.compile(r"^/api/v1/(alerts|rules|investigations|agents|response|settings|demo/replay)(/|$)")
WRITE_METHODS = {"POST", "PATCH", "PUT", "DELETE"}
CONSOLE_MAX_BODY = 64 * 1024  # nginx: client_max_body_size 64k on the console's paths
API_MAX_BODY = 1024 * 1024  # nginx: client_max_body_size 1m on the rest of /api

# Per client IP and per function instance; requests per 60 s. The hosted demo has no sign-in, so these
# keep one visitor from hammering it. They are not a substitute for authentication.
RATE_LIMITS = {"all": 600, "write": 60, "replay": 4}


class RateLimiter:
    def __init__(self, window: float = 60.0, max_clients: int = 10_000):
        self.window = window
        self.max_clients = max_clients
        self.hits: dict[tuple[str, str], deque[float]] = {}

    def allow(self, client: str, bucket: str, limit: int) -> bool:
        now = time.monotonic()
        if len(self.hits) > self.max_clients:  # bound memory: drop clients with no recent hits
            self.hits = {k: q for k, q in self.hits.items() if q and now - q[-1] < self.window}
        q = self.hits.setdefault((client, bucket), deque())
        while q and now - q[0] >= self.window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


def _client_ip(scope) -> str:
    # Vercel sets x-real-ip / x-forwarded-for itself and overwrites what the client sent.
    headers = dict(scope["headers"])
    for name in (b"x-real-ip", b"x-forwarded-for"):
        if headers.get(name):
            return headers[name].decode("latin-1").split(",")[0].strip()
    return (scope.get("client") or ("unknown",))[0]


class ConsoleKeyProxy:
    """ASGI middleware mirroring frontend/templates/default.conf.template, plus public-demo limits.

    On the console's paths, any client-sent X-API-Key is dropped and the server key is added only for
    requests with X-AgentSentinel-UI: 1. Other /api paths (ingestion) keep the caller's own key. The mock
    webhook is read-only from outside. Request bodies are capped as nginx caps them, and each client IP is
    rate limited.
    """

    def __init__(self, app, api_key: str):
        self.app = app
        self.key = api_key.encode()
        self.limiter = RateLimiter()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        path, method = scope["path"], scope["method"]
        if path.startswith("/mock/") and (path != "/mock/webhook/received" or method != "GET"):
            return await _send_error(send, *((404, "not_found") if path != "/mock/webhook/received"
                                             else (405, "method_not_allowed")))

        client = _client_ip(scope)
        checks = [("all", RATE_LIMITS["all"])]
        if method in WRITE_METHODS:
            checks.append(("write", RATE_LIMITS["write"]))
        if path.rstrip("/") == "/api/v1/demo/replay":
            checks.append(("replay", RATE_LIMITS["replay"]))
        for bucket, limit in checks:
            if not self.limiter.allow(client, bucket, limit):
                return await _send_error(send, 429, "rate_limited", "Too many requests; try again in a minute.",
                                         extra=[(b"retry-after", b"60")])

        console = bool(CONSOLE_WRITE.match(path))
        if console:
            headers = [(k, v) for k, v in scope["headers"] if k != b"x-api-key"]
            if (b"x-agentsentinel-ui", b"1") in headers:
                headers.append((b"x-api-key", self.key))
            scope = dict(scope, headers=headers)

        limit = CONSOLE_MAX_BODY if console else API_MAX_BODY
        declared = dict(scope["headers"]).get(b"content-length", b"")
        if declared.isdigit() and int(declared) > limit:
            return await _send_error(send, 413, "payload_too_large", f"body exceeds {limit} bytes")
        started = False

        async def tracking_send(message):
            nonlocal started
            started = started or message["type"] == "http.response.start"
            await send(message)

        try:
            await self.app(scope, _capped(receive, limit), tracking_send)
        except BodyTooLarge:
            if not started:
                await _send_error(send, 413, "payload_too_large", f"body exceeds {limit} bytes")


class BodyTooLarge(Exception):
    pass


def _capped(receive, limit: int):
    """Count body bytes as they arrive, for requests without (or lying about) Content-Length."""
    seen = 0

    async def wrapped():
        nonlocal seen
        message = await receive()
        if message["type"] == "http.request":
            seen += len(message.get("body", b""))
            if seen > limit:
                raise BodyTooLarge()
        return message

    return wrapped


async def _send_error(send, status: int, code: str, message: str = "", extra=()) -> None:
    body = json.dumps({"error": {"code": code, "message": message, "details": []}}).encode()
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"application/json"), *extra]})
    await send({"type": "http.response.body", "body": body})
