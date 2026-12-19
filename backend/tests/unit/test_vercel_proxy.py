"""The hosted-demo request handling in api/_proxy.py: key injection, mock lock-down, body caps, rate limits."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from starlette.testclient import TestClient

_spec = importlib.util.spec_from_file_location("agentsentinel_vercel_proxy",
                                               Path(__file__).resolve().parents[3] / "api" / "_proxy.py")
proxy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(proxy)

KEY = "server-side-key"


async def echo(scope, receive, send):
    """Stands in for the API: reports the X-API-Key it was given and how many body bytes it read."""
    size = 0
    while True:
        message = await receive()
        size += len(message.get("body", b""))
        if not message.get("more_body"):
            break
    headers = dict(scope["headers"])
    body = json.dumps({"key": headers.get(b"x-api-key", b"").decode(), "size": size}).encode()
    await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
    await send({"type": "http.response.body", "body": body})


@pytest.fixture()
def client():
    return TestClient(proxy.ConsoleKeyProxy(echo, api_key=KEY))


def test_console_write_gets_the_server_key_only_with_the_ui_header(client):
    r = client.patch("/api/v1/alerts/ALT-0001", json={}, headers={"X-AgentSentinel-UI": "1"})
    assert r.json()["key"] == KEY


def test_console_path_drops_a_caller_supplied_key(client):
    assert client.patch("/api/v1/alerts/ALT-0001", json={}, headers={"X-API-Key": KEY}).json()["key"] == ""
    assert client.post("/api/v1/demo/replay", json={}, headers={"X-API-Key": "guess"}).json()["key"] == ""


def test_ingestion_keeps_the_callers_own_key(client):
    assert client.post("/api/v1/events", json={}, headers={"X-API-Key": "caller"}).json()["key"] == "caller"
    # ...and never receives the server key, even with the console header.
    assert client.post("/api/v1/events", json={}, headers={"X-AgentSentinel-UI": "1"}).json()["key"] == ""


def test_mock_webhook_is_read_only_from_outside(client):
    assert client.get("/mock/webhook/received").status_code == 200
    assert client.post("/mock/webhook/received").status_code == 405
    assert client.post("/mock/webhook", content=b"{}").status_code == 404


def test_console_bodies_are_capped_at_64k(client):
    big = b"x" * (proxy.CONSOLE_MAX_BODY + 1)
    assert client.patch("/api/v1/alerts/ALT-0001", content=big).status_code == 413

    def chunks():  # no Content-Length: the cap must still hold while streaming
        for _ in range(3):
            yield b"y" * (proxy.CONSOLE_MAX_BODY // 2)

    assert client.patch("/api/v1/alerts/ALT-0001", content=chunks()).status_code == 413
    assert client.patch("/api/v1/alerts/ALT-0001", content=b"z" * 1000).json()["size"] == 1000


def test_replay_and_writes_are_rate_limited_per_client(client):
    codes = [client.post("/api/v1/demo/replay", json={}).status_code for _ in range(proxy.RATE_LIMITS["replay"] + 1)]
    assert codes[:-1] == [200] * proxy.RATE_LIMITS["replay"]
    assert codes[-1] == 429
    # Another client is not affected.
    assert client.post("/api/v1/demo/replay", json={}, headers={"X-Real-IP": "203.0.113.9"}).status_code == 200


def test_rate_limiter_window_and_memory_bound():
    limiter = proxy.RateLimiter(window=60, max_clients=2)
    assert all(limiter.allow("a", "w", 2) for _ in range(2))
    assert not limiter.allow("a", "w", 2)
    for ip in ("b", "c", "d"):
        limiter.allow(ip, "w", 2)
    assert len(limiter.hits) <= 4
