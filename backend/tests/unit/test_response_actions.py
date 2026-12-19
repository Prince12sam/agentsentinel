"""Quarantine sandbox and webhook client (docs/alerting-and-response.md §4)."""

import json
import os

import httpx
import pytest

from app.response.quarantine import QUARANTINE_DIR, quarantine
from app.response.webhook import MOCK, SIGNATURE_HEADER, WebhookClient, is_mock_url, sign, verify


@pytest.fixture()
def root(tmp_path):
    ws = tmp_path / "workspace"
    (ws / "payments-api" / "src").mkdir(parents=True)
    (ws / "payments-api" / "src" / "app.py").write_text("print('hi')\n", encoding="utf-8")
    (tmp_path / "outside.txt").write_text("do not touch", encoding="utf-8")
    return ws


def q(root, resource, rule="AS-002", repo="payments-api"):
    return quarantine(root, alert_id="ALT-0001", rule_id=rule, repository=repo, resource=resource)


def test_copies_inside_sandbox_and_leaves_original(root):
    original = root / "payments-api" / "src" / "app.py"
    before = original.read_bytes(), original.stat().st_mtime_ns
    res = q(root, "src/app.py")
    assert res.ok and res.details["copy"] == f"{QUARANTINE_DIR}/ALT-0001/app.py"
    assert (root / QUARANTINE_DIR / "ALT-0001" / "app.py").read_bytes() == before[0]
    marker = json.loads((root / QUARANTINE_DIR / "ALT-0001" / ".quarantined").read_text(encoding="utf-8"))
    assert marker["resource"] == "src/app.py" and len(marker["sha256"]) == 64
    assert (original.read_bytes(), original.stat().st_mtime_ns) == before


@pytest.mark.parametrize("resource", ["../../outside.txt", "/etc/passwd", "C:/Windows/win.ini", "src/../../x",
                                      "src\\app.py", "./src/app.py", "src/a b.py"])
def test_rejects_paths_that_could_escape(root, resource):
    res = q(root, resource)
    assert res.ok  # the flag is still recorded
    assert res.details["copy"].startswith("rejected")
    assert not (root / QUARANTINE_DIR).exists()
    assert (root.parent / "outside.txt").read_text(encoding="utf-8") == "do not touch"


def test_rejects_bad_repository(root):
    assert q(root, "src/app.py", repo="../workspace").details["copy"].startswith("rejected")
    assert q(root, "src/app.py", repo=None).details["copy"].startswith("rejected")
    for name in (".", "..", ".quarantine"):
        assert q(root, "src/app.py", repo=name).details["copy"] == "rejected: invalid repository"


def test_rejects_symlinks(root):
    link = root / "payments-api" / "link"
    try:
        os.symlink(root.parent, link, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need extra privileges on this platform")
    res = q(root, "link/outside.txt")
    assert res.details["copy"] == "rejected: symlink"
    assert not (root / QUARANTINE_DIR).exists()


def test_missing_file_and_non_file_resources_are_flagged_only(root):
    assert q(root, "src/missing.py").details["copy"] == "not present in the sample workspace"
    res = q(root, "paste.example", rule="AS-005")
    assert res.ok and res.details["kind"] == "destination" and "copy" not in res.details
    res = quarantine(root, alert_id="ALT-0002", rule_id="AS-004", repository="x", resource="shell",
                     session_id="session-9")
    assert res.details["resource"] == "session-9"
    assert not (root / QUARANTINE_DIR).exists()


# ----------------------------------------------------------------------------- webhook


def test_signature_roundtrip():
    body = b'{"alert_id":"ALT-0001"}'
    assert verify("k", body, sign("k", body))
    assert not verify("k", body, sign("other", body))
    assert not verify("k", body, None)


def test_mock_url_detection():
    assert is_mock_url("http://backend:8000/mock/webhook")
    assert is_mock_url("http://127.0.0.1:8000/mock/webhook/")
    assert not is_mock_url("https://soc.example.com/mock/webhook")
    assert not is_mock_url("http://localhost:8000/other")


def test_server_error_fails_after_three_attempts_without_raising():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(500)

    sleeps = []
    client = WebhookClient(url="https://soc.example.com/hook", secret="k", attempts=3, backoff=0.5,
                           sleep=sleeps.append, transport=httpx.MockTransport(handler))
    d = client.send({"alert_id": "ALT-0001"})
    assert not d.ok and d.attempts == 3 and d.status_code == 500 and len(calls) == 3
    assert sleeps == [0.5, 1.0]  # exponential back-off between attempts
    assert verify("k", calls[0].content, calls[0].headers[SIGNATURE_HEADER])


def test_network_error_is_reported():
    def handler(request):
        raise httpx.ConnectTimeout("timed out")

    d = WebhookClient(url="https://soc.example.com/hook", secret="k", backoff=0,
                      transport=httpx.MockTransport(handler)).send({})
    assert not d.ok and d.attempts == 3 and "ConnectTimeout" in d.error


def test_recovers_on_second_attempt():
    answers = iter([503, 200])
    d = WebhookClient(url="https://soc.example.com/hook", secret="k", backoff=0,
                      transport=httpx.MockTransport(lambda r: httpx.Response(next(answers)))).send({})
    assert d.ok and d.attempts == 2


def test_in_process_mock_and_outage():
    MOCK.clear()
    ok = WebhookClient(url="http://backend:8000/mock/webhook", secret="k", backoff=0).send({"alert_id": "A"})
    assert ok.ok and MOCK.items()[0]["payload"] == {"alert_id": "A"}
    down = WebhookClient(url="http://backend:8000/mock/webhook", secret="k", backoff=0,
                         simulate_failure=True).send({"alert_id": "B"})
    assert not down.ok and down.attempts == 3 and down.status_code == 503
    assert len(MOCK.items()) == 1
    MOCK.clear()
