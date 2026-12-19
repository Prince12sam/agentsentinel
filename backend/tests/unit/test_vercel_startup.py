"""api/index.py: starts without a configured key, and a failed start answers 503 without leaking secrets."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]

PROBE = """
import json, runpy, sys
ns = runpy.run_path(sys.argv[1])
from starlette.testclient import TestClient
r = TestClient(ns["app"]).get("/api/v1/health")
print(json.dumps({"status": r.status_code, "body": r.json()}))
"""


def _run(tmp_path: Path, **env: str) -> dict:
    full = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTSENTINEL_", "VERCEL"))}
    full.update({"TMPDIR": str(tmp_path), "TEMP": str(tmp_path), "TMP": str(tmp_path), **env})
    for name in ("DATABASE_URL", "QUARANTINE_ROOT", "SAMPLE_DATA_DIR", "CORS_ORIGINS", "ENV"):
        full.pop(name, None)
    out = subprocess.run(
        [sys.executable, "-c", PROBE, str(ROOT / "api" / "index.py")],
        env=full, capture_output=True, text=True, timeout=120, check=True,
    )
    return json.loads(out.stdout.strip().splitlines()[-1])


def test_missing_key_on_vercel_uses_a_random_key(tmp_path):
    result = _run(tmp_path, VERCEL="1")
    assert result["status"] == 200
    assert result["body"]["public_demo"] is True


def test_random_key_is_not_the_public_default():
    probe = (
        "import os, runpy, sys; runpy.run_path(sys.argv[1]); "
        "k = os.environ['AGENTSENTINEL_API_KEY']; print(len(k) >= 32 and k != 'change-me')"
    )
    env = {k: v for k, v in os.environ.items() if not k.startswith(("AGENTSENTINEL_", "VERCEL"))}
    env.update({"VERCEL": "1", "AGENTSENTINEL_API_KEY": "change-me"})
    out = subprocess.run([sys.executable, "-c", probe, str(ROOT / "api" / "index.py")],
                         env=env, capture_output=True, text=True, timeout=120, check=True)
    assert out.stdout.strip().splitlines()[-1] == "True"


def test_startup_error_never_echoes_secret_values(tmp_path):
    secret = "s3cret-value-that-must-not-leak"
    result = _run(tmp_path, VERCEL="1", AGENTSENTINEL_API_KEY=secret, CORRELATION_WINDOW_SECONDS=secret)
    assert result["status"] == 503
    assert secret not in json.dumps(result)
    assert "correlation_window_seconds" in result["body"]["detail"].lower()


def test_configured_deployment_starts(tmp_path):
    result = _run(tmp_path, VERCEL="1", AGENTSENTINEL_API_KEY="a-real-key-for-tests")
    assert result["status"] == 200
    assert result["body"]["public_demo"] is True
