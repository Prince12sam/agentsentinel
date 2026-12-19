"""Vercel entry point: serves the AgentSentinel API as one Python function (docs/deploy-vercel.md).

Vercel builds the React console as static files and rewrites /api/*, /docs, /openapi.json and
/mock/webhook/received to this function. Everything else about the demo stays as in Docker:

* Storage is SQLite in the function's /tmp. It is per instance and lost when the instance is recycled,
  so the hosted demo re-seeds itself from sample-data/ on every cold start. Treat it as a demo, not a
  system of record.
* Quarantine still only copies files inside a copy of sample-workspace/ under /tmp. Nothing else is
  read or written.
* The webhook keeps its default (the built-in mock, in-process). Nothing leaves the function.
* The API key stays server-side. ConsoleKeyProxy (api/_proxy.py) does what nginx does in Docker: it adds the key
  to the console's write calls only when they carry the X-AgentSentinel-UI header, which forces a CORS
  preflight that this API never grants to another origin. It also caps request bodies as nginx does
  and rate limits each client IP, because the hosted demo has no sign-in.
"""

from __future__ import annotations

import os
import secrets
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "backend"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

_TMP = Path(tempfile.gettempdir()) / "agentsentinel"
_WORKSPACE = _TMP / "sample-workspace"

os.environ.setdefault("ENV", "demo")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{(_TMP / 'data' / 'agentsentinel.db').as_posix()}")
os.environ.setdefault("QUARANTINE_ROOT", str(_WORKSPACE))
os.environ.setdefault("SAMPLE_DATA_DIR", str(ROOT / "sample-data"))
os.environ.setdefault("DEMO_SEED_ON_START", "true")
os.environ.setdefault("PUBLIC_DEMO", "true")
# Same-origin deployment: the browser never needs CORS, so grant it to no other origin.
os.environ.setdefault("CORS_ORIGINS", "")
if os.environ.get("VERCEL_PROJECT_PRODUCTION_URL"):
    os.environ.setdefault("CONSOLE_URL", f"https://{os.environ['VERCEL_PROJECT_PRODUCTION_URL']}")

# Environment values that must never appear in the public startup-error message.
_PRIVATE_ENV = ("AGENTSENTINEL_API_KEY", "WEBHOOK_SECRET", "FINGERPRINT_SALT", "DATABASE_URL", "WEBHOOK_URL")


def _build():
    # Without a configured key, each instance makes its own random one rather than use the public default.
    # The console still works (ConsoleKeyProxy adds this instance's key); outside clients cannot write
    # until AGENTSENTINEL_API_KEY is set in the Vercel project.
    if os.environ.get("VERCEL") and os.environ.get("AGENTSENTINEL_API_KEY", "") in ("", "change-me"):
        os.environ["AGENTSENTINEL_API_KEY"] = secrets.token_urlsafe(32)
        print("AGENTSENTINEL_API_KEY is not set: using a random per-instance key; only the console can write.")

    # The deployed bundle is read-only, so quarantine works on a /tmp copy of the sample workspace.
    if not _WORKSPACE.exists():
        shutil.copytree(ROOT / "sample-workspace", _WORKSPACE, ignore=shutil.ignore_patterns(".quarantine"))

    from app.config import get_settings
    from app.main import create_app, startup
    from _proxy import ConsoleKeyProxy

    settings = get_settings()

    startup()
    application = create_app()
    application.add_middleware(ConsoleKeyProxy, api_key=settings.api_key)
    return application


def _startup_error(exc: BaseException) -> str:
    """One line naming why startup failed. It is served publicly, so it never carries input values or secrets."""
    errors = getattr(exc, "errors", None)
    if callable(errors):  # pydantic ValidationError: field names and messages only, never the input
        try:
            detail = "; ".join(
                f"{'.'.join(str(part) for part in e['loc'])}: {e['msg']}"
                for e in errors(include_input=False, include_url=False)
            )
        except Exception:
            detail = "invalid settings"
    else:
        detail = str(exc)
    for name in _PRIVATE_ENV:
        value = os.environ.get(name, "")
        if len(value) >= 4:
            detail = detail.replace(value, f"<{name}>")
    return f"{type(exc).__name__}: {detail}"[:500]


def _failed_app(message: str):
    """Answers every request with 503 and the startup error, so a broken deployment explains itself."""
    import json

    body = json.dumps({"status": "error", "error": "startup_failed", "detail": message}).encode()

    async def failed(scope, receive, send):
        if scope["type"] != "http":
            return
        await send({
            "type": "http.response.start",
            "status": 503,
            "headers": [(b"content-type", b"application/json"), (b"cache-control", b"no-store")],
        })
        await send({"type": "http.response.body", "body": body})

    return failed


def _app_or_error():
    try:
        return _build()
    except Exception as exc:  # pragma: no cover - only a broken deployment gets here
        import traceback

        traceback.print_exc()  # full traceback in the Vercel runtime logs
        return _failed_app(_startup_error(exc))


# Vercel finds the function by this top-level name, so it stays an unindented assignment.
app = _app_or_error()
