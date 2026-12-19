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

# The deployed bundle is read-only, so quarantine works on a /tmp copy of the sample workspace.
if not _WORKSPACE.exists():
    shutil.copytree(ROOT / "sample-workspace", _WORKSPACE, ignore=shutil.ignore_patterns(".quarantine"))

from app.config import get_settings  # noqa: E402
from app.main import create_app, startup  # noqa: E402
from _proxy import ConsoleKeyProxy  # noqa: E402

_settings = get_settings()
if os.environ.get("VERCEL") and _settings.api_key in ("", "change-me"):
    raise RuntimeError("Set AGENTSENTINEL_API_KEY in the Vercel project settings before deploying.")

startup()
app = create_app()
app.add_middleware(ConsoleKeyProxy, api_key=_settings.api_key)
