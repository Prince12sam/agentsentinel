from __future__ import annotations

import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

BACKEND_ROOT = Path(__file__).resolve().parents[1]
API_KEY = "test-key"
AUTH = {"X-API-Key": API_KEY}


def make_event(**overrides) -> dict:
    """A valid event; override top-level keys as needed."""
    event = {
        "event_id": "evt-test-001",
        "timestamp": "2026-12-01T10:00:00Z",
        "agent": {"id": "agent-001", "name": "cursor", "version": "1.0"},
        "user": "developer-001",
        "repository": "payments-api",
        "event_type": "file_read",
        "action": "read",
        "resource": {"type": "file", "path": "src/app.py"},
        "context": {"session_id": "session-1", "source": "ide", "parent_event_id": None,
                    "instruction_source": "developer_prompt"},
        "details": {},
        "result": "success",
        "metadata": {},
    }
    event.update(overrides)
    return event
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))


@pytest.fixture()
def settings_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point every setting at a throwaway directory."""
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    monkeypatch.setenv("QUARANTINE_ROOT", str(tmp_path / "workspace"))
    monkeypatch.setenv("FINGERPRINT_SALT", "test-salt")
    monkeypatch.setenv("SAMPLE_DATA_DIR", str(BACKEND_ROOT.parent / "sample-data"))
    monkeypatch.setenv("AGENTSENTINEL_API_KEY", API_KEY)
    monkeypatch.setenv("WEBHOOK_SECRET", "test-webhook-secret")
    monkeypatch.setenv("WEBHOOK_BACKOFF_SECONDS", "0")
    monkeypatch.chdir(tmp_path)  # keep stray relative paths out of the repo

    from app.config import get_settings
    from app.database import reset_engine
    from app.detection import policy
    from app.response.webhook import MOCK

    get_settings.cache_clear()
    reset_engine()
    policy.clear_overrides()
    MOCK.clear()
    yield tmp_path
    reset_engine()
    policy.clear_overrides()
    MOCK.clear()
    get_settings.cache_clear()


@pytest.fixture()
def client(settings_env: Path) -> Iterator[TestClient]:
    from app.main import create_app

    with TestClient(create_app()) as c:
        yield c


@pytest.fixture()
def db(settings_env: Path) -> Iterator[Session]:
    from app.database import init_db, session_scope

    init_db()
    with session_scope() as session:
        yield session
