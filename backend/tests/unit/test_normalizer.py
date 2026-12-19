from datetime import datetime, timedelta, timezone

import pytest

from app.detection import policy
from app.ingestion import normalizer, validator
from tests.conftest import make_event

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)


def _validate(ev):
    return validator.validate(ev, now=NOW, max_future_skew_seconds=300)


@pytest.mark.parametrize(
    "path, expected",
    [
        (r"C:\work\payments-api\src\app.py", "src/app.py"),
        ("/home/dev/payments-api/./config/../.env", ".env"),
        ("./src//app.py", "src/app.py"),
        ("src/app.py", "src/app.py"),
    ],
)
def test_paths_are_repo_relative_posix(path, expected):
    assert normalizer.normalize_path(path, "payments-api") == expected


@pytest.mark.parametrize(
    "path, level",
    [
        (".env", "high"), (".env.production", "high"), (".env.example", "low"), ("certs/server.pem", "high"),
        ("deploy/id_rsa", "high"), ("infra/prod.tfstate", "high"), (".github/workflows/ci.yml", "medium"),
        ("docker-compose.yml", "medium"), (".git/hooks/pre-commit", "medium"), ("src/app.py", "low"),
    ],
)
def test_sensitivity_classification(path, level):
    assert normalizer.classify_path(path) == level


def test_hosts_and_urls_are_lower_cased_and_timestamp_is_utc():
    ev = make_event(
        event_type="api_request",
        timestamp="2026-12-18T13:00:00+02:00",
        resource={"type": "url", "path": "HTTPS://Paste.Example/API"},
        details={"url": "HTTPS://Paste.Example/API", "destination_host": "Paste.Example."},
    )
    data = normalizer.normalize(_validate(ev), "e1")
    assert data["timestamp"] == "2026-12-18T11:00:00Z"
    assert data["resource"]["path"] == "https://paste.example/API"
    assert data["details"]["destination_host"] == "paste.example"
    assert normalizer.destination_host(data) == "paste.example"


def test_ingest_hash_is_deterministic():
    a = normalizer.ingest_hash("agent-1", "e1", "t", "file_read")
    assert a == normalizer.ingest_hash("agent-1", "e1", "t", "file_read")
    assert a != normalizer.ingest_hash("agent-1", "e2", "t", "file_read")


# ------------------------------------------------------------------ validator


def test_missing_required_field_is_reported_with_its_path():
    ev = make_event()
    del ev["context"]["session_id"]
    with pytest.raises(validator.EventValidationError) as exc:
        _validate(ev)
    assert exc.value.errors[0]["loc"] == "context.session_id"


def test_unknown_event_type_is_rejected():
    with pytest.raises(validator.EventValidationError) as exc:
        _validate(make_event(event_type="teleport"))
    assert exc.value.errors[0]["loc"] == "event_type"


def test_platform_fields_cannot_be_supplied():
    with pytest.raises(validator.EventValidationError) as exc:
        _validate(make_event(ingest_hash="x", enrichment={}))
    assert {e["loc"] for e in exc.value.errors} == {"ingest_hash", "enrichment"}


def test_naive_timestamps_are_rejected():
    with pytest.raises(validator.EventValidationError):
        _validate(make_event(timestamp="2026-12-01T10:00:00"))


def test_future_timestamps_are_rejected_beyond_skew():
    future = (NOW + timedelta(minutes=10)).isoformat()
    with pytest.raises(validator.EventValidationError):
        _validate(make_event(timestamp=future))
    _validate(make_event(timestamp=(NOW + timedelta(minutes=4)).isoformat()))


# ------------------------------------------------------------------ policy


def test_policy_lookups():
    assert policy.repo_criticality("payments-api") == "critical"
    assert policy.repo_criticality("docs-site") == "sandbox"
    assert policy.repo_criticality("unknown-repo") == "standard"
    assert policy.is_egress_allowlisted("API.GitHub.com") is True
    assert policy.is_egress_allowlisted("svc.internal.acme.example") is True
    assert policy.is_egress_allowlisted("paste.example") is False
    assert policy.is_egress_allowlisted(None) is None
