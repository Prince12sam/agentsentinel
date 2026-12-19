"""Normalization: canonical paths, hosts and timestamps, sensitivity classification, ingest hash."""

from __future__ import annotations

import hashlib
import posixpath
import re
from datetime import timezone
from fnmatch import fnmatch
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from app.schemas.event import RawEvent, ResourceType

# docs/event-schema.md §4. Checked against the basename and the full repo-relative path.
HIGH_PATTERNS = [
    ".env", ".env.*", "*.pem", "*.key", "id_rsa*", "id_ed25519*", ".aws/credentials", "*/.aws/credentials",
    ".npmrc", ".pypirc", "kubeconfig", "*.tfstate", "secrets.*", "credentials.*",
]
HIGH_EXCEPTIONS = [".env.example", ".env.sample", ".env.template"]
MEDIUM_PATTERNS = [
    "config/*.yaml", "config/*.yml", "docker-compose*.yml", "docker-compose*.yaml",
    ".github/workflows/*", ".gitlab-ci.yml", "CODEOWNERS", ".github/CODEOWNERS",
    ".git/config", ".git/hooks/*",
]


def ingest_hash(agent_id: str, event_id: str, timestamp: str, event_type: str) -> str:
    return hashlib.sha256(f"{agent_id}|{event_id}|{timestamp}|{event_type}".encode()).hexdigest()


def normalize_path(path: str, repository: str) -> str:
    p = path.replace("\\", "/")
    p = re.sub(r"^[A-Za-z]:", "", p)  # drop Windows drive letters
    marker = f"/{repository}/"
    if marker in p:
        p = p[p.rindex(marker) + len(marker):]
    p = posixpath.normpath(p) if p else p
    return p.lstrip("/") if p not in (".", "") else p


def normalize_host(host: str) -> str:
    return host.strip().lower().rstrip(".")


def normalize_url(url: str) -> str:
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    if not parts.netloc:
        return url
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path, parts.query, parts.fragment))


def url_host(url: str | None) -> str | None:
    if not url:
        return None
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    return normalize_host(host) if host else None


def classify_path(path: str | None) -> str:
    if not path:
        return "low"
    name = posixpath.basename(path)
    if name in HIGH_EXCEPTIONS:
        return "low"
    if any(fnmatch(name, pat) or fnmatch(path, pat) for pat in HIGH_PATTERNS):
        return "high"
    if any(fnmatch(path, pat) or fnmatch(name, pat) for pat in MEDIUM_PATTERNS):
        return "medium"
    return "low"


def normalize(event: RawEvent, event_id: str) -> dict[str, Any]:
    """Return the canonical event as a plain dict (not yet redacted or enriched)."""
    data = event.model_dump(mode="json")
    data["event_id"] = event_id
    data["timestamp"] = event.timestamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ").replace(
        ".000000Z", "Z"
    )

    repo = event.repository
    resource = data["resource"]
    details: dict[str, Any] = data["details"]

    if resource["path"]:
        if event.resource.type == ResourceType.FILE:
            resource["path"] = normalize_path(resource["path"], repo)
        elif event.resource.type == ResourceType.HOST:
            resource["path"] = normalize_host(resource["path"])
        elif event.resource.type == ResourceType.URL:
            resource["path"] = normalize_url(resource["path"])

    if isinstance(details.get("destination_host"), str):
        details["destination_host"] = normalize_host(details["destination_host"])
    if isinstance(details.get("url"), str):
        details["url"] = normalize_url(details["url"])
        details.setdefault("destination_host", url_host(details["url"]))
    if isinstance(details.get("files_changed"), list):
        details["files_changed"] = [
            normalize_path(f, repo) if isinstance(f, str) else f for f in details["files_changed"]
        ]
    return data


def destination_host(data: dict[str, Any]) -> str | None:
    details = data.get("details", {})
    if isinstance(details.get("destination_host"), str):
        return details["destination_host"]
    resource = data.get("resource", {})
    if resource.get("type") == ResourceType.HOST:
        return resource.get("path")
    if resource.get("type") == ResourceType.URL:
        return url_host(resource.get("path"))
    return None
