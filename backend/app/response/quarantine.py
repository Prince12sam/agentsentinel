"""Simulated quarantine (docs/alerting-and-response.md §4).

The flag is always recorded. A file is copied into QUARANTINE_ROOT/.quarantine/<alert_id>/ only if it
exists inside the sample workspace at QUARANTINE_ROOT/<repository>/<path>. The original is never
deleted or modified, and nothing outside QUARANTINE_ROOT is ever read or written: absolute paths, `..`
segments, drive letters and symlinks are rejected before the filesystem is touched.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

QUARANTINE_DIR = ".quarantine"
MARKER = ".quarantined"
SAFE_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


@dataclass
class QuarantineResult:
    ok: bool
    outcome: str
    details: dict[str, Any] = field(default_factory=dict)


# What each rule's primary resource is (detection/rules/*: dedup_key = rule|session|resource).
KIND_BY_RULE = {"AS-002": "file", "AS-003": "package", "AS-004": "shell session", "AS-005": "destination",
                "AS-006": "git/CI session"}


def classify(rule_id: str, resource: str) -> str:
    if rule_id in KIND_BY_RULE:
        return KIND_BY_RULE[rule_id]
    if "://" in resource:
        return "destination"
    return "session" if resource == "session" else "file"


def _unsafe(rel: str) -> str | None:
    if not rel or rel.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel) or "\\" in rel or "\x00" in rel:
        return "absolute or non-POSIX path"
    parts = rel.split("/")
    if any(p in ("..", ".", "") for p in parts):
        return "path traversal"
    if not all(SAFE_SEGMENT.match(p) for p in parts):
        return "unexpected characters in path"
    return None


def _within(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def quarantine(root: Path, *, alert_id: str, rule_id: str, repository: str | None, resource: str,
               session_id: str | None = None) -> QuarantineResult:
    kind = classify(rule_id, resource)
    details: dict[str, Any] = {"resource": resource, "kind": kind}
    if kind != "file":
        label = session_id if kind.endswith("session") and session_id else resource
        details["resource"] = label
        return QuarantineResult(True, f"Flagged {kind} {label}; nothing on disk to copy", details)
    if not SAFE_ID.match(alert_id):
        return QuarantineResult(False, "Invalid alert id", details)

    repo_ok = bool(repository and SAFE_SEGMENT.match(repository) and repository not in {".", "..", ".quarantine"})
    reason = _unsafe(resource) or (None if repo_ok else "invalid repository")
    if reason:
        details["copy"] = f"rejected: {reason}"
        return QuarantineResult(True, f"Flagged {resource}; copy rejected ({reason})", details)

    root = root.resolve()
    source = root / repository / resource
    # Refuse symlinks anywhere between the root and the file, then confirm the resolved path stays inside.
    probe = root
    for part in (repository, *PurePosixPath(resource).parts):
        probe = probe / part
        if probe.is_symlink():
            details["copy"] = "rejected: symlink"
            return QuarantineResult(True, f"Flagged {resource}; copy rejected (symlink)", details)
    if not _within(root, source.resolve()):
        details["copy"] = "rejected: escapes QUARANTINE_ROOT"
        return QuarantineResult(True, f"Flagged {resource}; copy rejected (outside the sample workspace)", details)
    if not source.is_file():
        details["copy"] = "not present in the sample workspace"
        return QuarantineResult(True, f"Flagged {resource}; not present in the sample workspace", details)

    dest_dir = root / QUARANTINE_DIR / alert_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / source.name
    shutil.copyfile(source, dest, follow_symlinks=False)
    digest = hashlib.sha256(dest.read_bytes()).hexdigest()
    (dest_dir / MARKER).write_text(json.dumps({
        "alert_id": alert_id, "repository": repository, "resource": resource, "sha256": digest,
        "quarantined_at": datetime.now(timezone.utc).isoformat(),
        "note": "Copy only. The original file was not modified or deleted.",
    }, indent=2), encoding="utf-8")
    details.update({"copy": f"{QUARANTINE_DIR}/{alert_id}/{source.name}", "sha256": digest})
    return QuarantineResult(True, f"Copied {resource} to the quarantine folder; original untouched", details)
