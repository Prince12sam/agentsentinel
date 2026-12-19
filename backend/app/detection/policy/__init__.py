"""Tunable policy (YAML). Edit the files, not the code: see docs/detection-logic.md principle 5."""

from __future__ import annotations

from fnmatch import fnmatch
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

POLICY_DIR = Path(__file__).resolve().parent


# Values saved in Settings override the shipped YAML (services/settings.py keeps these in sync).
_OVERRIDES: dict[tuple[str, str], Any] = {}


def set_override(name: str, key: str, value: Any) -> None:
    _OVERRIDES[(name, key)] = value


def clear_overrides() -> None:
    _OVERRIDES.clear()


def setting(name: str, key: str, default: Any = None) -> Any:
    if (name, key) in _OVERRIDES:
        return _OVERRIDES[(name, key)]
    return load(name).get(key, default)


@lru_cache
def load(name: str) -> dict[str, Any]:
    with (POLICY_DIR / f"{name}.yaml").open(encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def repo_criticality(repository: str | None) -> str:
    cfg = load("repositories")
    if repository and repository in (cfg.get("repositories") or {}):
        return cfg["repositories"][repository]["criticality"]
    return cfg.get("default_criticality", "standard")


def is_egress_allowlisted(host: str | None) -> bool | None:
    """True/False for a host; None when there is no destination to judge."""
    if not host:
        return None
    host = host.lower().rstrip(".")
    return any(fnmatch(host, pattern.lower()) for pattern in setting("allowlist", "egress_hosts", []))


def host_matches(host: str | None, patterns: list[str]) -> bool:
    if not host:
        return False
    host = host.lower().rstrip(".")
    return any(fnmatch(host, p.lower()) for p in patterns)


def is_llm_host(host: str | None) -> bool:
    return host_matches(host, load("allowlist").get("llm_hosts", []))


def is_risky_destination(host: str | None) -> bool:
    return host_matches(host, load("allowlist").get("risky_destinations", []))


def path_in(path: str | None, key: str) -> bool:
    """True when path matches a glob list in allowlist.yaml (e.g. injection_fixtures)."""
    if not path:
        return False
    return any(fnmatch(path, p) for p in load("allowlist").get(key, []))
