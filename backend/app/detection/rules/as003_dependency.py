"""AS-003 Dependency confusion and typosquatting (default High)."""

from __future__ import annotations

import re
from fnmatch import fnmatch
from urllib.parse import urlsplit

from app.detection import policy
from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

TECHNIQUES = ("T1195.001", "AML.T0010")


def osa_distance(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment (restricted Damerau-Levenshtein) distance, capped at `limit`."""
    if abs(len(a) - len(b)) >= limit:
        return limit
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        prev2, prev = prev, cur
    return min(prev[-1], limit)


class DependencyConfusionRule:
    rule_id = "AS-003"
    name = "Dependency confusion / typosquatting"
    category = "dependency_confusion"
    default_severity = "high"
    event_types = frozenset({"dependency_operation"})
    mitre = TECHNIQUES
    version = 1
    recommended_action = (
        "Remove the package, check install-script side effects on the workstation, pin the dependency to the "
        "internal registry and add the name to the registry policy"
    )

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        cfg = policy.load("registries")
        d = event.details
        eco = str(d.get("ecosystem") or "").lower()
        package = str(d.get("package") or event.resource_path or "")
        if not package:
            return None
        name = package.lower()
        host = urlsplit(d.get("registry") or "").hostname or ""

        primary: list[Signal] = []
        internal = any(fnmatch(name, p) for p in cfg.get("internal_namespaces", {}).get(eco, []))
        internal_registry = policy.host_matches(host, cfg.get("internal_registry_hosts", []))
        if internal and not internal_registry:
            primary.append(Signal("internal_name_public_registry", 45,
                                  f"Internal package name {package} resolved from public registry {host}",
                                  event.id, TECHNIQUES))
        if host and not policy.host_matches(host, cfg.get("approved_registry_hosts", [])):
            primary.append(Signal("unapproved_registry", 20, f"Registry {host} is not approved", event.id))

        known = [p.lower() for p in cfg.get("popular", {}).get(eco, [])] + [
            p.lower() for p in cfg.get("popular", {}).get("internal", [])
        ]
        if len(name) >= cfg.get("min_typo_length", 5) and name not in known:
            close = sorted((osa_distance(name, k), k) for k in known)
            if close and close[0][0] <= 2:
                primary.append(Signal("typosquat", 30,
                                      f"{package} is {close[0][0]} edit(s) away from {close[0][1]}",
                                      event.id, TECHNIQUES))
        major = re.match(r"\D*(\d+)", str(d.get("version") or ""))
        if major and int(major.group(1)) >= cfg.get("suspicious_major_version", 90):
            primary.append(Signal("abnormal_version", 15,
                                  f"Version {d.get('version')} is abnormally high (dependency-confusion pattern)",
                                  event.id))
        if not primary:
            # A new package with install scripts is not dependency confusion on its own.
            return None

        signals = list(primary)
        if d.get("has_install_scripts"):
            signals.append(Signal("install_scripts", 10, "Package runs install scripts", event.id))
        age = d.get("package_age_days")
        if isinstance(age, (int, float)) and age < cfg.get("new_package_days", 30):
            signals.append(Signal("new_package", 10, f"Package was published {age} day(s) ago", event.id))
        if d.get("pinned_in_lockfile"):
            signals.append(Signal("pinned_in_lockfile", -30, "Package and version are pinned in the lockfile",
                                  event.id))
        return RuleResult(signals=signals, primary_resource=f"{eco}:{package}",
                          title=f"Suspicious dependency {package}")
