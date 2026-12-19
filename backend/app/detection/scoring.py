"""Confidence, severity adjustment and risk (docs/detection-logic.md §5). Pure functions."""

from __future__ import annotations

from collections.abc import Iterable

BASE_CONFIDENCE = 10
SEVERITY_ORDER = ["low", "medium", "high", "critical"]
SEVERITY_WEIGHT = {"critical": 100, "high": 75, "medium": 50, "low": 25}
REPO_MULTIPLIER = {"critical": 1.0, "standard": 0.8, "sandbox": 0.5}


def clamp(value: float, lo: int = 0, hi: int = 100) -> int:
    return int(max(lo, min(hi, value)))


def confidence(weights: Iterable[int]) -> int:
    return clamp(BASE_CONFIDENCE + sum(weights))


def aggregate_confidence(signals: Iterable[tuple[str, int]]) -> int:
    """Alert-level confidence across correlated findings.

    Each distinct signal counts once at its strongest weight, so repeating the same behaviour adds
    occurrences, not confidence, while *different* behaviours in one session add up.
    """
    best: dict[str, int] = {}
    for name, weight in signals:
        if name not in best:
            best[name] = weight
        elif weight >= 0:
            best[name] = max(best[name], weight)
        else:
            best[name] = min(best[name], weight)
    return confidence(best.values())


def shift(severity: str, levels: int) -> str:
    idx = SEVERITY_ORDER.index(severity) + levels
    return SEVERITY_ORDER[max(0, min(len(SEVERITY_ORDER) - 1, idx))]


def adjust_severity(base: str, conf: int, extra_shift: int = 0, min_confidence: int = 30) -> str | None:
    """None means "finding only, no alert"."""
    if conf < min_confidence:
        return None
    base = shift(base, extra_shift)
    if conf >= 70:
        return base
    if conf >= 50:
        return shift(base, -1)
    return shift(base, -2)


def risk(severity: str, conf: int, repo_criticality: str) -> int:
    value = SEVERITY_WEIGHT[severity] * (conf / 100) * REPO_MULTIPLIER.get(repo_criticality, 0.8)
    return clamp(int(value + 0.5))  # round half up, deterministically


def max_severity(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return a if SEVERITY_ORDER.index(a) >= SEVERITY_ORDER.index(b) else b
