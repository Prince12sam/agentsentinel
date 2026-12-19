import pytest

from app.detection import scoring


@pytest.mark.parametrize("weights, expected", [([], 10), ([20, 15], 45), ([55, 20, 10, 15], 100), ([20, -40], 0)])
def test_confidence(weights, expected):
    assert scoring.confidence(weights) == expected


@pytest.mark.parametrize(
    "base, conf, shift, expected",
    [
        ("critical", 100, 0, "critical"),
        ("critical", 70, 0, "critical"),
        ("critical", 69, 0, "high"),
        ("critical", 50, 0, "high"),
        ("critical", 45, 0, "medium"),  # worked example: AS-002 .env read
        ("high", 30, 0, "low"),
        ("high", 29, 0, None),  # finding only
        ("medium", 40, 0, "low"),  # never below low
        ("critical", 85, -1, "high"),  # blocked by the agent's guard
    ],
)
def test_severity_bands(base, conf, shift, expected):
    assert scoring.adjust_severity(base, conf, shift) == expected


@pytest.mark.parametrize(
    "severity, conf, repo, expected",
    [("critical", 100, "critical", 100), ("medium", 45, "critical", 23), ("high", 90, "critical", 68),
     ("critical", 100, "standard", 80), ("critical", 100, "sandbox", 50), ("high", 100, "unknown", 60)],
)
def test_risk(severity, conf, repo, expected):
    assert scoring.risk(severity, conf, repo) == expected


def test_aggregate_counts_each_signal_once_at_its_strongest():
    signals = [("hooks", 35), ("hooks", 35), ("no_verify", 20), ("ci", 45), ("force", 35)]
    assert scoring.aggregate_confidence(signals) == 100
    assert scoring.aggregate_confidence([("a", 20), ("a", 30)]) == 40
    assert scoring.aggregate_confidence([("a", 50), ("m", -10), ("m", -40)]) == 20


def test_max_severity():
    assert scoring.max_severity("medium", "critical") == "critical"
    assert scoring.max_severity("high", None) == "high"
