"""The Rules screen shows the signal catalogue; it must match what the rule code actually emits."""

import re
from pathlib import Path

import pytest

from app.detection import catalogue
from app.detection.rules import RULES

RULES_DIR = Path(__file__).resolve().parents[2] / "app" / "detection" / "rules"
LITERAL = re.compile(r'(?:Signal\(|add\()\s*"([a-z_]+)",\s*(-?\d+)')


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.rule_id)
def test_every_emitted_signal_is_catalogued_with_its_weight(rule):
    source = next(p for p in RULES_DIR.glob("as*.py") if rule.rule_id.lower().replace("-", "") in p.name)
    emitted = {(n, int(w)) for n, w in LITERAL.findall(source.read_text(encoding="utf-8"))}
    listed = {(s["name"], s["weight"]) for s in catalogue.signals_for(rule.rule_id)}
    assert emitted <= listed, emitted - listed
    assert catalogue.DESCRIPTIONS[rule.rule_id]
