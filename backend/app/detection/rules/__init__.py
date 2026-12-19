"""Rule registry. Order is evaluation order; it does not affect scores."""

from app.detection.rules.as001_prompt_injection import PromptInjectionRule
from app.detection.rules.as002_secret_exposure import SecretExposureRule
from app.detection.rules.as003_dependency import DependencyConfusionRule
from app.detection.rules.as004_shell import UnauthorizedShellRule
from app.detection.rules.as005_exfiltration import DataExfiltrationRule
from app.detection.rules.as006_git_ci import GitCiTamperingRule

RULES = [
    PromptInjectionRule(),
    SecretExposureRule(),
    DependencyConfusionRule(),
    UnauthorizedShellRule(),
    DataExfiltrationRule(),
    GitCiTamperingRule(),
]
RULES_BY_ID = {r.rule_id: r for r in RULES}

__all__ = ["RULES", "RULES_BY_ID"]
