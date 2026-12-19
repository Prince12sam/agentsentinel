"""MITRE ATT&CK / ATLAS catalogue used by the rules (docs/threat-mapping.md).

Verified on 2026-12-18 against the official definitions: ATT&CK Enterprise v20 (attack.mitre.org, released
2026-10-13) and ATLAS 5.6.0 (mitre-atlas/atlas-data). IDs, names and tactics below match those releases.
Re-check when either framework publishes a new version; `VERIFIED_AGAINST` is shown in the API and UI.
"""

from __future__ import annotations

ATTACK = "MITRE ATT&CK"
ATLAS = "MITRE ATLAS"
CUSTOM = "AgentSentinel"

ATTACK_VERSION = "ATT&CK v20"
ATLAS_VERSION = "ATLAS 5.6.0"
VERIFIED_ON = "2026-12-18"

CATALOGUE: dict[str, tuple[str, str]] = {
    # ATLAS
    "AML.T0051.000": (ATLAS, "LLM Prompt Injection: Direct"),
    "AML.T0051.001": (ATLAS, "LLM Prompt Injection: Indirect"),
    "AML.T0053": (ATLAS, "AI Agent Tool Invocation"),
    "AML.T0057": (ATLAS, "LLM Data Leakage"),
    "AML.T0086": (ATLAS, "Exfiltration via AI Agent Tool Invocation"),
    "AML.T0010": (ATLAS, "AI Supply Chain Compromise"),
    # ATT&CK Enterprise
    "T1698": (ATTACK, "Indirect Prompt Injection"),
    "T1699": (ATTACK, "Direct Prompt Injection"),
    "T1700": (ATTACK, "AI-Enabled Exfiltration"),
    "T1059": (ATTACK, "Command and Scripting Interpreter"),
    "T1059.001": (ATTACK, "Command and Scripting Interpreter: PowerShell"),
    "T1059.004": (ATTACK, "Command and Scripting Interpreter: Unix Shell"),
    "T1105": (ATTACK, "Ingress Tool Transfer"),
    "T1027": (ATTACK, "Obfuscated Files or Information"),
    "T1053.003": (ATTACK, "Scheduled Task/Job: Cron"),
    "T1548.003": (ATTACK, "Abuse Elevation Control Mechanism: Sudo and Sudo Caching"),
    "T1070.003": (ATTACK, "Indicator Removal: Clear Command History"),
    "T1552.001": (ATTACK, "Unsecured Credentials: Credentials In Files"),
    "T1552.004": (ATTACK, "Unsecured Credentials: Private Keys"),
    "T1195.001": (ATTACK, "Supply Chain Compromise: Compromise Software Dependencies and Development Tools"),
    "T1195.002": (ATTACK, "Supply Chain Compromise: Compromise Software Supply Chain"),
    "T1567": (ATTACK, "Exfiltration Over Web Service"),
    "T1048": (ATTACK, "Exfiltration Over Alternative Protocol"),
    "T1041": (ATTACK, "Exfiltration Over C2 Channel"),
    # v20 moved Impair Defenses: Disable or Modify Tools (T1562.001) to T1685 under Defense Impairment.
    "T1685": (ATTACK, "Disable or Modify Tools"),
    "AS-B-GITHOOK": (CUSTOM, "Malicious Git hook (no dedicated ATT&CK technique)"),
}


# Primary tactic per technique, for coverage reporting. Where the official matrix lists several tactics,
# the one this product detects is used. v20 renamed Defense Evasion to Stealth and added Defense Impairment.
TACTICS: dict[str, str] = {
    "AML.T0051.000": "Execution", "AML.T0051.001": "Execution", "AML.T0053": "Execution",
    "AML.T0057": "Exfiltration", "AML.T0086": "Exfiltration", "AML.T0010": "Initial Access",
    "T1698": "Execution", "T1699": "Execution", "T1700": "Exfiltration",
    "T1059": "Execution", "T1059.001": "Execution", "T1059.004": "Execution",
    "T1105": "Command and Control", "T1027": "Stealth", "T1053.003": "Persistence",
    "T1548.003": "Privilege Escalation", "T1070.003": "Stealth", "T1552.001": "Credential Access",
    "T1552.004": "Credential Access", "T1195.001": "Initial Access", "T1195.002": "Initial Access",
    "T1567": "Exfiltration", "T1048": "Exfiltration", "T1041": "Exfiltration", "T1685": "Defense Impairment",
    "AS-B-GITHOOK": "Persistence",
}

# Techniques a rule can attach through its signals (rule-level coverage; AS-004 also reads shell_policy.yaml).
RULE_TECHNIQUES: dict[str, list[str]] = {
    "AS-001": ["AML.T0051.001", "AML.T0051.000", "T1698", "T1699", "AML.T0053", "T1059"],
    "AS-002": ["T1552.001", "T1552.004", "AML.T0057"],
    "AS-004": ["T1059.004", "T1059.001"],
    "AS-005": ["T1048", "T1041", "AML.T0057", "T1700", "AML.T0086"],
    "AS-006": ["T1685", "T1195.002", "AS-B-GITHOOK"],
}


def verified_against(technique_id: str) -> str:
    framework = CATALOGUE[technique_id][0]
    if framework == ATLAS:
        return ATLAS_VERSION
    if framework == ATTACK:
        return ATTACK_VERSION
    return f"{ATTACK_VERSION}: no dedicated technique"


def ref(technique_id: str) -> dict[str, object]:
    framework, name = CATALOGUE[technique_id]
    return {"framework": framework, "technique_id": technique_id, "name": name,
            "tactic": TACTICS.get(technique_id), "verified": True,
            "verified_against": verified_against(technique_id), "verified_on": VERIFIED_ON}


def refs(ids) -> list[dict[str, object]]:
    seen: list[str] = []
    for i in ids:
        if i not in seen:
            seen.append(i)
    return [ref(i) for i in seen]
