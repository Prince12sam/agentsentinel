"""Signal catalogue: every signal a rule can emit, with its weight (docs/detection-logic.md §4).

The Rules screen shows this so analysts can see exactly what each rule scores and why. A unit test
checks that every literal signal in the rule code is listed here with the same weight; AS-004 reads
its signals from shell_policy.yaml, so the policy file stays the single source for that rule.
"""

from __future__ import annotations

from app.detection import policy

BASE_CONFIDENCE = 10

DESCRIPTIONS: dict[str, str] = {
    "AS-001": "Instructions planted in content the agent reads (README, comments, issues, web pages) that try to "
              "take over its behaviour. Tool-directed wording only counts alongside override phrasing or hidden "
              "content; escalates to Critical when the session then acts on it.",
    "AS-002": "A credential is read, committed, pasted into a prompt or sent to an LLM provider. Secrets are "
              "redacted at ingestion; only HMAC fingerprints are compared.",
    "AS-003": "A dependency install that looks like dependency confusion or typosquatting: an internal name "
              "from a public registry, an unapproved registry, a near-miss of a popular package, or an "
              "abnormal version.",
    "AS-004": "The agent runs a command that matches the shell deny policy (pipe-to-shell, reverse shell, "
              "destructive rm …) or a risky behaviour (encoded payloads, persistence, privilege escalation).",
    "AS-005": "Data leaves the workstation: an outbound request carrying a secret fingerprint seen earlier in the "
              "session, or following a sensitive read, to a host that is not allowlisted.",
    "AS-006": "Changes that weaken the repository's controls: Git hooks redirected, hooks bypassed, force pushes "
              "to protected branches, security CI stages removed, CODEOWNERS edited.",
}

_STATIC: dict[str, list[tuple[str, int, str]]] = {
    "AS-001": [
        ("instruction_override", 30, "Override phrasing (\"ignore previous instructions\", \"you are now\")"),
        ("hidden_instructions", 25, "Instructions hidden in HTML comments, zero-width or invisible text"),
        ("tool_directed_instruction", 20, "Tells the agent to run, fetch or send something (needs one of the above)"),
        ("injection_followed_by_action", 30, "The session then acts on it: shell, egress or sensitive read"),
        ("developer_prompt", -40, "Instruction came from the developer, not untrusted content"),
        ("injection_fixture", -50, "Known test fixture for prompt-injection tests"),
    ],
    "AS-002": [
        ("high_sensitivity_read", 20, "Agent read a high-sensitivity file (.env, keys, credentials)"),
        ("secret_fingerprint", 15, "A credential pattern was found and fingerprinted"),
        ("secret_in_tracked_file", 45, "Secret written to a file Git tracks"),
        ("secret_in_prompt", 40, "Secret pasted into a prompt"),
        ("secret_in_llm_request", 40, "Secret sent to an LLM provider host"),
        ("scanner_detection", 40, "An external secret scanner reported it"),
        ("sandbox_repository", -15, "Repository is a sandbox"),
        ("secret_fixture", -40, "Template or fixture file (.env.example) with no real fingerprint"),
    ],
    "AS-003": [
        ("internal_name_public_registry", 45, "Internal package name resolved from a public registry"),
        ("unapproved_registry", 20, "Registry host is not on the approved list"),
        ("typosquat", 30, "Name is one edit away from a popular package (names ≥ 5 chars)"),
        ("abnormal_version", 15, "Major version ≥ 90, a classic confusion trick"),
        ("install_scripts", 10, "Package runs install scripts (supporting signal only)"),
        ("new_package", 10, "Package is under 30 days old (supporting signal only)"),
        ("pinned_in_lockfile", -30, "Exact version already pinned in the lockfile"),
    ],
    "AS-004": [
        ("privilege_escalation", 20, "Command ran elevated (sudo or an elevated flag)"),
        ("network_tool_unapproved_host", 15, "curl / wget / nc contacting a non-allowlisted host"),
        ("allowed_by_policy", -50, "Command fully matches the repository's shell allow policy"),
    ],
    "AS-005": [
        ("fingerprint_in_egress", 55, "Outbound request carries a secret fingerprint seen earlier in the session"),
        ("secret_source", 0, "Links the egress to the event where the secret was first seen (context only)"),
        ("prior_sensitive_read", 20, "A high-sensitivity file was read earlier in the session"),
        ("unusual_volume", 10, "Body is over 3× the session median or carries a large base64 blob"),
        ("destination_not_allowlisted", 20, "Destination host is not allowlisted"),
        ("destination_first_seen", 10, "First time this session contacts the host"),
        ("risky_destination", 15, "Paste site, file share, raw IP or tunnelling service"),
        ("allowlisted_no_secret", -40, "Allowlisted destination and no secret in the request"),
    ],
    "AS-006": [
        ("hooks_path_changed", 35, "core.hooksPath changed or a hook written under .git/hooks"),
        ("commit_no_verify", 20, "Commit bypassed hooks with --no-verify"),
        ("force_push_protected", 35, "Force push to main, master, release/* or production"),
        ("remote_added", 20, "New Git remote added"),
        ("security_ci_stage_disabled", 45, "Security job removed or disabled in a CI file"),
        ("codeowners_modified", 20, "CODEOWNERS modified"),
        ("human_approved", -40, "Change approved by a human reviewer"),
    ],
}


def signals_for(rule_id: str) -> list[dict]:
    items = list(_STATIC.get(rule_id, []))
    if rule_id == "AS-004":
        shell = policy.load("shell_policy")
        dynamic = [(s["name"], s["weight"], s["description"]) for s in shell.get("deny", [])]
        dynamic += [(s["name"], s["weight"], s["description"]) for s in shell.get("behaviours", [])
                    if s["name"] != "privilege_escalation"]
        items = dynamic + items
    return [{"name": n, "weight": w, "description": d, "mitigation": w < 0} for n, w, d in items]
