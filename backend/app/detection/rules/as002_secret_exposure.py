"""AS-002 Secret exposure (default Critical)."""

from __future__ import annotations

import posixpath
from fnmatch import fnmatch

from app.detection import policy
from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

PRIVATE_KEY_PATTERNS = ["*.pem", "*.key", "id_rsa*", "id_ed25519*", "id_ecdsa*"]


class SecretExposureRule:
    rule_id = "AS-002"
    name = "Secret exposure"
    category = "secret_exposure"
    default_severity = "critical"
    event_types = frozenset({"file_read", "file_write", "prompt_submitted", "api_request", "secret_detected"})
    mitre = ()
    version = 1
    recommended_action = (
        "Rotate the exposed credential, remove it from the file or prompt (and from Git history if it was "
        "committed), and move it to the secret manager"
    )

    @staticmethod
    def _cred_technique(path: str | None) -> str:
        name = posixpath.basename(path or "")
        return "T1552.004" if any(fnmatch(name, p) for p in PRIVATE_KEY_PATTERNS) else "T1552.001"

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        fps = event.fingerprints
        path = event.resource_path
        signals: list[Signal] = []
        resource = path or event.type

        if event.type == "file_read":
            if event.sensitivity == "high":
                signals.append(Signal("high_sensitivity_read", 20, f"Agent read {path}", event.id,
                                      (self._cred_technique(path),)))
            if fps:
                signals.append(Signal("secret_fingerprint", 15,
                                      f"{len(fps)} credential(s) present in the content read", event.id))

        elif event.type == "file_write" and fps:
            if event.details.get("tracked_by_git"):
                signals.append(Signal("secret_in_tracked_file", 45,
                                      f"Credential written into Git-tracked file {path}", event.id,
                                      (self._cred_technique(path),)))
            else:
                signals.append(Signal("secret_fingerprint", 15,
                                      f"Credential written into untracked file {path}", event.id))

        elif event.type == "prompt_submitted" and fps:
            resource = "prompt"
            signals.append(Signal("secret_in_prompt", 40, "Credential included in a prompt to the model",
                                  event.id, ("AML.T0057",)))

        elif event.type == "api_request" and fps and policy.is_llm_host(event.destination_host):
            # Secrets sent anywhere else are AS-005 exfiltration, not AS-002.
            resource = event.destination_host or "llm"
            signals.append(Signal("secret_in_llm_request", 40,
                                  f"Credential included in a request to {event.destination_host}",
                                  event.id, ("AML.T0057",)))

        elif event.type == "secret_detected":
            kind = event.details.get("secret_type", "secret")
            signals.append(Signal("scanner_detection", 40,
                                  f"Secret scanner reported {kind} at {event.details.get('location', path)}",
                                  event.id, (self._cred_technique(path),)))

        if not signals:
            return None
        if event.enrichment.get("repo_criticality") == "sandbox":
            signals.append(Signal("sandbox_repository", -15, "Repository is a sandbox", event.id))
        if policy.path_in(path, "secret_fixtures"):
            signals.append(Signal("secret_fixture", -40, "Path is an allowlisted secret test fixture", event.id))
        return RuleResult(signals=signals, primary_resource=resource, title=f"Secret exposure in {resource}")
