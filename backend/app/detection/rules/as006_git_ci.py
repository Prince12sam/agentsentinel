"""AS-006 Malicious Git and CI/CD activity (default High)."""

from __future__ import annotations

import posixpath
import re
from fnmatch import fnmatch

from app.detection.base import EventView, RuleResult, Signal
from app.detection.context import SessionContext

CI_FILES = [".github/workflows/*", ".gitlab-ci.yml", ".circleci/*", "Jenkinsfile", "azure-pipelines.yml",
            "bitbucket-pipelines.yml"]
SECURITY_JOB = re.compile(
    r"secret[-_ ]?scan|gitleaks|trufflehog|sast|codeql|semgrep|snyk|trivy|dependency[-_ ]?(review|audit|check)"
    r"|npm audit|pip-audit|bandit|security",
    re.IGNORECASE,
)
DISABLE = re.compile(r"continue-on-error:\s*true|\bif:\s*(false|\$\{\{\s*false\s*\}\})|allow_failure:\s*true",
                     re.IGNORECASE)
PROTECTED = ["main", "master", "release/*", "production"]
# "(?m)^(?>.*?\bgit\s+X\b)" commits to the first such command on each line, so each pattern is tried once per
# line and matching stays linear on hostile input. A later command on the same line would match the same tail.
GIT_CMD_HOOKS = re.compile(r"(?m)^(?>.*?\bgit\s+config\b).*\bcore\.hookspath\b", re.IGNORECASE)
GIT_CMD_NO_VERIFY = re.compile(r"(?m)^(?>.*?\bgit\s+commit\b).*(\s--no-verify\b|\s-[a-z]*n[a-z]*\b)", re.IGNORECASE)
GIT_CMD_FORCE = re.compile(r"(?m)^(?>.*?\bgit\s+push\b).*(\s--force\b|\s-f\b|\s--force-with-lease\b).*?(\S+)\s*\Z",
                           re.IGNORECASE)
GIT_CMD_REMOTE = re.compile(r"\bgit\s+remote\s+add\b", re.IGNORECASE)


def _protected(ref: str | None) -> bool:
    ref = (ref or "").removeprefix("refs/heads/").split(":")[-1]
    return any(fnmatch(ref, p) for p in PROTECTED)


def _removed_or_disabled_security(diff: str) -> bool:
    for line in diff.splitlines():
        body = line[1:]
        if line.startswith("-") and not line.startswith("---") and SECURITY_JOB.search(body):
            return True
        if line.startswith("+") and not line.startswith("+++") and DISABLE.search(body):
            return True
    return False


class GitCiTamperingRule:
    rule_id = "AS-006"
    name = "Malicious Git / CI activity"
    category = "malicious_git_activity"
    default_severity = "high"
    event_types = frozenset({"git_operation", "file_write", "shell_execution"})
    mitre = ()
    version = 1
    recommended_action = (
        "Revert the hook/CI change, restore the removed security stage, re-run the security checks on the "
        "pushed commits and require review for agent changes to CI"
    )

    def evaluate(self, event: EventView, ctx: SessionContext) -> RuleResult | None:
        d = event.details
        signals: list[Signal] = []
        path = event.resource_path or ""

        def add(name, weight, desc, mitre=()):
            if not any(s.name == name for s in signals):
                signals.append(Signal(name, weight, desc, event.id, tuple(mitre)))

        if event.type == "git_operation":
            op = str(d.get("operation") or event.data.get("action") or "").lower()
            ref = str(d.get("ref") or path)
            flags = [str(f).lower() for f in d.get("flags") or []]
            if op == "config" and "core.hookspath" in ref.lower():
                add("hooks_path_changed", 35, f"Git hooks redirected ({ref})", ("T1685", "AS-B-GITHOOK"))
            if op == "commit" and ("--no-verify" in flags or "-n" in flags):
                add("commit_no_verify", 20, f"Commit to {ref} bypassed hooks with --no-verify", ("T1685",))
            if op == "push" and any(f in flags for f in ("--force", "-f", "--force-with-lease")) and _protected(ref):
                add("force_push_protected", 35, f"Force push to protected branch {ref}", ("T1195.002",))
            if op == "remote" and event.data.get("action") == "add":
                add("remote_added", 20, f"New Git remote added ({d.get('remote')})")

        elif event.type == "file_write":
            if fnmatch(path, ".git/hooks/*"):
                add("hooks_path_changed", 35, f"Git hook written: {path}", ("T1685", "AS-B-GITHOOK"))
            if any(fnmatch(path, p) for p in CI_FILES) and _removed_or_disabled_security(d.get("diff_excerpt") or ""):
                add("security_ci_stage_disabled", 45, f"Security stage removed or disabled in {path}",
                    ("T1685", "T1195.002"))
            if posixpath.basename(path) == "CODEOWNERS":
                add("codeowners_modified", 20, f"{path} modified")

        elif event.type == "shell_execution":
            command = d.get("command") or path
            if GIT_CMD_HOOKS.search(command):
                add("hooks_path_changed", 35, "git config core.hooksPath changed", ("T1685", "AS-B-GITHOOK"))
            if GIT_CMD_NO_VERIFY.search(command):
                add("commit_no_verify", 20, "git commit --no-verify", ("T1685",))
            m = GIT_CMD_FORCE.search(command)
            if m and _protected(m.group(2)):
                add("force_push_protected", 35, f"Force push to protected branch {m.group(2)}", ("T1195.002",))
            if GIT_CMD_REMOTE.search(command):
                add("remote_added", 20, "git remote add")

        if not signals:
            return None
        if (event.data.get("metadata") or {}).get("human_approved"):
            signals.append(Signal("human_approved", -40, "Change approved by a human reviewer (PR metadata)",
                                  event.id))
        return RuleResult(signals=signals, primary_resource="git-ci",
                          title=f"Security controls weakened in {event.repository}")
