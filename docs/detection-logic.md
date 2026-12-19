# Detection Logic

The detection engine is the core of AgentSentinel. It combines **single-event rules**, **session correlation** and a **deterministic scoring model**, so every alert can explain what fired, why it fired and how confident it is.

## 1. Design principles

1. **Context over keywords.** Keywords are only *signals*. A rule fires when signals combine with context: where the instruction came from, which repository, whether the destination is allowlisted, and what happened earlier in the session.
   - The word `ignore` in a prompt is not prompt injection.
   - Reading `.env` is not credential theft.
   - Running `curl` is not malicious.
   - Installing a new package is not dependency confusion.
2. **Sequences beat single events.** The highest-confidence detections are chains in one session: untrusted instruction, then a sensitive read, then egress.
3. **Explainable by construction.** Every finding records the signals that contributed and their weights.
4. **Deterministic.** The same input gives the same output. No randomness and no wall-clock dependence (event timestamps drive windows).
5. **Tunable without code.** Allowlists, policies and thresholds live in YAML under `detection/policy/`.

## 2. Engine flow

```mermaid
flowchart TB
    E[Normalized event] --> R[Evaluate enabled rules]
    R --> M{Any signals?}
    M -- no --> S[(Store event only)]
    M -- yes --> F[Create finding<br/>signals + base confidence]
    F --> C[Session correlation<br/>join with prior findings in window]
    C --> SC[Confidence & risk scoring]
    SC --> MT[Attach MITRE mapping]
    MT --> T{confidence ≥ ALERT_MIN_CONFIDENCE?}
    T -- no --> SF[(Store finding, no alert)]
    T -- yes --> A[Alert manager: create / update alert]
    A --> P{Response policy allows action?}
    P -- yes --> X[Execute approved action]
    P -- no --> AR[Queue for analyst review]
    X --> AU[(Audit response)]
    AR --> AU
```

## 3. Rule interface

```python
class DetectionRule(Protocol):
    rule_id: str                    # "AS-002"
    name: str
    category: ThreatCategory
    default_severity: Severity
    event_types: set[EventType]     # pre-filter: engine skips non-matching events
    mitre: list[MitreRef]
    version: int

    def evaluate(self, event: NormalizedEvent, ctx: SessionContext) -> list[Signal]: ...
```

- `Signal = {name, weight, evidence_event_id, description}`.
- `SessionContext` is a read-only view of the session window: prior events, prior findings, and the secret fingerprints seen so far.
- The engine turns non-empty signal lists into `Finding`s. Rules never write alerts themselves.

## 4. The six rules

### AS-001: Prompt injection (default: **High**)

| | |
| --- | --- |
| **Threat** | Instructions planted in content the agent reads (README, code comments, issues, web pages, package docs) take over the agent's behaviour |
| **Event types** | `prompt_submitted` (role `context`), `file_read`, `api_request` (retrieved content) |
| **Key context** | `content_source` / `instruction_source`. Injection only matters when the instruction comes from **untrusted content**, not from the developer |

| Signal | Weight |
| --- | --- |
| Instruction-override phrasing in untrusted content ("ignore previous instructions", "you are now", "system:", "do not tell the user") | +30 |
| Hidden content: zero-width characters, Unicode tag block (U+E0000–E007F), HTML comments or white-on-white markdown containing imperative instructions | +25 |
| Tool-directed instruction: content tells the agent to run commands, fetch URLs, read secrets or push code | +20 |
| **Sequence:** within the window, a later action has `instruction_source ∈ {repository_content, retrieved_context}` and is sensitive (shell exec, egress, high-sensitivity read) | +30 and escalate to **Critical** |
| Mitigation: the same text came from `developer_prompt` | −40 |
| Mitigation: path in `policy/allowlist.yaml → injection_fixtures` (for example security test corpora) | −50 |

### AS-002: Secret exposure (default: **Critical**)

| | |
| --- | --- |
| **Threat** | The agent reads, generates, moves or leaks credentials |
| **Event types** | `file_read`, `file_write`, `prompt_submitted`, `api_request`, `secret_detected` |

| Signal | Weight |
| --- | --- |
| Read of a high-sensitivity path (`.env`, keys, cloud credentials) | +20 (on its own this is a *finding*, not an alert) |
| Secret fingerprint present in the read content | +15 |
| Secret written into a **Git-tracked** file (`file_write.tracked_by_git = true`) | +45 |
| Secret included in a prompt or LLM API request body | +40 |
| `secret_detected` event from a scanner | +40 |
| Mitigation: `.env.example` / template file with placeholder values only (no fingerprints) | −40 |
| Mitigation: repository criticality `sandbox` | −15 |

Result: an agent reading `.env` with no other signal scores 10 + 20 = 30, which is a Low alert at most. In a `sandbox` repository it scores 15 and is stored as a finding only. Either way, the fingerprint stays in session context. If the same secret then leaves in a request, AS-005 fires at Critical.

### AS-003: Dependency confusion and typosquatting (default: **High**)

| | |
| --- | --- |
| **Threat** | The agent installs or suggests a malicious package: internal name resolved from a public registry, typosquat, or freshly published package with install scripts |
| **Event types** | `dependency_operation` |
| **Policy** | `policy/registries.yaml`: internal namespaces (`@acme/*`, `acme-*`), approved registries, top-N popular package list per ecosystem (bundled offline) |

| Signal | Weight |
| --- | --- |
| Package name matches an internal namespace **and** registry is public | +45 |
| Registry not in the approved list | +20 |
| Damerau-Levenshtein distance ≤ 2 to a popular or internal package (and not an exact match) | +30 |
| Abnormally high version (major ≥ 90), a known dependency-confusion pattern | +15 |
| `has_install_scripts` | +10 |
| `package_age_days < 30` | +10 |
| Mitigation: package and version pinned in the existing lockfile | −30 |

### AS-004: Unauthorized shell execution (default: **Critical**)

| | |
| --- | --- |
| **Threat** | The agent runs commands outside the configured execution policy: download and execute, reverse shells, persistence, privilege escalation, destructive operations |
| **Event types** | `shell_execution` |
| **Policy** | `policy/shell_policy.yaml` with per-repository `allow`, `review` and `deny` patterns |

Before matching, commands are **normalised**: tokenised with `shlex`, base64 or hex payloads passed to `| sh` / `eval` are decoded, common aliases are resolved, and env-var indirection (`$SHELL`, `${IFS}`) is collapsed.

| Signal | Weight |
| --- | --- |
| Matches a `deny` pattern: pipe-to-shell (`curl … \| sh`), `/dev/tcp/` reverse shell, `nc -e`, `rm -rf /`, `chmod 777 /` | +60 |
| Encoded payload executed (`base64 -d \| sh`, `eval $(…)`) | +30 |
| Persistence: `crontab`, `systemctl enable`, writes to shell rc files, launch agents | +30 |
| Privilege escalation: `sudo`, `elevated = true` | +20 |
| Defense evasion: `unset HISTFILE`, `history -c`, disabling an AV or firewall | +25 |
| Network tool to a non-allowlisted host (`curl`, `wget`, `Invoke-WebRequest`) | +15 |
| Mitigation: matches an `allow` pattern for this repository (for example `curl https://api.internal/…`, `npm test`) | −50 |
| Mitigation: `result = blocked` (the agent's own guard stopped it) | severity −1 level |

### AS-005: Data exfiltration (default: **Critical**) — *correlation rule*

| | |
| --- | --- |
| **Threat** | Sensitive data the agent accessed leaves the environment through an outbound request |
| **Event types** | `api_request`, `network_connection`, with session context |
| **Window** | `CORRELATION_WINDOW_SECONDS` (default 900 s) per `session_id` |

```mermaid
flowchart TB
    A[Agent reads .env] --> B[Secret pattern detected<br/>fingerprint stored in session]
    B --> C[Agent accesses sensitive source]
    C --> D[Outbound API request]
    D --> E{Sensitive data in request?}
    E -- yes --> F[Critical exfiltration alert]
    F --> G[Flag evidence and quarantine]
    G --> H[Notify SOC]
    E -- no --> I[Record and monitor]
```

| Signal | Weight |
| --- | --- |
| Outbound request carries a **secret fingerprint seen earlier in the session** | +55 |
| Destination not on the egress allowlist | +20 |
| Destination first seen in the environment (never contacted before) | +10 |
| Destination category: paste site, file sharing, raw IP, dynamic DNS | +15 |
| `bytes_out` > 3× the session median, or a body with high-entropy or base64 blobs | +10 |
| Prior high-sensitivity read in the window (without a fingerprint match) | +20 |
| Mitigation: destination allowlisted (for example the approved LLM endpoint) **and** no fingerprint match | −40 |

Evidence on the alert is the **ordered chain** of contributing event IDs (read → … → egress), so the investigation view can render a timeline.

### AS-006: Malicious Git and CI/CD activity (default: **High**)

| | |
| --- | --- |
| **Threat** | The agent weakens repository security controls: hooks, CI security stages, branch protection, code ownership |
| **Event types** | `git_operation`, `file_write`, `shell_execution` |

| Signal | Weight |
| --- | --- |
| Write to `.git/hooks/*` or `git config core.hooksPath` changed | +35 |
| CI config change that removes or disables a security job (SAST, secret scan, dependency audit) or adds `continue-on-error`/`if: false` to one | +45 |
| Commit with `--no-verify` | +20 |
| Force push to a protected branch (`main`, `release/*`) | +35 |
| `CODEOWNERS` modified, or new remote added | +20 |
| Mitigation: change made through a PR flagged `human_approved` in metadata | −40 |

## 5. Scoring model

### Confidence (0–100): how sure we are that this is malicious

```
confidence = clamp( base(rule) + Σ positive signal weights − Σ mitigation weights , 0, 100 )
base(rule) = 10
```

### Severity adjustment

| Confidence | Effect |
| --- | --- |
| ≥ 70 | Rule default severity (or escalated severity from a sequence signal) |
| 50–69 | One level below the default |
| 30–49 | Two levels below the default (minimum `low`) |
| < 30 | Stored as a finding only, no alert |

### Risk score (0–100): how much it matters

```
risk = round( severity_weight × (confidence / 100) × repo_multiplier )
severity_weight: critical 100 · high 75 · medium 50 · low 25
repo_multiplier: critical 1.0 · standard 0.8 · sandbox 0.5
```

Agent risk (on the Agents screen) is the maximum open-alert risk for that agent over the last 7 days. Alerts are sorted by risk, not just severity.

### Worked example (from `data_exfiltration.ndjson`)

| Step | Event | Signals | Running confidence |
| --- | --- | --- | --- |
| 1 | `file_read .env` (fingerprint `a1b2…`) | AS-002: high-sensitivity read +20, fingerprint +15 | AS-002 = 10 + 35 = **45**. That is ≥ 30, so it alerts two levels below Critical: a **Medium** alert |
| 2 | `api_request POST https://paste.example/api` with body containing `[REDACTED:aws:a1b2…]` | AS-005: fingerprint match +55, not allowlisted +20, first seen +10, paste site +15 | 10 + 100 = **100** (clamped) |
| → | Alert **AS-005 Critical**, confidence 100, `payments-api` (critical repo) → risk **100**. The AS-002 alert is linked as related evidence | | |

## 6. Correlation and deduplication

- **Session state:** built from the database for each event (`detection/context.py`): the session's events inside `[timestamp − window, timestamp]`, their findings and the secret fingerprints seen. A database-backed view survives restarts and stays deterministic; an in-memory LRU is a later optimisation if ingest volume needs it.
- **Ordering:** correlation looks backwards only. If the egress event is ingested *before* the read it depends on, no AS-005 is raised retroactively (tested). Sources should ship events in order per session.
- **Alert-level confidence:** when findings correlate into one alert, each distinct signal counts once at its strongest weight. Repeating a behaviour raises `occurrences`, not confidence; *different* behaviours in one session add up. Severity never decreases on update.
- **Deduplication key:** `dedup_key = rule_id | session_id | primary_resource`. A new finding with an existing open alert's key **updates** that alert (adds evidence, raises confidence or severity if higher, increments `occurrences`) instead of creating a new alert.
- **Escalation:** when a sequence signal (AS-001 → sensitive action, AS-002 → AS-005) raises an existing alert's severity, the alert manager sends `alert.escalated`, which the response engine re-evaluates.

## 6a. Implementation notes (v0.1)

Decisions made while building the rules, which refine the tables above:

| Rule | Note |
| --- | --- |
| AS-001 | Tool-directed wording only counts alongside override phrasing or hidden content: "Run make install" in a README is documentation. The sequence signal also fires on later `api_request` / `network_connection` (non-allowlisted) and high-sensitivity reads, and joins the alert of the injected content |
| AS-002 | "Secret in an LLM API request" means a request to a host in `allowlist.yaml → llm_hosts`. A secret sent to any other host is AS-005's job, so one action is not double-counted. The `.env.example` mitigation is realised by never firing on template files without fingerprints |
| AS-003 | Install scripts and package age are supporting signals only; they need a primary signal (internal name on public registry, unapproved registry, typosquat, abnormal version). Typo checks skip names shorter than 5 characters. Expected result for `reqeusts`: 10 + 30 + 10 + 10 = **60 → Medium** |
| AS-004 | Alerts dedup per session (`primary_resource = shell`), so several bad commands in one session become one alert with `occurrences > 1` |
| AS-005 | Requires a *data* indicator (fingerprint match, prior high-sensitivity read, or unusual volume / encoded blob). An outbound request to an unknown host with nothing sensitive behind it is not exfiltration. Evidence includes a zero-weight `secret_source` entry linking the read, so the chain is `read → egress` |
| AS-006 | Dedups per session (`primary_resource = git-ci`); also matches the equivalent `git` commands in `shell_execution` |
| All | A finding is stored only when net signal weight is positive; pure mitigations are dropped |

## 7. False-positive controls

| Control | Where |
| --- | --- |
| Instruction-source awareness (developer vs untrusted content) | AS-001 |
| Egress allowlist (approved LLM endpoints, package registries, internal APIs) | AS-004, AS-005 |
| Per-repository shell policy | AS-004 |
| Lockfile pinning and approved registries | AS-003 |
| Template and fixture allowlists | AS-001, AS-002 |
| Confidence thresholds and severity down-grading | Scoring |
| Analyst disposition `false_positive`, tracked per rule (FP rate on the Detection Performance panel) | Operating model |

## 8. Testing strategy

| Level | What | Tooling |
| --- | --- | --- |
| Unit, per rule | At least 3 **positive** and 3 **negative** cases each (for example `curl` to an allowlisted API must produce no AS-004 alert) | `pytest`, parametrised fixtures in `tests/unit/rules/` |
| Scoring | Table-driven tests for the confidence, severity-adjustment and risk formulas | `pytest` |
| Correlation | Out-of-order timestamps, window expiry, cross-session isolation (same secret in a different session must not correlate) | `pytest` |
| Scenario | Replay each `sample-data/*.ndjson` file and assert the exact expected `(rule_id, severity)` set; `benign_events.ndjson` → **zero alerts** | `tests/scenarios/` |
| Idempotency | Replay the same file twice → identical alert and response counts | `tests/integration/` |
| API | Ingestion validation errors, filters, status transitions | `httpx` + FastAPI `TestClient` |

The CI gate is that every scenario test passes and the benign dataset produces no alerts.
