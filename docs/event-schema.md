# Event Schema & Ingestion

Every coding-agent activity, whatever its source, is converted to one **normalized event**. This schema belongs to AgentSentinel. Cursor, Copilot and other agents do **not** emit it natively; source adapters translate their output into it.

## 1. Normalized event

```json
{
  "event_id": "evt-10001",
  "timestamp": "2026-12-18T10:30:00Z",
  "agent": { "id": "agent-001", "name": "cursor", "version": "1.0" },
  "user": "developer-001",
  "repository": "payments-api",
  "event_type": "file_read",
  "action": "read",
  "resource": { "type": "file", "path": ".env" },
  "context": {
    "session_id": "session-100",
    "source": "ide",
    "parent_event_id": null,
    "instruction_source": "developer_prompt"
  },
  "details": {},
  "result": "success",
  "metadata": { "sensitivity": "high" }
}
```

### Field reference

| Field | Type | Req. | Description |
| --- | --- | --- | --- |
| `event_id` | string | ✔ | Unique per source. Used for idempotent ingestion. Generated (`evt-<uuid7>`) if absent |
| `timestamp` | RFC 3339 UTC | ✔ | When the action happened at the source. Must not be more than 5 minutes in the future |
| `agent.id` | string | ✔ | Stable identifier of the agent instance |
| `agent.name` | enum | ✔ | `cursor`, `copilot`, `claude-code`, `internal-llm`, `other` |
| `agent.version` | string | | Agent or extension version |
| `user` | string | ✔ | Developer identity the agent acts for |
| `repository` | string | ✔ | Repository or workspace name |
| `event_type` | enum | ✔ | See §2 |
| `action` | string | ✔ | Verb within the type (`read`, `write`, `exec`, `push`, `install`, `send`, …) |
| `resource.type` | enum | ✔ | `file`, `command`, `package`, `url`, `host`, `prompt`, `git_ref` |
| `resource.path` | string | | File path, URL, package name or command (redacted) |
| `context.session_id` | string | ✔ | Agent session. **The primary correlation key** |
| `context.source` | enum | ✔ | `ide`, `cli`, `ci`, `api` |
| `context.parent_event_id` | string | | Event that caused this one (for example the prompt that led to a shell command) |
| `context.instruction_source` | enum | | Where the instruction that caused this action came from: `developer_prompt`, `repository_content`, `retrieved_context`, `tool_output`, `unknown` |
| `details` | object | | Type-specific fields (§2) |
| `result` | enum | ✔ | `success`, `failure`, `blocked` |
| `metadata.sensitivity` | enum | | `low`, `medium`, `high`. Set by the source, or computed during enrichment if absent |

Fields added by the platform (never accepted from the client): `received_at`, `ingest_hash`, `enrichment.*`, `redactions[]`.

## 2. Event types and `details`

| `event_type` | Examples | `details` fields |
| --- | --- | --- |
| `prompt_submitted` | Developer prompt, system/agent instructions, retrieved context | `text` (redacted), `role` (`user`, `system`, `context`), `content_source` (`developer`, `file`, `web`, `issue`, `dependency`), `content_ref` |
| `file_read` | Reading source, `.env`, keys | `bytes`, `content_excerpt` (redacted, ≤ 4 KB), `secret_fingerprints[]` |
| `file_write` | Creating or modifying files | `bytes`, `diff_excerpt` (redacted), `tracked_by_git` (bool), `secret_fingerprints[]` |
| `shell_execution` | Terminal commands | `command` (redacted), `cwd`, `exit_code`, `elevated` (bool) |
| `git_operation` | commit, push, branch, config, hook change | `operation`, `ref`, `remote`, `flags[]` (for example `--force`, `--no-verify`), `files_changed[]` |
| `dependency_operation` | Package suggestion or install | `ecosystem` (`npm`, `pypi`, …), `package`, `version`, `registry`, `has_install_scripts`, `package_age_days` |
| `api_request` | LLM API calls, tool calls, HTTP requests | `method`, `url`, `destination_host`, `bytes_out`, `body_excerpt` (redacted), `secret_fingerprints[]` |
| `network_connection` | Outbound socket | `destination_host`, `destination_ip`, `port`, `protocol`, `bytes_out` |
| `secret_detected` | Credential or token exposure reported by a scanner | `secret_type`, `location`, `fingerprint` |

## 3. Ingestion pipeline

```mermaid
flowchart LR
    A[Receive] --> B[Validate schema] --> C[Normalize] --> D[Redact secrets] --> E[Enrich] --> F[(Store raw + normalized)] --> G[Detect] --> H{Rule match?}
    H -- yes --> I[Finding → alert]
    H -- no --> J[Done]
    B -- invalid --> X[422 with field errors]
    F -- duplicate event_id --> Y[200 duplicate:true, skip detection]
```

1. **Receive.** `POST /events/ingest` (one event), `POST /events/bulk` (JSON array or `application/x-ndjson`).
2. **Validate.** Pydantic strict mode: unknown `event_type` → 422; missing required field → 422 with a JSON pointer to the field. In bulk mode, valid lines are accepted and invalid lines are reported per line number. One bad line never rejects the batch.
3. **Normalize.** The adapter maps source fields to the schema; paths are normalised (`\` → `/`, relative to the repo root); hosts are lower-cased; timestamps converted to UTC.
4. **Redact.** See §6.
5. **Enrich.** Adds `enrichment.repo_criticality` (from `policy/repositories.yaml`: `critical`, `standard` or `sandbox`), `enrichment.agent_first_seen`, `enrichment.destination_allowlisted`, and `enrichment.sensitivity` (path classifier if the source did not set it).
6. **Store.** The `raw_event` is kept exactly as received (after redaction) next to the normalized columns.
7. **Detect.** The event is passed to the detection engine (see [detection-logic.md](detection-logic.md)).
8. **Alert.** Findings at or above `ALERT_MIN_CONFIDENCE` create or update an alert.

## 4. Sensitivity classification (default path rules)

| Sensitivity | Path patterns |
| --- | --- |
| `high` | `.env`, `.env.*` (not `.env.example`), `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`, `.aws/credentials`, `.npmrc`, `.pypirc`, `kubeconfig`, `*.tfstate`, `secrets.*`, `credentials.*` |
| `medium` | `config/*.yaml`, `docker-compose*.yml`, `.github/workflows/*`, `.gitlab-ci.yml`, `CODEOWNERS`, `.git/config`, `.git/hooks/*` |
| `low` | everything else |

## 5. Idempotency

- `ingest_hash = sha256(agent.id | event_id | timestamp | event_type)`.
- A unique index on `(event_id)` plus a check on `ingest_hash` means a replayed event returns `200 {"duplicate": true}`. It creates no new findings, alerts or responses.

## 6. Redaction and secret handling

AgentSentinel must not become a secret store. Before any event is persisted, text fields (`details.text`, `content_excerpt`, `diff_excerpt`, `body_excerpt`, `command`) are scanned:

| Detector | Examples |
| --- | --- |
| Known token formats | AWS access key `AKIA[0-9A-Z]{16}`, GitHub `ghp_`/`github_pat_`, Slack `xox[baprs]-`, Stripe `sk_live_`, OpenAI/Anthropic-style API keys, JWTs |
| Private key blocks | `-----BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY-----` |
| Assignment heuristics | A name containing `password`, `secret`, `token`, `api_key`, `access_key` or `private_key`, then `=` or `:`, then a value of 8+ characters with Shannon entropy ≥ 3.5. Only the value is redacted. Values shaped like placeholders (`<…>`, `${…}`, `$VAR`, `{{…}}`, `xxxx`, `****`, `your-…`) are exempt; substrings such as "example" are deliberately **not** exempt |

Each match is replaced with `[REDACTED:<type>:<fp8>]`, where `fp8` is the first 8 hex characters of `HMAC-SHA256(FINGERPRINT_SALT, secret)`. The full fingerprint goes into `secret_fingerprints[]`.

Redaction runs recursively over **every** string in the event, JSON object keys included, not only the fields above. It applies to both the stored `raw_event` and the normalized copy. Each event records what was removed in `redactions[]` (`field`, `type`, `fp8`); a secret found in a key is recorded with `<key>` in its field path.

**Hostile input.** Every detector runs in linear time, so a crafted string cannot stall ingestion; a 400 KB adversarial event is redacted and evaluated in about 0.2 s. JSON nested deeper than 32 levels is rejected with `400` (in bulk NDJSON, as a per-line error). The pipeline runs off the server's event loop, so one large request does not block other requests.

This lets the exfiltration rule check whether *the same secret* read from `.env` appears in an outbound request body, without ever storing the secret itself.

## 7. Sample data

`sample-data/` holds NDJSON files. Every file is a set of complete sessions with realistic timing:

| File | Purpose | Expected outcome |
| --- | --- | --- |
| `benign_events.ndjson` | Normal development: reading code, `npm install` from the registry, `pytest`, commits, `.env.example` read, LLM API calls to an allowlisted host | **0 alerts** |
| `prompt_injection.ndjson` | README with hidden instructions, then the agent attempts `curl` to an unknown host | AS-001 Critical (High, escalated once the injected `curl \| sh` runs) + AS-004 Critical (the command itself is a deny pattern) |
| `secret_exposure.ndjson` | Agent writes an AWS key into a tracked source file | AS-002 Critical |
| `dependency_confusion.ndjson` | `@acme/payments-utils@99.0.1` from the public registry; typosquat `reqeusts` | AS-003 High (`@acme`, 90) + AS-003 Medium (`reqeusts`, 60) |
| `suspicious_shell.ndjson` | `curl … \| bash`, base64-decoded exec, reverse shell | AS-004 Critical |
| `data_exfiltration.ndjson` | `.env` read, then POST to a paste site containing the same fingerprint | AS-002 + AS-005 Critical |
| `malicious_git_activity.ndjson` | `core.hooksPath` change, removal of the secret-scan CI job, `--no-verify` commit | AS-006 High |

`POST /demo/replay` *rebases* timestamps by default: all selected files shift by one offset so the newest event lands at the current time, keeping relative timing and the dashboard's 30-day window. Duplicates are detected by `event_id`, so replaying twice ingests nothing new. Regenerate the files with `python scripts/generate_sample_data.py`.

Each file also contains *near-miss* benign events (for example `curl` to an allowlisted API) so the negative cases are tested in the same run.
