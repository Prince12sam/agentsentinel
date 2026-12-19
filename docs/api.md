# API Reference (v1)

Base URL: `http://localhost:8000/api/v1`. The interactive OpenAPI docs are at `/docs`.

## Conventions

| Topic | Rule |
| --- | --- |
| Auth | `X-API-Key` header required on **write** endpoints (`POST`, `PATCH`). Read endpoints are open on localhost in v0.1. The console never holds the key: its writes carry `X-AgentSentinel-UI: 1`, and the proxy (nginx in Docker, Vite in dev) adds the key only for those requests on `/alerts`, `/rules`, `/investigations` and `/demo/replay`. The custom header forces a CORS preflight the proxy never grants, so another site cannot use the injected key. Ingestion endpoints never get it |
| Format | JSON; `/events/bulk` also accepts `application/x-ndjson` |
| Pagination | `?limit=50&cursor=<opaque>`; responses include `next_cursor` |
| Time filters | `?from=` and `?to=` (RFC 3339). Default is the last 30 days |
| Sorting | `?sort=-risk_score` (prefix `-` for descending) |
| Errors | `{"error": {"code": "validation_error", "message": "...", "details": [...]}}` |

| Status | Meaning |
| --- | --- |
| 200 / 201 / 202 | OK / created / accepted and processed |
| 400 | Malformed body |
| 401 | Missing or invalid API key |
| 404 | Unknown resource |
| 409 | Invalid state transition |
| 413 | Payload too large (> 1 MiB or > 10,000 events) |
| 422 | Schema validation failed |

## Endpoints

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Liveness and database connectivity |
| POST | `/events/ingest` | Ingest one coding-agent event |
| POST | `/events/bulk` | Ingest a JSON array or NDJSON batch |
| GET | `/events` | Search event history (threat hunting); `?hq=` takes the hunting query language |
| GET | `/events/stats` | Facet counts and an events-over-time histogram for the same filters |
| GET | `/events/{event_id}` | Raw and normalized event |
| GET | `/alerts` | List and filter alerts |
| GET | `/alerts/{alert_id}` | Investigation detail |
| PATCH | `/alerts/{alert_id}` | Update status, assignee or disposition |
| GET | `/dashboard/summary` | Dashboard metrics |
| GET | `/dashboard/trends` | Time series for charts |
| GET | `/dashboard/mitre` | MITRE coverage and technique frequency |
| GET | `/agents` | Agent inventory with risk |
| GET | `/agents/{agent_id}` | Agent profile: 7-day risk trend, activity by event type, open alerts |
| PATCH | `/agents/{agent_id}` | Suspend or resume an agent (simulated; audited) |
| GET / POST / PATCH | `/investigations[/{case_id}]` | Cases: linked alerts, scope, playbook tasks, notes, history |
| GET | `/reports/metrics` | MTTD, MTTA, MTTR, SLA compliance, FP rate per rule, coverage by tactic, response actions |
| GET / PUT | `/settings[/{section}]` | Thresholds, SLAs, allowlists, response policy, integrations; every change is audited |
| GET | `/rules` | Detection rules |
| GET | `/rules/{rule_id}` | Rule detail, MITRE mapping, hit stats |
| PATCH | `/rules/{rule_id}` | Enable or disable a rule |
| POST | `/response/{alert_id}` | Run, retry or approve a response action by hand |
| GET | `/audit` | Audit trail, newest first, with `chain_valid` (hash-chain check) |
| GET | `/demo/datasets` | List the replayable datasets |
| POST | `/demo/replay` | Replay the sample datasets |
| POST | `/mock/webhook` *(outside /api/v1)* | Built-in mock SOC endpoint; verifies the signature |
| GET | `/mock/webhook/received` *(outside /api/v1)* | Payloads the mock accepted since start (in memory, newest first, max 100) |

---

### `POST /events/ingest`

Request: a normalized event ([event-schema.md](event-schema.md)).

`202 Accepted`:

```json
{
  "event_id": "evt-10007",
  "duplicate": false,
  "findings": [{ "finding_id": "FND-0042", "rule_id": "AS-005", "confidence": 100 }],
  "alerts":   [{ "alert_id": "ALT-0001", "action": "created", "severity": "critical" }]
}
```

A replayed `event_id` returns `200` with `"duplicate": true` and empty `findings` and `alerts`.

### `POST /events/bulk`

`202`:

```json
{ "accepted": 98, "duplicates": 1, "rejected": 1,
  "errors": [{ "line": 37, "message": "event_type: value is not a valid enum member" }],
  "alerts_created": 4 }
```

### `GET /events`

| Param | Example |
| --- | --- |
| `agent_id`, `user`, `session_id`, `repository` | `session_id=session-100` |
| `event_type` (multi) | `event_type=file_read&event_type=api_request` |
| `sensitivity` | `high` |
| `q` | Substring match on `resource_path` and redacted details |
| `has_alert` | `true` |

### `GET /alerts`

Filters: `severity`, `status`, `category`, `rule_id` (each repeatable), `agent_id`, `repository`, `session_id`, `q` (title, alert ID or evidence), `from`, `to`. Sort: comma-separated `risk_score`, `created_at`, `confidence`, `severity`, prefix `-` for descending; default `-risk_score,-created_at`. Returns `{ "items": [...], "total": 9, "next_cursor": "…" }`.

### `GET /alerts/{alert_id}`

Returns the full alert ([alerting-and-response §1](alerting-and-response.md#1-alert-schema)) plus:

```json
{
  "timeline": [ { "event_id": "evt-10001", "timestamp": "…", "event_type": "file_read", "summary": "…", "is_evidence": true } ],
  "findings": [ … ],
  "responses": [ { "response_id": "RSP-00001", "action": "quarantine_flag", "status": "succeeded", "severity": "critical",
                   "outcome": "Copied src/storage/s3_client.py to the quarantine folder; original untouched",
                   "attempts": 1, "trigger": "alert.created", "actor": "system", "executed_at": "…", "details": { … } } ],
  "audit": [ … ],
  "related_alerts": [ … ]
}
```

`timeline` shows the whole session window around the alert, not just the evidence events.

### `PATCH /alerts/{alert_id}`

```json
{ "status": "resolved", "disposition": "false_positive", "assignee": "analyst-1", "reason": "Approved integration test" }
```

Lifecycle rules: [alerting-and-response §2](alerting-and-response.md#2-alert-lifecycle). An invalid transition returns `409`; a status change without a `reason`, or `resolved` without a `disposition`, returns `422`. From `open` an alert can only be resolved as `false_positive` or `benign_true_positive`; a true positive is investigated or contained first. Reopening fails with `409` if another unresolved alert already holds the same dedup key. `actor` (optional) is recorded as `analyst:<actor>`; v0.1 has no user accounts, so it is a label, not an identity.

### `GET /dashboard/summary`

```json
{
  "alerts": { "total": 57, "critical": 12, "high": 18, "medium": 27, "low": 0 },
  "by_category": { "data_exfiltration": 9, "secret_exposure": 14 },
  "by_status": { "open": 21, "investigating": 14, "contained": 8, "resolved": 14 },
  "agents": { "monitored": 6, "high_risk": 2 },
  "repositories": 4,
  "events_ingested": 4310,
  "findings": 312,
  "rules": { "enabled": 6, "triggered": 6 },
  "false_positive_rate": 0.07,
  "mttd_seconds": 4.2,
  "mttr_seconds": 5400
}
```

### `GET /dashboard/mitre`

`?from=&to=`, returns `{ "techniques": [{ "framework": "MITRE ATT&CK", "technique_id": "T1567", "name": "Exfiltration Over Web Service", "tactic": "Exfiltration", "verified": true, "verified_against": "ATT&CK v20", "verified_on": "2026-12-18", "alerts": 1 }] }`, sorted by alert count. Verification details: [threat-mapping.md](threat-mapping.md).

### `GET /rules`

Each rule with `enabled`, `version`, `event_types`, `mitre_mapping` and hit stats: `findings`, `alerts`, `open_alerts`, `false_positives`.

### `GET /dashboard/trends`

`?metric=alerts|resolved|events|mttr&interval=hour|day|week&group_by=none|severity|category|status&from=&to=`. Buckets are UTC-aligned (weeks start Monday) and zero-filled; `mttr` buckets with nothing resolved are `null`. More than 1,000 buckets is a `400`.

```json
{ "metric": "alerts", "interval": "day", "group_by": "severity", "buckets": ["2026-12-17T00:00:00Z", "…"],
  "series": [{ "key": "critical", "points": [["2026-12-17T00:00:00Z", 0], ["2026-12-18T00:00:00Z", 5]] }] }
```

### `GET /events?hq=` (hunting query language)

```
type:api_request AND NOT allowlisted:true
(type:file_write OR type:git_operation) AND path:.github/workflows/*
session:session-100 "curl"
```

Terms are `field:value` or bare text (matches resource path, details and event ID). `AND` is implicit; `OR`, `NOT` and parentheses work as usual; values may be quoted; `*` is a wildcard. Fields: `id agent user session repo type action sensitivity result path host allowlisted source command registry package fingerprint has text` (`has:alert`, `has:secret`). Queries compile to bound SQL parameters. A syntax error or unknown field is a `400` with the reason. Limits: 64 terms, 12 levels of parentheses, 200 characters per value.

### `GET /events/stats`

Same filters as `/events`. Returns `total`, `with_alert`, `facets` (`event_type`, `agent_id`, `sensitivity`, `result`, `repository`, each `[{value, count}]` over the whole match set) and `histogram` (`[{bucket, all, matched}]`, at most ~200 buckets of ≥ 1 h).

### `GET /agents`

`{ "items": [{ "agent_id", "name", "vendor", "version", "active", "last_seen", "repositories", "sessions", "events_24h", "events_total", "open_alerts", "critical_open", "risk_score", "top_category" }] }`, sorted by risk. **Agent risk** = the highest `risk_score` among the agent's unresolved alerts (0 when none). `active` = an event in the last hour.

### Investigations

| Call | Body | Notes |
| --- | --- | --- |
| `POST /investigations` | `{ "title"?, "alert_ids": [...], "owner"?, "actor"? }` | `201`. Severity = highest linked alert; scope (agents, sessions, repositories, fingerprints) is derived from the alerts; tasks come from each rule's playbook ([SOC model §6](soc-operating-model.md#6-response-playbooks-summary)). Unknown alert IDs are a `422` |
| `PATCH /investigations/{id}` | any of `status` (`open`, `investigating`, `contained`, `closed`), `owner`, `title`, `add_alert_ids`, `remove_alert_ids`, `note`, `add_task`, `toggle_task`, `reason`, `actor` | A closed case can only be reopened (`409` otherwise). Every change is audited |
| `GET /investigations` | `?status=&severity=&owner=` | `{ items, kpis: { open, investigating, contained, closed_30d, avg_time_to_contain_seconds, alerts_linked } }` |

### `GET /reports/metrics`

`?from=&to=&repository=&agent_id=&interval=day|week`. Returns `kpis` (`mttd_seconds`, `mtta_seconds`, `mtta_critical_seconds`, `mttr_seconds`, `sla_compliance`, `automated_containment_rate`, `false_positive_rate`), `sla.acknowledge` / `sla.contain` per severity (`met`, `breached`, `pending`, `compliance`, `target_seconds`), `false_positive_by_rule`, `alerts_over_time`, `by_category`, `coverage_by_tactic` and `response_actions`. Acknowledged = first analyst action on the alert (status change or assignment; automatic containment does not count); contained = first transition to `contained` or `resolved`, by anyone (from the audit trail). SLA targets and the compliance target come from Settings → SLA (defaults: [SOC model §3](soc-operating-model.md#3-severity-and-slas)).

### `GET /audit`

`?target_type=&target_id=&action=&limit=`. Returns `{ items, chain_valid, first_invalid }`. Actions so far: `alert.created`, `alert.escalated`, `alert.status_changed`, `alert.assigned`, `alert.disposition_changed`, `rule.toggled`, `case.*`, `demo.reset` (a reset clears the trail and starts a new chain with this entry).

### `PATCH /rules/{rule_id}`

`{ "enabled": false, "reason": "Tuning in progress", "actor": "sam" }`. A reason is required (`422` without one). The change is audited and takes effect on the next event.

### `POST /response/{alert_id}`

`{ "action": "quarantine_flag" | "soc_webhook", "reason": "…", "actor"? }`. Returns `200 { "response_id", "alert_id", "action", "status", "outcome", "attempts" }`.

- Runs the action for the alert's current severity, reusing its idempotency key: a `failed` row is retried (attempts add up), a `pending_approval` row is approved and executed (and, if the policy sets `contained` for that severity, the alert is contained), otherwise a new row is created.
- `409` if the action already succeeded at this severity, or the alert is resolved. `403` if the action is not in `manual_allowed`. `422` without a reason or for any other action.

### `PATCH /agents/{agent_id}`

`{ "status": "active" | "suspended", "reason": "…", "actor"? }`. Records the decision (`agent.suspended` / `agent.resumed` in the audit trail) and shows it in the console. Simulated: v0.1 has no control channel to real agents, so the agent is not stopped and its telemetry is still analysed. Returns the agent profile.

### `GET /settings` · `PUT /settings/{section}`

`GET` returns `sections` (effective values), `defaults` and a read-only `environment` block (webhook URL, attempts, timeout, quarantine root; never the webhook secret or API key).

`PUT` takes `{ "value": { … }, "actor"? }` and replaces one section. Sections: `detection` (`alert_min_confidence` 0–100, `correlation_window_seconds` 60–86400), `sla` (`acknowledge` / `contain` seconds or `null` per severity, `target` 0.5–1), `allowlists` (`egress_hosts`: host or `*.domain`), `response` (the policy matrix, below), `integrations` (`simulate_webhook_failure`). Invalid values return `422` with per-field details. A change writes `settings.changed` with `before` and `after`. Detection and allowlist changes apply to events ingested afterwards.

### `POST /mock/webhook`

Stand-in for a SOC endpoint. Requires `X-AgentSentinel-Signature: sha256=<HMAC-SHA256 of the raw body>` (`401` otherwise) and answers `202`. With *Simulate mock outage* on it answers `503`. Deliveries to the default `WEBHOOK_URL` are handed to the mock in-process, so nothing leaves the machine.

### `POST /demo/replay`

`{ "datasets": ["data_exfiltration", "benign_events"], "reset": false, "rebase": true }`. Omit `datasets` to replay all of them. With `reset: true`, telemetry and everything derived from it is cleared first (rules are kept; returns `403` when `ENV=production`). `rebase` shifts timestamps so the newest event is "now" (see [event-schema §7](event-schema.md#7-sample-data)).

`202`:

```json
{ "datasets": [{ "dataset": "data_exfiltration", "accepted": 7, "duplicates": 0, "rejected": 0, "errors": [], "alerts_created": 0 }],
  "accepted": 48, "duplicates": 0, "rejected": 0, "alerts_created": 0,
  "rebased_by_seconds": 4380, "simulated": true }
```

The dashboard's **Replay demo** button calls this through the frontend proxy, which adds the API key server-side (nginx in Docker, Vite in dev), so the key is never in the browser bundle. The button is shown only when `/health` reports `"demo_mode": true` (any `ENV` other than `production`).

### `GET /health`

`200 { "status": "ok", "version": "0.1.0", "database": "ok", "demo_mode": true }`, or `503` with `"status": "degraded"` when the database is unreachable.
