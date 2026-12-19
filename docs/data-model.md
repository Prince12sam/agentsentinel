# Data Model

SQLite through SQLAlchemy 2.0. JSON columns use SQLite JSON1 and map to `JSONB` on PostgreSQL. All timestamps are UTC ISO-8601.

## 1. Entity-relationship diagram

```mermaid
erDiagram
    AGENTS ||--o{ EVENTS : generates
    USERS  ||--o{ EVENTS : initiates
    EVENTS ||--o{ FINDINGS : produces
    RULES  ||--o{ FINDINGS : detects
    RULES  ||--o{ ALERTS : raises
    ALERTS |o--o{ FINDINGS : "correlates into"
    ALERTS ||--o{ ALERT_EVENTS : "evidenced by"
    EVENTS ||--o{ ALERT_EVENTS : "evidence for"
    ALERTS ||--o{ RESPONSES : triggers
    ALERTS ||--o{ AUDIT_LOGS : records

    AGENTS {
        string agent_id PK
        string name
        string vendor
        string version
        string status
        datetime first_seen
        datetime last_seen
    }
    USERS {
        string user_id PK
        string username
    }
    EVENTS {
        string event_id PK
        datetime timestamp
        datetime received_at
        string agent_id FK
        string user_id FK
        string session_id
        string repository
        string event_type
        string action
        string resource_type
        string resource_path
        string result
        string sensitivity
        json normalized
        json raw_event
        string ingest_hash
    }
    RULES {
        string rule_id PK
        string name
        string category
        string severity
        boolean enabled
        int version
        json mitre
        json config
    }
    FINDINGS {
        string finding_id PK
        string rule_id FK
        string event_id FK
        string alert_id FK "nullable"
        string session_id
        float confidence
        json signals
        datetime created_at
    }
    ALERTS {
        string alert_id PK
        string rule_id FK
        string title
        string category
        string severity
        int confidence
        int risk_score
        string status
        string disposition
        string agent_id
        string user_id
        string repository
        string session_id
        json mitre
        json evidence
        string recommended_action
        string dedup_key
        int occurrences
        string assignee
        datetime first_event_at
        datetime last_event_at
        datetime created_at
        datetime updated_at
        datetime resolved_at
    }
    ALERT_EVENTS {
        string alert_id FK
        string event_id FK
        int sequence
    }
    RESPONSES {
        string response_id PK
        string alert_id FK
        string action
        string status
        string outcome
        string idempotency_key
        json details
        int attempts
        datetime executed_at
    }
    AUDIT_LOGS {
        string audit_id PK
        datetime timestamp
        string actor
        string actor_type
        string action
        string target_type
        string target_id
        json details
        string prev_hash
        string hash
    }
```

## 2. Changes from the initial blueprint ERD

| Change | Reason |
| --- | --- |
| `ALERTS` gains `rule_id`, `agent_id`, `user_id`, `repository`, `session_id`, `confidence`, `risk_score`, `mitre` and timestamps | The alert schema and dashboard filters need them; the original ERD omitted them |
| `FINDINGS.alert_id` (nullable FK) | Makes "correlates into" an explicit, queryable link. Findings below the threshold keep `NULL` |
| New `ALERT_EVENTS` join table with `sequence` | Stores the ordered evidence chain for the investigation timeline (one alert ↔ many events) |
| `EVENTS` gains `session_id`, `repository`, `sensitivity`, `received_at`, `ingest_hash`, `normalized` | Correlation, hunting filters and idempotent ingestion |
| `RESPONSES.idempotency_key` (unique) and `attempts` | Idempotent, retryable responses |
| `AUDIT_LOGS` generalised to `target_type` / `target_id`, with a hash chain | Audits rule toggles and settings as well as alerts, and makes tampering detectable |
| `ALERTS.disposition` | Needed for false-positive tracking |

## 3. Indexes and constraints

| Table | Index / constraint | Supports |
| --- | --- | --- |
| `events` | `UNIQUE(event_id)`, `UNIQUE(ingest_hash)` | Idempotent ingestion |
| `events` | `(session_id, timestamp)` | Correlation window rebuild, session timeline |
| `events` | `(agent_id, timestamp)`, `(event_type, timestamp)`, `(repository)` | Threat hunting filters |
| `alerts` | `(status, severity, created_at)` | Alert feed default view |
| `alerts` | `(rule_id)`, `(agent_id)`, `(repository)` | Filters, agent risk |
| `alerts` | `UNIQUE(dedup_key) WHERE status != 'resolved'` (partial index) | Deduplication of open alerts |
| `responses` | `UNIQUE(idempotency_key)` | Idempotent responses |
| `audit_logs` | `(target_type, target_id, timestamp)` | Per-alert audit history |

`status`, `severity`, `event_type` and `category` are stored as strings and validated by Python `Enum`s through Pydantic. This avoids database enum migrations.

## 3a. Investigations (built in milestone 4)

| Table | Columns |
| --- | --- |
| `investigations` | `case_id` (`CASE-0001`), `title`, `severity` (highest linked alert), `status` (`open`, `investigating`, `contained`, `closed`), `owner`, `scope` (JSON: agents, sessions, repositories, fingerprints), `tasks` (JSON list: id, text, rule_id, done, done_by), `notes` (JSON list: id, author, text, at), `created_at`, `updated_at`, `closed_at` |
| `investigation_alerts` | `case_id`, `alert_id` (composite key), `added_at` |

Tasks and notes are small JSON lists (capped at 50 and 200) rather than tables: a case is edited by one analyst at a time in the prototype. Every change also writes an audit entry, so the history does not depend on those lists.

## 3b. Settings and responses (built in milestone 5)

| Table | Columns |
| --- | --- |
| `app_settings` | `section` (PK: `detection`, `sla`, `allowlists`, `response`, `integrations`), `value` (JSON, validated per section), `updated_at`, `updated_by` |

A section without a row uses its default (config, YAML policy files). `responses.status` is `succeeded`, `failed`, `pending_approval` or `skipped`; `responses.details` holds the severity, trigger, actor, the quarantine copy path and hash, or the webhook delivery log (one entry per attempt). `agents.status` is `active` or `suspended`.

## 4. Planned extensions

| Table | Purpose |
| --- | --- |
| `rule_versions` | Keep each historical rule configuration, so an alert always references the exact logic that produced it |
| `allowlist_entries` | Per-entry allowlist rows with owner and purpose (v0.1 keeps the list as one JSON setting) |
| `webhook_deliveries` | Persist mock-webhook receipts (v0.1 keeps the last 100 in memory; the sender's log is in `responses.details`) |

## 5. Retention (prototype defaults)

| Data | Retention |
| --- | --- |
| Events | 30 days (`scripts/prune.py`) |
| Findings without an alert | 30 days |
| Alerts, responses, audit logs | Kept |
