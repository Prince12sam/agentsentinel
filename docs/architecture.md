# AgentSentinel: Architecture

## 1. Purpose and scope

AI coding agents act with a developer's privileges. They read the repository (including secrets), run shell commands, install packages, push to Git and make outbound API calls. They also take instructions from content they read, so an untrusted README, issue or dependency can steer them. Traditional EDR and SIEM tooling sees these actions as "the developer did it" and has no model of *agent* intent, *session* or *instruction source*.

AgentSentinel treats the agent as a first-class monitored identity and answers three questions:

| Goal | Question | Built as |
| --- | --- | --- |
| **Visibility** | What are coding agents doing, in which repository, for which user and session? | Normalized telemetry pipeline and event store |
| **Detection** | Which of those actions are suspicious, and how confident are we? | Rules engine, session correlation, scoring, MITRE mapping |
| **Response** | What happens next, and can we prove it? | Policy-driven response engine, alert lifecycle, audit trail |

**In scope for v0.1:** a local deployment, simulated telemetry, six detection rules, three safe response actions and the SOC dashboard.
**Out of scope for v0.1:** live IDE plug-ins, inline blocking of agent actions, multi-tenant use, horizontal scaling and SIEM forwarding. These are documented as extension points in §10.

## 2. System context

```mermaid
flowchart LR
    subgraph Sources["Telemetry sources (simulated in v0.1)"]
        IDE["IDE / coding agents<br/>Copilot · Cursor · internal LLM"]
        FS["File system / Git<br/>edits · commits · hooks"]
        SH["Shell / terminal<br/>commands · processes"]
        LLM["LLM / API activity<br/>prompts · context · requests"]
        NET["Network / cloud<br/>egress · identity"]
    end

    subgraph AS["AgentSentinel"]
        ING["Ingestion API"]
        DET["Detection engine"]
        RESP["Response engine"]
        DB[("SQLite")]
        UI["SOC dashboard"]
    end

    Analyst(["SOC analyst"])
    Hook(["SOC webhook<br/>(mock endpoint)"])

    IDE & FS & SH & LLM & NET -->|NDJSON / JSON| ING
    ING --> DET --> RESP
    ING & DET & RESP --> DB
    UI -->|REST| DB
    RESP --> Hook
    Analyst --> UI
```

## 3. Logical architecture

The platform is split into six layers. Each layer talks to the next through a typed contract (a Pydantic model), so any layer can be swapped without touching the others.

```mermaid
flowchart TB
    subgraph L1["1 · Telemetry sources"]
        S1["Coding agents"] ~~~ S2["File system / Git"] ~~~ S3["Shell"] ~~~ S4["LLM / API"] ~~~ S5["Network / cloud"]
    end
    subgraph L2["2 · Collection & ingestion"]
        C1["Collector<br/>(JSON / NDJSON)"] --> C2["FastAPI ingestion API"] --> C3["Schema validation"] --> C4["Normalizer + redaction"] --> C5["Context enrichment"]
    end
    subgraph L3["3 · Detection & analysis"]
        D1["Rules engine"] --> D2["Session correlation"] --> D3["Confidence & risk scoring"] --> D4["MITRE ATT&CK / ATLAS mapping"]
    end
    subgraph L4["4 · Alerting & response"]
        A1["Alert manager<br/>(dedup · lifecycle)"] --> A2["Response policy engine"] --> A3["Quarantine flag"] & A4["Mock webhook"] & A5["Audit log"]
    end
    subgraph L5["5 · Data layer (SQLite)"]
        DB1[("Events")] ~~~ DB2[("Findings / alerts")] ~~~ DB3[("Responses / audit")]
    end
    subgraph L6["6 · SOC dashboard"]
        U1["Overview"] ~~~ U2["Alert feed"] ~~~ U3["Investigation"] ~~~ U4["Hunting & reports"]
    end
    L1 --> L2 --> L3 --> L4
    L2 & L3 & L4 --> L5
    L5 --> L6
```

### Component responsibilities

| Component | Module | Responsibility | Must not |
| --- | --- | --- | --- |
| Collector | `ingestion/collector.py` | Accept single, batch and NDJSON payloads; enforce size and batch limits | Interpret event meaning |
| Validator | `ingestion/validator.py` | Validate against the `RawEvent` schema; reject malformed input with field-level errors | Mutate data |
| Normalizer + redaction | `ingestion/normalizer.py`, `ingestion/redaction.py` | Map fields to the normalized event; replace secrets with HMAC fingerprints; compute `ingest_hash` | Drop the raw event, or store a secret |
| Pipeline + enrichment | `ingestion/pipeline.py` | Orchestrate validate → normalize → redact → enrich → store; attach repository criticality, egress allowlisting, sensitivity, agent first-seen; assign `received_at` | Call external services in v0.1 |
| Rules engine | `detection/engine.py` | Run every enabled rule against the event and produce `Finding`s | Write alerts directly |
| Session context | `detection/context.py` | Read-only view of the session's prior events and findings inside the correlation window (for example read secret, then egress) | Write to the database |
| Scorer | `detection/scoring.py` | Compute confidence and risk score using the defined model ([detection-logic §5](detection-logic.md#5-scoring-model)) | Use randomness |
| Alert manager | `detection/engine.py` (upsert), `services/triage.py` (lifecycle) | Deduplicate, create or escalate alerts, link evidence events; enforce the status transitions | Execute responses itself (it hands the alert to the response engine) |
| Response engine | `response/engine.py` | Evaluate the policy from Settings, run actions idempotently, record outcomes, contain critical alerts | Touch files outside the sandbox; delete anything |
| Audit trail | `services/audit.py` | Append hash-chained entries for every system and analyst action; verify the chain | Update or delete entries |
| API | `api/*.py` | REST resources for the dashboard and integrations | Contain business logic |

## 4. Event lifecycle (end-to-end data flow)

```mermaid
sequenceDiagram
    autonumber
    participant Src as Telemetry source
    participant API as Ingestion API
    participant Norm as Validate / normalize / enrich
    participant DB as SQLite
    participant Eng as Rules engine
    participant Cor as Correlator + scorer
    participant AM as Alert manager
    participant RE as Response engine
    participant WH as Mock webhook

    Src->>API: POST /api/v1/events/ingest
    API->>Norm: RawEvent
    Norm-->>API: 422 on schema error
    Norm->>DB: store raw_event + normalized event
    Norm->>Eng: NormalizedEvent
    Eng->>Cor: Findings (0..n)
    Cor->>DB: store findings
    Cor->>AM: scored, correlated findings
    AM->>DB: create / update alert (dedup_key)
    AM->>RE: alert created or escalated
    RE->>RE: evaluate response policy
    RE->>DB: quarantine flag + response record
    RE->>WH: SOC notification
    RE->>DB: audit log entry
    API-->>Src: 202 {event_id, findings, alerts}
```

**Synchronous by design.** In v0.1, ingestion, detection and response run in one request path. This keeps behaviour deterministic and easy to test, which matters for an assessment demo. The interfaces between stages are already message-shaped (each stage takes one model and returns another), so moving to a queue (Redis Streams or a similar broker) later changes where stages run, not what they do. See ADR-002.

## 5. Key architecture decisions

| ID | Decision | Rationale | Consequence / revisit when |
| --- | --- | --- | --- |
| ADR-001 | **Separate ingestion, detection, alerting and response** into independent modules with typed contracts | Adding a new agent source or rule must not require changes to the dashboard or pipeline | Slightly more boilerplate; rules are plug-ins discovered from `detection/rules/` |
| ADR-002 | **Synchronous pipeline first** | Deterministic demos and tests; no infrastructure overhead | Revisit above ~200 events/s or when response actions become slow or external |
| ADR-003 | **SQLite + SQLAlchemy**, not Elasticsearch or Splunk | The prototype proves detection engineering, not infrastructure. Migrating through SQLAlchemy to PostgreSQL only needs a connection-string change | JSON columns use the SQLite JSON1 functions; avoid SQLite-only SQL |
| ADR-004 | **Keep raw and normalized events** | Investigators must always see the original evidence; normalization bugs must be recoverable | About 2× storage per event, which is acceptable at prototype scale |
| ADR-005 | **Rule-based detection with context and correlation**, not ML | Explainable, testable and tunable; every alert can say *why* | Coverage is limited to modelled behaviours; an anomaly layer is a future addition |
| ADR-006 | **Normalized schema is ours, not a vendor schema** | Neither Copilot nor Cursor exports this format natively; adapters translate | Every new source needs an adapter in `ingestion/adapters/` |
| ADR-007 | **Responses are simulated or sandboxed, and idempotent** | Never damage developer work during a demo or because of a false positive | Real enforcement (blocking egress, revoking tokens) needs human approval in the policy |
| ADR-008 | **Redact secrets at ingestion** | A security tool must not become the place where credentials leak | Detection compares fingerprints, never plaintext values |
| ADR-009 | **REST + polling** for the dashboard (5 s on the dashboard, 15 s on other pages, paused while the tab is hidden) | Simple and reliable | Move to SSE or WebSocket for a live alert feed later |
| ADR-010 | **The API key stays server-side.** The console's proxy (nginx, or Vite in development) adds `X-API-Key` only to the console's write paths and only for requests carrying `X-AgentSentinel-UI` | No secret in the browser bundle; a custom header forces a CORS preflight, so another site cannot ride on the injected key | Replace with real user authentication (OIDC) before multi-user use |
| ADR-011 | **Settings in the database, every change audited** | Analysts tune thresholds, SLAs, allowlists and response policy without a redeploy, and the change history is provable | Defaults stay in config and YAML; a section without a saved row uses its default |

## 6. Deployment (v0.1)

```mermaid
flowchart LR
    subgraph Host["Developer machine: docker compose"]
        FE["frontend<br/>Vite / nginx :5173"]
        BE["backend<br/>uvicorn FastAPI :8000"]
        MOCK["mock-webhook<br/>(in backend, /mock/webhook)"]
        VOL[("named volume: agentsentinel-data<br/>agentsentinel.db")]
        SBX[("volume: ./sample-workspace<br/>quarantine sandbox")]
    end
    FE -->|/api/v1| BE
    BE --> VOL
    BE --> SBX
    BE --> MOCK
```

| Service | Image | Port | Notes |
| --- | --- | --- | --- |
| `backend` | `python:3.12-slim`, unprivileged user | 127.0.0.1:8000 | `create_all` plus additive column upgrades on start (no Alembic yet); on an empty database it replays `sample-data/` once (`DEMO_SEED_ON_START`); health check at `/api/v1/health` |
| `frontend` | `node:20-alpine` (build) → `nginx:alpine` | 127.0.0.1:5173 | Serves the console; proxies `/api` to the backend and adds the API key to console writes (ADR-010) |

One command starts everything on a clean machine: `docker compose up --build`. No `.env` is needed for the demo; every variable has a safe local default.

**Configuration** (`.env.example`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENTSENTINEL_API_KEY` | `change-me` | Required in the `X-API-Key` header on every write endpoint. Change it outside a local demo |
| `DATABASE_URL` | `sqlite:///./data/agentsentinel.db` | SQLAlchemy URL |
| `CORRELATION_WINDOW_SECONDS` | `900` | Session correlation window (15 min) |
| `ALERT_MIN_CONFIDENCE` | `30` | Findings below this score are stored but do not alert |
| `WEBHOOK_URL` | `http://backend:8000/mock/webhook` | SOC notification target (the built-in mock; delivered in-process, nothing leaves the machine) |
| `WEBHOOK_SECRET` | random at first start | HMAC key for `X-AgentSentinel-Signature` |
| `WEBHOOK_TIMEOUT_SECONDS` / `WEBHOOK_ATTEMPTS` / `WEBHOOK_BACKOFF_SECONDS` | `5` / `3` / `0.5` | Delivery policy (exponential back-off) |
| `CONSOLE_URL` | `http://localhost:5173` | Link in webhook payloads |
| `DEMO_SEED_ON_START` | `true` in Docker | Replay the sample datasets once when the database is empty |
| `QUARANTINE_ROOT` | `./sample-workspace` | The only directory response actions may touch |
| `FINGERPRINT_SALT` | random at first start | Salt for secret fingerprints |
| `CORS_ORIGINS` | `http://localhost:5173` | Allowed dashboard origin |

## 7. Securing AgentSentinel itself

| Threat to the platform | Control |
| --- | --- |
| Forged or flooded telemetry | API key on write endpoints; 1 MiB request limit; 10,000 events per bulk call; Pydantic strict validation |
| Duplicate events replayed | `event_id` + `ingest_hash` uniqueness, so a duplicate returns `200 {duplicate: true}` and is never processed twice |
| Secrets persisted in the event store | Redaction at normalization, with salted SHA-256 fingerprints only |
| Response actions damaging files | Quarantine only copies files resolved inside `QUARANTINE_ROOT`; `..`, absolute paths and symlinks are rejected; nothing is ever deleted or modified |
| Forged SOC notifications | Webhook body signed with HMAC-SHA256; the mock rejects a missing or wrong signature |
| API key exposure in the browser | The key is injected by the proxy, never shipped in the bundle (ADR-010) |
| Tampering with the audit trail | `audit_logs` is append-only at the service layer (no update or delete routes); each row carries a hash chained to the previous row (`prev_hash`); `GET /audit` reports `chain_valid` and the first broken entry, and the console shows it |
| Unreviewed configuration changes | Settings and rule toggles need a reason or are recorded with before/after values in the audit trail |
| Prompt injection *into the dashboard* (stored XSS from agent content) | All event content is rendered as text, never HTML; raw JSON appears in a `<pre>` viewer |
| Browser access to the API | CORS restricted to the dashboard origin |

## 8. Code organisation

```
agentsentinel/
├── backend/
│   ├── app/
│   │   ├── main.py                 FastAPI app factory, router registration, startup
│   │   ├── config.py               Pydantic Settings (env vars above)
│   │   ├── api/                    HTTP layer only: parse, call a service, return a schema
│   │   │   ├── events.py           ingest, bulk, search
│   │   │   ├── alerts.py           alerts, rules, audit
│   │   │   ├── investigations.py   cases
│   │   │   ├── reports.py          SOC metrics
│   │   │   ├── agents.py           inventory, profile, suspend/resume
│   │   │   ├── dashboard.py        summary, trends, MITRE coverage
│   │   │   ├── response.py         manual run/retry/approve + /mock/webhook
│   │   │   ├── settings.py         GET /settings, PUT /settings/{section}
│   │   │   └── demo.py             replay sample-data
│   │   ├── ingestion/
│   │   │   ├── collector.py        payload intake (JSON / batch / NDJSON)
│   │   │   ├── validator.py        RawEvent validation
│   │   │   ├── normalizer.py       normalized event mapping
│   │   │   ├── redaction.py        secret detection → HMAC fingerprints
│   │   │   └── pipeline.py         validate → normalize → redact → enrich → store → detect
│   │   ├── detection/
│   │   │   ├── engine.py           rule loop, alert upsert/dedup, hands alerts to response
│   │   │   ├── base.py             DetectionRule interface
│   │   │   ├── context.py          session window (prior events and findings)
│   │   │   ├── catalogue.py        signal descriptions per rule
│   │   │   ├── scoring.py          confidence and risk models
│   │   │   ├── mitre.py            technique catalogue (ATT&CK v20, ATLAS 5.6.0)
│   │   │   ├── policy/             allowlists, shell policy, registries (YAML)
│   │   │   └── rules/              one module per rule: AS-001 … AS-006
│   │   ├── response/
│   │   │   ├── engine.py           policy evaluation + idempotent dispatch
│   │   │   ├── quarantine.py       flag (+ sandboxed copy, never delete)
│   │   │   ├── webhook.py          signed SOC notification + in-process mock
│   │   │   └── response_policy.yaml default policy (Settings overrides it)
│   │   ├── models/                 SQLAlchemy ORM models
│   │   ├── schemas/                Pydantic request/response + domain models
│   │   ├── database/               engine, session, init
│   │   └── services/               alerts, triage, audit (hash chain), settings, reports, …
│   ├── tests/
│   │   ├── unit/rules/             positive + negative test per rule
│   │   ├── integration/            API + pipeline tests
│   │   └── scenarios/              replay sample-data, assert expected alerts
│   ├── requirements.txt
│   └── Dockerfile
├── frontend/src/
│   ├── components/                 layout (AppShell), ui (controls, badges), alerts (dialogs)
│   ├── pages/                      Dashboard, Alerts, AlertDetail, Investigations, Hunting, Rules, Agents, Reports, Settings
│   ├── hooks/                      usePolling, useResource, usePeriod, useActor
│   ├── services/                   typed API client (writes carry X-AgentSentinel-UI)
│   ├── types/                      API types
│   └── lib/                        formatting, CSV export
├── sample-data/                    *.ndjson scenarios
├── sample-workspace/               quarantine sandbox: sample files; .quarantine/ is git-ignored
├── docs/
├── scripts/generate_sample_data.py
├── scripts/docs-tools/             builds the PDF and records the demo video (Node + local Edge)
└── docker-compose.yml
```

**Dependency rule:** `api → services → (ingestion | detection | response) → models/database`. Detection never imports from `api`, and rules never touch the database directly. They receive the event and a read-only `SessionContext` from the correlator.

## 9. Integration boundary: what is and is not built

| Integration | v0.1 status | Path to real |
| --- | --- | --- |
| Normalized JSON / NDJSON over REST | **Built** | — |
| Demo replay of `sample-data/` | **Built** | — |
| Cursor / Copilot / Claude Code telemetry | **Simulated** | Adapter from agent hooks or extension logs into `RawEvent` |
| Git server events (push, branch protection) | **Simulated** | GitHub/GitLab webhook adapter |
| Shell audit (auditd, PowerShell transcription) | **Simulated** | Log shipper adapter |
| Network egress (proxy, DNS) | **Simulated** | Proxy log adapter |
| SIEM forwarding | **Not built** | Outbound adapter (Splunk HEC / ECS JSON) |

Alerts, docs and the demo must describe simulated sources as simulated.

## 10. Extensibility and evolution

| Extension | How |
| --- | --- |
| New detection rule | Add `detection/rules/<name>.py` implementing `DetectionRule`, plus a MITRE entry and positive and negative tests. The engine discovers it automatically and the dashboard lists it through `/api/v1/rules` |
| New telemetry source | Add an adapter that maps the vendor format to `RawEvent`; the rest of the pipeline is unchanged |
| New response action | Add the action to `ResponseAction`, implement it in `ResponseEngine._perform` (return ok, outcome, details), and allow it in the Settings schema; idempotency and audit come from the engine |
| PostgreSQL | Change `DATABASE_URL`; introduce Alembic migrations |
| Scale-out | Put a queue between ingestion and detection; run detection workers; keep correlation state in Redis with TTL |
| Live dashboard | Add an SSE endpoint `/api/v1/stream/alerts` |
| Real agent control | Suspend / resume is recorded only (simulated). A real version needs a control channel per agent vendor, behind approval |
| User accounts | Replace the analyst label with OIDC identities; keep `actor` in the audit trail |
