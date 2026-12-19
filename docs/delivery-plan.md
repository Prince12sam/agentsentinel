# Delivery Plan

The build order keeps a working application at every step instead of designing for a long time before anything runs.

## Milestones

| # | Milestone | Scope | Exit criteria | Status |
| --- | --- | --- | --- | --- |
| **0** | **Design** | Figma foundations (tokens), components, dashboard and key screens | The dashboard and alert detail designs are reviewed; tokens are exported to the Tailwind config | Done |
| **1** | **Foundation (v0.1)** | FastAPI skeleton + `/health`; SQLite + SQLAlchemy models; React + TS + Tailwind app shell (sidebar, header, empty panels); Docker Compose; sample telemetry files | `docker compose up --build` serves both apps; the health check is green; the dashboard shell matches Figma | Done |
| **2** | **Telemetry ingestion** | Normalized schema, validation, redaction, enrichment, `/events/*`, `/demo/replay` | All sample files ingest; invalid lines are reported; replay is idempotent | Done |
| **3** | **Detection engineering** | Rules AS-001…AS-006, correlation, scoring, MITRE catalogue, positive and negative tests | Each scenario produces the expected alerts; the benign set produces **0** | Done |
| **4** | **SOC dashboard** | All panels on live API data; alert feed and filters; investigation detail; hunting; rules | Every number on screen traces to a query | Done |
| **5** | **Automated response** | Policy engine, quarantine flag, mock webhook, hash-chained audit | Critical alerts are contained automatically; double replay produces no duplicate actions; webhook failure is handled | Done |
| **6** | **Assessment packaging** | README, architecture/operating-model PDF, MITRE verification, demo recording, public repository | Fresh clone, one command, demo works; repository is readable without sign-in | Done, except publishing the public repository (awaiting the owner's go-ahead) |

## Definition of done

| Requirement | Acceptance test |
| --- | --- |
| Event ingestion | Sample events reach the database (`GET /events` count matches the file line count minus invalid lines) |
| Six detections | Each scenario file triggers its expected `(rule_id, severity)` set (automated scenario tests) |
| Benign activity | `benign_events.ndjson` produces zero alerts |
| Structured alerts | Every alert validates against the `Alert` schema; evidence references existing event IDs |
| MITRE mapping | Every technique in [threat-mapping.md](threat-mapping.md) is verified (☑) against the official definitions. Done 2026-12-18 against ATT&CK v20 and ATLAS 5.6.0 |
| Dashboard | Metrics equal the database aggregates (integration test compares `/dashboard/summary` with SQL counts) |
| Filtering | Alerts filter by category, severity and status, individually and combined |
| Investigation | The analyst sees raw evidence, the session timeline, signals and weights, responses and audit |
| Automated response | Quarantine flag and mock notification execute for Critical alerts and appear in the audit trail |
| Deployment | `docker compose up --build` starts everything on a clean machine |
| Public repository | The repository and its links open without signing in |

## Risks

| Risk | Mitigation |
| --- | --- |
| Detections look like keyword matching | Signal weights and mitigations are documented and shown in the UI; negative tests are shipped |
| Overclaiming integrations | The integration boundary table in the architecture doc, plus a "simulated" label on data sources in the UI |
| MITRE IDs out of date | Verification step before submission ([threat-mapping.md](threat-mapping.md)) |
| Scope creep in the UI | Dashboard and alert detail first; the other screens can be list views |
