# AgentSentinel

**Live demo: <https://agentsentinel-amber.vercel.app>** (no sign-in; simulated data that resets periodically)

**Security monitoring for AI coding agents.** AgentSentinel collects telemetry from AI coding agents (Copilot, Cursor, internal LLM agents) and detects suspicious behaviour with context-aware rules and session correlation. It raises structured, MITRE-mapped alerts and runs controlled response actions automatically. Analysts work those alerts in a SOC console.

> **Status: v0.1, a complete local prototype.** It runs on **simulated** coding-agent telemetry: seven replayable datasets.
>
> - Real IDE, Git, shell and cloud integrations are designed as adapters and are **not** claimed as built ([Architecture §9](docs/architecture.md#9-integration-boundary-what-is-and-is-not-built)).
> - Quarantine is simulated and confined to a sample directory.
> - The SOC webhook goes to a built-in mock.

![AgentSentinel SOC dashboard](docs/screenshots/dashboard.png)

| For reviewers | |
| --- | --- |
| **Try it online** | <https://agentsentinel-amber.vercel.app>: the full console with demo data, nothing to install. It is shared and temporary: changes reset when the demo restarts. API docs: <https://agentsentinel-amber.vercel.app/docs> |
| **Run it** | `git clone https://github.com/Prince12sam/agentsentinel.git`, `cd agentsentinel`, `docker compose up --build`, then open <http://localhost:5173>. Demo data loads automatically. Full steps: [Installation](#installation) |
| **Demo video** (about 2 min, captioned) | [docs/demo/agentsentinel-demo.webm](docs/demo/agentsentinel-demo.webm) |
| **Architecture & SOC operating model (PDF)** | [docs/AgentSentinel-architecture-and-operating-model.pdf](docs/AgentSentinel-architecture-and-operating-model.pdf) |
| **Part 2: security strategy** (threats, architecture, buy vs. build, SOC model) | [docs/coding-agent-security-strategy.md](docs/coding-agent-security-strategy.md) |
| **MITRE mapping**, verified against ATT&CK v20 and ATLAS 5.6.0 | [docs/threat-mapping.md](docs/threat-mapping.md) |
| **Design source** | [Design system notes](docs/dashboard-design-system.md) and the screenshots below. The Figma source file is private |

---

## What it demonstrates

| Capability | What AgentSentinel does |
| --- | --- |
| **Visibility** | Ingests every agent action into one normalized event schema: prompts, file reads and writes, shell commands, Git operations, dependency installs, API and network calls. Secrets are redacted at ingestion; only HMAC fingerprints are kept |
| **Detection** | Six rules (AS-001 … AS-006) built from weighted signals, allowlists, instruction source and session sequences. For example: read `.env`, then POST the same secret to a paste site. Confidence and risk are scored with a documented model. The benign dataset produces zero alerts |
| **Structured alerts** | Each alert records: threat category; MITRE ATT&CK / ATLAS tactic and technique; severity, confidence and risk; a **raw evidence snippet**, which is the verbatim, redacted excerpt of the triggering event; the signals behind it; and a recommended immediate action |
| **Response** | A policy engine runs idempotent actions on every new or escalated alert. Critical alerts get a quarantine flag, a signed SOC webhook and an audit entry, then are **contained automatically**. Every system and analyst action goes into a hash-chained audit trail |
| **Operations** | Alert feed and investigation view, threat hunting with a query language, rule management, agent inventory, cases with playbooks, and SOC metrics: MTTD, MTTA, MTTR, SLA and false-positive rate per rule. A Settings screen audits every change |

## Installation

There are three ways to run AgentSentinel. **Option A (Docker) is the quickest and is what reviewers should use.**

| | You need | Result |
| --- | --- | --- |
| **A. Docker** (recommended) | Git, and Docker Desktop (Windows, macOS) or Docker Engine with Compose v2 (Linux) | Console and API on your machine, demo data loaded |
| **B. Without Docker** | Git, Python 3.12+ and Node.js 20.19+ or 22.12+ | The same, running from source with live reload |
| **C. Vercel** | A Vercel account and a fork or import of this repository | A shared public demo with temporary data |

### Option A: Docker

1. **Check the prerequisites.** Both commands must print a version. On Windows, Docker Desktop needs WSL 2 (Docker Desktop offers to set it up).

   ```bash
   git --version
   docker compose version
   ```

2. **Get the code and start it.** The first build takes a few minutes.

   ```bash
   git clone https://github.com/Prince12sam/agentsentinel.git
   cd agentsentinel
   docker compose up --build
   ```

3. **Open the console** once the log shows the backend is healthy:

   | Service | URL |
   | --- | --- |
   | SOC console | http://localhost:5173 |
   | API docs (OpenAPI) | http://localhost:8000/docs |
   | Health check | http://localhost:8000/api/v1/health |

   The console opens with 48 events and 9 alerts across all six rules. The 5 critical alerts are already contained by the response policy.

4. **Optional: set your own API key.** No `.env` is needed for the demo; the key defaults to `change-me`. To change it or any other setting, copy the example file, edit `AGENTSENTINEL_API_KEY`, and restart:

   ```bash
   cp .env.example .env            # Windows PowerShell: Copy-Item .env.example .env
   docker compose up -d
   ```

**Day-to-day commands**

| Task | Command |
| --- | --- |
| Run in the background | `docker compose up -d` |
| Follow the logs | `docker compose logs -f` |
| Stop (keeps the data) | `docker compose down` |
| Start again from an empty database | `docker compose down -v`, then `docker compose up -d` |
| Update to the latest code | `git pull`, then `docker compose up --build -d` |

- **Local only.** Both ports bind to `127.0.0.1`, so nothing is exposed to your network.
- **Storage.** Data lives in the `agentsentinel-data` Docker volume.
- **Replay demo**, in the console header, re-sends the sample datasets. It is idempotent: nothing is duplicated.

### Option B: without Docker

Run the backend and the frontend in two terminals, from the repository root.

1. **Backend** (Python 3.12 or newer):

   ```bash
   cd backend
   python -m venv .venv
   # Activate it. Windows PowerShell: .venv\Scripts\Activate.ps1 · Git Bash: source .venv/Scripts/activate · macOS/Linux: source .venv/bin/activate
   pip install -r requirements.txt
   cp ../.env.example .env         # Windows PowerShell: Copy-Item ..\.env.example .env
   pytest                          # optional: 326 tests, about 35 s
   uvicorn app.main:app --reload
   ```

   The `.env` copy turns on the demo seed, so the first start loads the sample data into `backend/data/`. Paths in `.env` are relative to `backend/`.

2. **Frontend** (Node.js 20.19+ or 22.12+), in a second terminal:

   ```bash
   cd frontend
   npm install
   npm run dev
   ```

3. **Open** http://localhost:5173. The dev server forwards `/api` to the backend on port 8000 and adds the API key to the console's own write calls, as nginx does in Docker. If you changed `AGENTSENTINEL_API_KEY` in `backend/.env`, start the frontend with the same value in its environment.

### Option C: Vercel (public demo)

The hosted instance of this repository runs at <https://agentsentinel-amber.vercel.app>. To host your own:

1. In Vercel, choose **Add New → Project** and import `Prince12sam/agentsentinel`, keeping the repository root as the root directory. `vercel.json` configures the build.
2. Optional but recommended: under **Settings → Environment Variables**, set `AGENTSENTINEL_API_KEY` to a long random value (for example `openssl rand -hex 32`). Without it, each instance makes its own random key, so the console works but outside clients such as `curl` cannot write.
3. Deploy and open the URL. The console shows a banner saying the demo is shared and temporary.

The full guide, including the limits of the hosted demo, is [docs/deploy-vercel.md](docs/deploy-vercel.md).

### Troubleshooting

| Problem | Fix |
| --- | --- |
| `docker compose` is not found | Install Docker Desktop, or the Compose v2 plugin on Linux. The old `docker-compose` (v1) is not supported |
| Docker says it cannot connect to the daemon | Start Docker Desktop and wait until it reports that it is running |
| Port 5173 or 8000 is already in use | Stop the other program, or change the left-hand port in `docker-compose.yml` (for example `"127.0.0.1:5174:5173"`) |
| Docker Desktop hangs while creating containers | Restart Docker Desktop, then run `docker compose up -d` again |
| The console says **API unavailable** | Check `docker compose ps`; the backend must be `healthy`. Without Docker, check that `uvicorn` is running on port 8000 |
| The console is empty without Docker | `backend/.env` is missing, so the demo seed is off. Copy it as in Option B step 1, or click **Replay demo** in the header |
| Console changes fail with `401` without Docker | The frontend and backend use different API keys. Start both with the same `AGENTSENTINEL_API_KEY` |
| `npm run dev` fails on Node.js | Upgrade Node.js to 20.19+ or 22.12+ (`node --version`) |

## A five-minute tour

1. **Dashboard.** Posture at a glance. Every number links to the list behind it.
2. **Alerts → ALT-0002**, *Potential secret exfiltration to paste.example*.
   - *Why this fired* lists each signal with its weight.
   - The session timeline shows the `.env` read, then the outbound request carrying the same secret fingerprint.
   - MITRE shows T1567.
   - *Response actions* shows the quarantine flag, the signed webhook and the audit entry.
   - The status is **Contained**, set by `system`.
3. **Fingerprint … in other sessions**, under *Recommended actions*, opens **Hunting** with a ready-made query.
4. **Rules.** Signals, weights, MITRE mappings and false-positive rate per rule. Disabling a rule requires a reason and is audited.
5. **Settings → Integrations.** A failure drill:
   - Turn on *Simulate mock outage* and save.
   - On a high alert, choose **Run response → SOC webhook**. It fails after 3 attempts and offers **Retry**.
   - Turn the outage off and retry.
6. **Settings → Audit log.** Every action above, with the hash chain verified.
7. **Reports.** MTTD, MTTA and MTTR; SLA compliance against the Settings targets; automated containment rate; coverage by tactic. Export as CSV or print to PDF.

## Screenshots

| Investigation | Threat hunting |
| --- | --- |
| ![Alert detail](docs/screenshots/alert-detail.png) | ![Hunting](docs/screenshots/hunting.png) |
| **Response policy (Settings)** | **Reports** |
| ![Response policy](docs/screenshots/settings-response.png) | ![Reports](docs/screenshots/reports.png) |

## What is built

| Area | Scope |
| --- | --- |
| Ingestion | **Endpoints:** `POST /events/ingest`, `/events/bulk` (JSON array or NDJSON, with per-line errors), event search with cursor pagination, demo replay. **Pipeline:** validation, normalization, secret redaction (HMAC fingerprints), then enrichment: repository criticality, egress allowlisting, sensitivity, agent first-seen. Idempotent by `event_id` and content hash |
| Detection | **Rules:** AS-001 prompt injection, AS-002 secret exposure, AS-003 dependency confusion, AS-004 unauthorized shell, AS-005 data exfiltration, AS-006 malicious Git/CI. **Engine:** session correlation window, deterministic scoring, dedup into alerts, escalation, and MITRE ATT&CK / ATLAS mapping per signal. Tunable policy lives in `backend/app/detection/policy/*.yaml` |
| Response | **Policy:** a matrix per severity, editable in Settings. **Quarantine:** sets a flag. It copies files only from inside `sample-workspace/`, never deletes, and rejects `..`, absolute paths and symlinks. **Webhook:** HMAC-signed, to a local mock, with 3 attempts and back-off. **Analyst controls:** review queue, optional approval for quarantine, manual run, retry and approve. Idempotency key: `sha256(alert_id \| action \| severity)` |
| SOC console | Dashboard; alert feed with filters, bulk actions and CSV; alert detail; hunting with query language, facets, histogram and saved hunts; rules; agents with risk and a simulated suspend / resume; investigations with cases, playbook tasks and notes; reports; settings |
| Audit | Append-only and hash-chained (`sha256(prev_hash ‖ entry)`). The chain is verified by `GET /api/v1/audit` and the result is shown in the console |
| Tests | 326 backend tests (`pytest`): per-rule unit tests (positive and negative), redaction, hostile-input timing, quarantine sandbox, webhook signing and failure, API integration, and scenario replays. The replays check the expected alerts per dataset, zero alerts for benign data, and that a second replay adds nothing |

## Security notes

- **No real files are deleted or modified.** Quarantine copies a file into `sample-workspace/.quarantine/<alert_id>/` only when the file already exists inside the sample workspace. Otherwise only the flag is recorded.
- **Secrets are never stored.** Credential values are replaced at ingestion by salted HMAC fingerprints ([Event schema §6](docs/event-schema.md#6-redaction-and-secret-handling)).
- **Nothing leaves the machine by default.** The webhook is delivered in-process to the built-in mock.
- **The API key never reaches the browser.** The console's proxy adds the key to the console's own write calls ([Architecture, ADR-010](docs/architecture.md)).
- **Change `AGENTSENTINEL_API_KEY`** from `change-me` for anything beyond a local demo.
- **v0.1 has no user accounts.** The analyst name in the console is a label recorded in the audit trail, not an authenticated identity.
- **Reviewed.** Dependency scans, static analysis, a manual review and hostile-input tests: findings and fixes are in [docs/security-review.md](docs/security-review.md).

## Development

Set up as in [Option B](#option-b-without-docker), then:

- **Run the tests:** `cd backend && pytest`. Type-check and build the console: `cd frontend && npm run build`.
- **Regenerate the sample datasets:** `python scripts/generate_sample_data.py`.
- **Send your own events:** `POST /api/v1/events/ingest` (one event) or `POST /api/v1/events/bulk` (a JSON array or NDJSON), with the `X-API-Key` header. For example, with the Docker defaults:

  ```bash
  curl -X POST http://localhost:8000/api/v1/events/bulk \
    -H "X-API-Key: change-me" -H "Content-Type: application/x-ndjson" \
    --data-binary @sample-data/benign_events.ndjson
  ```

  Events that are already stored are reported as `duplicates`; nothing is stored twice.

- **Rebuild the PDF or re-record the demo video** with the tools in `scripts/docs-tools`:
  - Run `npm install` first.
  - Then run `npm run pdf`, `npm run demo` or `npm run screenshots`. They drive a locally installed Edge or Chrome.
  - Before `npm run demo`, run `npx playwright-core install ffmpeg` once.

## Documentation

| Document | Contents |
| --- | --- |
| [**Coding-agent security strategy (Part 2)**](docs/coding-agent-security-strategy.md) | Threat landscape with MITRE mapping, detection architecture, buy vs. build recommendation, MSSP / in-house SOC split and escalation path with worked examples |
| [Security review](docs/security-review.md) | Dependency scans, static analysis, manual review and hostile-input tests: findings, fixes and accepted risks |
| [Hosting on Vercel](docs/deploy-vercel.md) | Deploying the public demo: routing, environment variables, limits |
| [Architecture](docs/architecture.md) | System context, components, data flow, decisions (ADRs), deployment, security of the platform itself, integration boundary |
| [Event schema & ingestion](docs/event-schema.md) | Normalized event format, event types, pipeline, validation and redaction |
| [Detection logic](docs/detection-logic.md) | Engine design, the six rules, correlation, confidence and risk scoring, false-positive controls, testing |
| [Threat mapping](docs/threat-mapping.md) | MITRE ATT&CK v20 and ATLAS 5.6.0 mapping per rule and signal, with the verification record |
| [Alerting & response](docs/alerting-and-response.md) | Alert schema, lifecycle, response policy, actions, idempotency, failure handling and audit |
| [SOC operating model](docs/soc-operating-model.md) | Roles, triage workflow, SLAs, metrics (MTTD, MTTA, MTTR), tuning loop, playbooks |
| [Data model](docs/data-model.md) | Entities, relationships and indexes |
| [API reference](docs/api.md) | REST endpoints, payloads and errors |
| [Dashboard & design system](docs/dashboard-design-system.md) | Screens, panels, design tokens and the Figma source |
| [Delivery plan](docs/delivery-plan.md) | Milestones and definition of done |

## Technology

Python 3.12 · FastAPI · Pydantic v2 · SQLAlchemy 2 · SQLite · Pytest · React 18 · React Router 7 · TypeScript · Vite 7 · Tailwind CSS · Recharts · nginx · Docker Compose

## Repository layout

```
agentsentinel/
├── backend/            FastAPI app: ingestion, detection, response, API, tests
├── frontend/           React + TypeScript SOC console
├── sample-data/        Simulated NDJSON telemetry: one benign set, one set per threat scenario
├── sample-workspace/   The only directory simulated quarantine may touch
├── docs/               Architecture and operating docs, PDF, demo video, screenshots
├── scripts/            Sample-data generator; docs-tools (PDF and demo recording)
├── api/                Vercel entry point for the hosted demo (docs/deploy-vercel.md)
├── docker-compose.yml
├── vercel.json
└── .env.example
```

The annotated tree is in [Architecture §8](docs/architecture.md#8-code-organisation).

## License

[MIT](LICENSE)
