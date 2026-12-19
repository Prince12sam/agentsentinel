# Security review of v0.1

**Date:** 2026-12-19.
**Scope:** the backend (`backend/app`), the console (`frontend/src`), the Docker proxy (`frontend/templates`), and the Vercel deployment (`api/`, `vercel.json`).
**Method:**
- dependency scans: `pip-audit` and `npm audit`;
- static analysis: Bandit;
- a manual code review by a second reviewer who had not written the code;
- a timing benchmark of every regular expression against hostile input;
- end-to-end tests of the console through a local stand-in for the Vercel deployment.

**Result:** every finding below is fixed and covered by a regression test, unless it is listed under "Accepted for the demo".

## Findings and fixes

| # | Severity | Finding | Fix | Test |
| --- | --- | --- | --- | --- |
| 1 | High | **Starlette 0.41.3**, the web framework under FastAPI, had 8 published advisories. | FastAPI 0.168.3 and Starlette 1.11.1; pytest 9.2.0 and PyYAML 6.0.5 also updated. `pip-audit` now reports no known vulnerabilities. | Full suite |
| 2 | High | **React Router 6** had a high-severity open redirect and ReDoS advisories; Vite 5 and esbuild had dev-server advisories. | React Router 7.18.8, Vite 7.3.8, @vitejs/plugin-react 5.2.0. `npm audit` reports 0 vulnerabilities. | Build and browser run-through |
| 3 | High | **ReDoS in secret redaction.** The assignment regex took 77 s on 4 KB of `tokentoken…`, and ingestion blocked the event loop while it ran. Telemetry content is attacker-influenced, so one event could blind the monitor. | The assignment check is now a linear scan anchored on `=` / `:`. The JWT and `github_pat_` detectors were also rewritten to run in linear time. The pipeline runs in a worker thread. A million random strings were compared against the old regex: the new code never redacts less. | `tests/unit/test_hostile_input.py` |
| 4 | Medium | **Quadratic detection patterns:** AS-004 `pipe_to_shell`, `netcat_exec` and `encoded_payload_exec`; AS-006 git command patterns; AS-001 white-text. | Each pattern is now tried once per line or command segment, so it matches the same commands in linear time. AS-001 white-text is found by a linear scan. | `test_hostile_input.py` (meaning and timing) |
| 5 | Medium | **Secrets used as JSON keys** were stored and returned unredacted. | Keys are redacted like values. | `test_security_review.py`, `test_hostile_input.py` |
| 6 | Medium | **`reset` ran before validation.** `{"reset": true, "datasets": ["x"]}` wiped the database and then returned 422. | The whole request is validated before the reset. Duplicate dataset names are removed, and the list is capped at 50. | `test_security_review.py` |
| 7 | Medium | **The public deployment had no limits.** It also lacked nginx's body-size caps. | `api/_proxy.py` caps bodies as nginx does (64 KB on console paths, 1 MB elsewhere) and rate limits each client IP. | `test_vercel_proxy.py` |
| 8 | Low | **Deeply nested JSON returned 500.** | Input is limited to 32 levels; deeper input gets `400`. | Both test files |
| 9 | Low | **The audit hash chain could fork under concurrent writes**, and response IDs could collide. Confirmed: with the fix disabled, the concurrency test breaks the chain on every run. | Write requests run one at a time per process. SQLite has a single writer anyway. | `test_concurrent_writes_keep_the_audit_chain_intact` |
| 10 | Low | **CORS on Vercel still allowed `http://localhost:5173`.** | The Vercel entry point grants CORS to no origin; the deployment is same-origin. | Manual preflight check |
| 11 | Low | **`GET /settings` returned the full `WEBHOOK_URL`.** A real Slack or Teams webhook URL is a credential. | Non-mock URLs are shown as scheme and host only. | `test_security_review.py` |
| 12 | Low | **Quarantine accepted `.`, `..` and `.quarantine` as repository names** at the first check. A later path check already stopped any escape. | Rejected up front. | `test_response_actions.py` |
| 13 | Low | **Bandit:** one `assert` used as a runtime check, and two enum names reported as passwords. | The `assert` is now an explicit check; the enum names are marked `nosec` as false positives. Bandit reports 0 issues. | |

## Accepted for the demo

- **Anyone with the link can make console writes on the hosted demo.**
  - The `X-AgentSentinel-UI` header stops other websites from using a visitor's browser to make these calls. It is not authentication, and v0.1 has no user accounts.
  - On the hosted demo, the console shows a banner saying the data is shared. Visitors are rate limited, and the data returns to the sample data when the instance restarts.
  - For a private demo, turn on Vercel Deployment Protection ([deploy-vercel.md](deploy-vercel.md)).
- **The analyst name is self-declared.** The audit trail records the name the console sends, not an authenticated identity.
- **Rate limits are per function instance.** They stop casual abuse. For a production deployment, add Vercel Firewall rules.

## How to repeat the checks

```bash
cd backend && python -m pytest                     # includes the hostile-input and proxy tests
pip install pip-audit bandit && pip-audit -r requirements.txt && bandit -r app ../api
cd ../frontend && npm audit
```
