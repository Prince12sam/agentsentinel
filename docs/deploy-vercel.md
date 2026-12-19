# Hosting the demo on Vercel

This deploys the console and API as one Vercel project, so reviewers can open the demo without Docker. Docker Compose ([README](../README.md#quick-start)) stays the reference way to run AgentSentinel. The hosted copy is a **public demo**, not a deployment for real telemetry.

## How it maps

| Docker Compose | Vercel |
| --- | --- |
| `frontend` container: nginx serves `frontend/dist` | Static files from `frontend/dist`, built by Vercel |
| `backend/requirements.txt` installs the Python packages | The root [`requirements.txt`](../requirements.txt), which Vercel reads; same pins |
| `backend` container: uvicorn runs `app.main:app` | One Python function, [`api/index.py`](../api/index.py), wrapping the same app; request handling in [`api/_proxy.py`](../api/_proxy.py) |
| nginx adds the API key to the console's write calls | `ConsoleKeyProxy` in `api/index.py` applies the same rule |
| nginx limits `/mock/webhook/received` to GET | Same rule in `ConsoleKeyProxy`; `/mock/webhook` is not reachable from outside |
| nginx caps request bodies (64 KB on console write paths, 1 MB elsewhere) | Same caps in `ConsoleKeyProxy`, enforced while the body streams in |
| Local only: ports bind to `127.0.0.1` | Public URL, so each client IP is rate limited (see "Limits") |
| SQLite on the `agentsentinel-data` volume | SQLite in the function's `/tmp` (see "Limits") |
| `sample-workspace/` bind mount | A copy of `sample-workspace/` in `/tmp` |
| Security headers in nginx | `headers` in [`vercel.json`](../vercel.json) |

Routing, from `vercel.json`:
- `/api/*`, `/docs`, `/openapi.json` and `/mock/webhook/received` go to the function.
- Every other path is served from the static build, and client-side routes fall back to `index.html`.

## Deploy

1. In Vercel, choose **Add New → Project**, import the GitHub repository, and keep the **root directory** as the repository root. `vercel.json` sets the build itself: framework "Other", install and build in `frontend/`, output `frontend/dist`.
2. Add these under **Settings → Environment Variables**:

   | Variable | Value | Required |
   | --- | --- | --- |
   | `AGENTSENTINEL_API_KEY` | A long random string, e.g. `openssl rand -hex 32` | Recommended. Without it (or with the default `change-me`), each instance makes its own random key: the console still works, but outside clients such as `curl` cannot write. |
   | `WEBHOOK_SECRET` | A random string | Recommended. Otherwise each instance generates its own. |
   | `FINGERPRINT_SALT` | A random string | Recommended. Keeps secret fingerprints the same across instances. |

3. Deploy, then open `https://<your-project>.vercel.app`. The first request after a quiet period takes a few seconds, because the function seeds the demo; about 5 s in a local test.

If the console says it cannot reach the API, open `/api/v1/health`. When the function failed to start, it answers 503 with a one-line reason; that line never includes setting values or secrets. The full traceback is in the deployment's runtime logs. Changing an environment variable needs a redeploy before it takes effect.

The Vercel CLI does the same job: run `vercel` from the repository root, then `vercel --prod`.

Do not set `ENV=production` for the hosted demo. Production mode turns off the demo seed and the **Replay demo** button, and the console would open empty.

## Limits of the hosted demo

- **State is temporary.** Each function instance has its own SQLite file in `/tmp`, seeded from `sample-data/` when it starts. Triage changes, cases and response actions last only while that instance is alive. Two instances can show different state, and a recycled instance starts fresh. That is fine for a demo. For persistent hosting, point `DATABASE_URL` at a managed Postgres database; the code is SQLAlchemy, but only SQLite is tested in v0.1.
- **The console is open to anyone with the link.** It has no user sign-in in v0.1, so visitors can triage alerts and run response actions. Those actions only change the temporary demo state. The API key is never sent to the browser, and ingestion endpoints still need the key. The `X-AgentSentinel-UI` header stops other websites from using a visitor's browser to make these calls; it is not authentication. The console shows a banner saying the demo is shared (`PUBLIC_DEMO`, set by the entry point), and CORS is granted to no other origin.
- **Rate limits.** Per client IP and per function instance, each minute: 600 requests in total, 60 writes, and 4 demo replays. Beyond that the API answers `429` with `Retry-After: 60`. To keep the demo private instead, turn on Vercel's Deployment Protection (password protection needs a paid plan).
- **Quarantine stays simulated.** It copies files only inside the `/tmp` copy of `sample-workspace/`.
- **The webhook stays local.** It uses the built-in mock inside the function, so nothing is sent outside it. Receipts are kept in memory for each instance.
- **Telemetry is simulated**, as in every other way of running v0.1.
