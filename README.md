# BakarCipher ThreatOrchestrator

**Detect. Enrich. Orchestrate. Respond.**

BakarCipher ThreatOrchestrator is a local-first security orchestration, automation, and response (SOAR) and threat intelligence workspace. It brings alert triage, incident investigation, indicator enrichment, and approval-driven response into one application. Dashboard metrics come from stored activity, missing intelligence is shown as unknown, and the default workspace starts without synthetic threats.

## 🖥️ Application Preview

![BakarCipher ThreatOrchestrator Application Preview](./frontend/qa/landing.png)

**Detect. Enrich. Orchestrate. Respond.**

*Security Orchestration, Automation and Response Platform.*

---


## Features

- Ingest and triage alerts, deduplicate by source and external identifier, and promote alerts to incidents.
- Assign incidents, record notes and evidence, and explore relationships between alerts, indicators, and affected infrastructure.
- Analyze indicators of compromise (IOCs) with configured VirusTotal, AbuseIPDB, and OTX integrations.
- Build versioned visual playbooks, dry-run them, and review recorded execution steps. Human approval gates can pause live runs.
- Track SOC activity with dashboards, notifications, timelines, and audit logs. Export reports as PDF or CSV.
- Manage users, roles, connector settings, and system health from the workspace.

## Architecture and stack

| Layer | Implementation |
| --- | --- |
| Web client | React 19, TypeScript, Vite, React Router, TanStack Query, React Flow, and Recharts. The entry point is [frontend/src/orchestrator.tsx](frontend/src/orchestrator.tsx). |
| API | Python, FastAPI, and Uvicorn. The entry point is [backend/orchestrator/main.py](backend/orchestrator/main.py). |
| Database | SQLAlchemy and Alembic with SQLite for local development or PostgreSQL via psycopg. The current workspace uses separate schema tables prefixed with `soar_` and a `soar_alembic_version` migration table. |
| Execution | An inline executor for local development, or a Celery worker with Redis. Execution records and approval state are persisted in the database. |
| Authentication | Argon2 password hashing, database-backed sessions, HttpOnly cookies, and role-based access control. |
| Reports and files | ReportLab produces PDF exports. Uploaded evidence is stored separately from public assets. |

Vite proxies `/api` to the FastAPI service in development. The API exposes server-sent events for workspace updates. The earlier ThreatHunt implementation remains in `backend/app` and its tests run separately.

## Local setup on Windows

Use PowerShell with Python 3.12+ and Node.js 22+ with npm. The existing CI configuration uses Python 3.14 and Node.js 22. Docker with Compose is required for the PostgreSQL and Redis option.

From the project root, run the setup script.

```powershell
.\scripts\setup-local.ps1
```

The script installs locked dependencies, generates a local `.env` when absent, applies migrations, and seeds workspace reference data. Local setup uses `backend/data/orchestrator.db` and runs playbooks inline by default. For an existing `.env` from an earlier release, set `SEED_DEMO_ADMIN=false` before rerunning setup. If a previously seeded account still uses the old password, rotate it before sharing the instance.

From the project root, start the API in one terminal.

```powershell
Set-Location backend
..\.venv\Scripts\python -m uvicorn orchestrator.main:app --host 127.0.0.1 --port 8017
```

From the project root, start Vite in another terminal.

```powershell
Set-Location frontend
npm run dev
```

Open the [web application](http://127.0.0.1:5173/) or the [FastAPI reference](http://127.0.0.1:8017/docs).

## Configuration and database setup

Keep environment values in the root `.env` or inject them through your deployment environment. Generate unique secrets for each environment and keep local environment files and data out of version control.

| Setting | Purpose |
| --- | --- |
| `DATABASE_URL`, `POSTGRES_PASSWORD` | API database connection and Compose database credentials. Set these consistently when using PostgreSQL. |
| `REDIS_URL`, `LOCAL_INLINE_WORKER` | Worker transport and execution mode. Set `LOCAL_INLINE_WORKER=false` for a separate worker. |
| `JWT_SECRET`, `ENCRYPTION_KEY` | Application secret settings. Use a valid Fernet key for encrypted connector credentials. |
| `ALLOWED_ORIGIN`, `COOKIE_SECURE` | Browser origin and secure-cookie settings. Enable secure cookies when serving over HTTPS. |
| `SEED_DEMO_ADMIN`, `REGISTRATION_ENABLED` | Control development administrator seeding and self-registration. Set both to false for a private shared instance. |
| `EVIDENCE_DIR`, `RETENTION_DAYS`, `SMTP_*` | Evidence storage, retention policy, and optional mail delivery settings. |

For a fresh PostgreSQL and Redis setup, use `.\scripts\setup-local.ps1 -Postgres` in place of the setup command above. The script preserves an existing `.env`. When switching an existing installation, point `DATABASE_URL` to your PostgreSQL database using the `postgresql+psycopg` driver, set `REDIS_URL` and disable inline execution, then run the following from the project root.

```powershell
docker compose up -d db redis
Set-Location backend
..\.venv\Scripts\python -m orchestrator.migrate
..\.venv\Scripts\python -m orchestrator.seed
```

For a host-run API with a local Windows worker, start the worker from `backend`.

```powershell
..\.venv\Scripts\python -m celery -A orchestrator.workflows:celery worker --pool=solo --loglevel=info
```

Alternatively, run `docker compose --profile application up --build -d` from the root for the containerized API and worker, after setting the database credentials and disabling the built-in demo seed. Run the frontend separately. For deployment, serve the built `frontend/dist` over HTTPS and route `/api` to FastAPI through the same origin.

## User roles and safe demo accounts

| Role | Access |
| --- | --- |
| `SUPER_ADMIN` | Workspace administration, users, connectors, approvals, and response controls. |
| `SOC_MANAGER` | Incident oversight, staff management, approvals, and reports. Super Admin management is reserved for Super Admins. |
| `SOC_ANALYST` | Shared intelligence, assigned incident and alert work, scoped executions, and playbook authoring. |
| `VIEWER` | Read-only access to authorized workspace data and reports. Self-registration, when enabled, creates a Viewer. |

To bootstrap a disposable demo instance, create an administrator from `backend` after migration. Replace the example address with an address for your test account.

```powershell
..\.venv\Scripts\python -m orchestrator.admin demo-admin@example.com
```

The command prompts privately for a unique initial password of at least 12 characters. Sign in and complete the required password change. Create separate Viewer or Analyst accounts through User Management for participants, and keep administrator access private. Use a dedicated database and fictional records for demonstrations.

## Use the workspace

Sign in with the administrator created above and change its initial password. Add analysts in User Management, then triage alerts and promote related activity to incidents. Configure intelligence connectors in Settings to enrich indicators. Use a playbook dry run to inspect the planned steps before approving a live response.

## Screenshot

[View the ThreatOrchestrator landing page](frontend/qa/landing.png).

## Testing

With dependencies installed, run from the project root.

```powershell
Set-Location backend
..\.venv\Scripts\python -m pytest orchestrator_tests -q
..\.venv\Scripts\python -m pytest tests -q
Set-Location ..\frontend
npm test
npm run build
npx playwright install chromium
npm run test:e2e
```

The second pytest command covers legacy ThreatHunt. An installed Chrome browser can be used for Playwright by setting `SOAR_BROWSER_CHANNEL=chrome`. The GitHub Actions workflow also defines PostgreSQL migration checks.

## Operational limits

- Enrichment depends on provider configuration and availability. Submitted URLs are treated as indicators. Evidence uploads have a 5 MiB limit and use an extension allowlist and SHA-256 verification.
- Playbooks use an allowlist of actions. Containment requires analyst confirmation. External delivery requires configured SMTP or signed webhooks and the applicable approval and executor permissions.
- Cancellation is cooperative between execution steps. Review external effects before retrying an interrupted run.
- Earlier local validation covered SQLite migration round trips and Celery consumption with an in-memory broker. Live PostgreSQL/Redis and live external provider, SMTP, and webhook calls were outside that local verification.

For maintenance, run `python -m orchestrator.retention` or `python -m orchestrator.recover` from `backend` with the project virtual environment active. Retention cleans expired or old operational records such as sessions and connector logs. Recovery marks stale runs for operator review.

## Developer

**Created by [BakarCipher](https://www.linkedin.com/in/bakarcipher/)**
