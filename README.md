# API Guardian — EX2

API security analysis for FastAPI, Flask and Django/DRF projects. Import a ZIP or public GitHub repository, inspect entry points and source traces, review fix suggestions, and check dependencies against OSV. Accounts and projects are private to each user.

**Stack:** React + Vite + TypeScript frontend, FastAPI + Pydantic backend, SQLite storage. Static findings identify potential weaknesses; optional local-lab checks verify specific access-control behavior.

## Run locally

Requires **Python 3.12–3.14**, [uv](https://docs.astral.sh/uv/getting-started/installation/), **Node.js 22.12+** and npm. Open two PowerShell terminals in the repository root.

**Backend:**

```powershell
cd backend
uv sync --locked
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**Frontend:**

```powershell
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd ci
npm.cmd run dev
```

On later starts, skip `uv sync` and `npm.cmd ci` unless dependencies changed. Stop with **Ctrl+C**. Restart the backend after backend code changes; Vite refreshes frontend changes automatically.

Open **[the app](http://127.0.0.1:5173)**. [API docs](http://127.0.0.1:8000/docs) · [Health check](http://127.0.0.1:8000/health).

A fresh database requires **Create account**. Then create a project, open its analysis and upload a ZIP or choose GitHub import. Try `frontend/tests/fixtures/security-review.zip` for a static example; never execute that fixture.

**Existing local demo:** username `guardian_demo`, password `z5WvbQm-Ln4FnB-8m5KN7WRH`. This account exists only in the original local database; it is not seeded in a clone or Docker.

If `uv` is missing, install it using the link above. The existing local backend can start directly once `.venv` exists. The Windows PATH line handles terminals that cannot find an installed Node.js; `npm.cmd` avoids PowerShell script-policy issues. For other platforms/configuration, see the [detailed setup guide](docs/ex2-guide.md#first-time-setup-or-dependency-updates).

## Docker backend

Requires a running Docker Engine with Linux containers. Stop the local backend on port 8000 first. From the repository root:

```sh
docker build -t api-guardian-backend:ex2 ./backend
docker volume create api-guardian-ex2-data
docker run -d --name api-guardian-backend-ex2 -p 127.0.0.1:8000:8000 -v api-guardian-ex2-data:/app/data api-guardian-backend:ex2
```

Run the frontend on the host using the commands above. It connects to the published backend port automatically. Docker stores accounts/projects in the named volume, separately from the local `backend/data/api_guardian.db`.

Stop/start with `docker stop api-guardian-backend-ex2` / `docker start api-guardian-backend-ex2`; inspect failures with `docker logs api-guardian-backend-ex2`. Reuse the same volume when replacing the container to preserve data.

Docker execution has **not been verified in the editing environment**. [Full Docker, rebuild and persistence instructions](docs/ex2-guide.md#run-ex2-with-the-backend-in-docker).

## Tests

From `backend/`:

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

From `frontend/`, after installing dependencies:

```powershell
npm.cmd run build
npx.cmd playwright install chromium
npm.cmd test
```

Browser tests start their own servers on **5174, 8010, 8012 and 8013**; keep those ports free and create `backend/.venv` first. To use installed Edge instead of downloading Chromium, set `$env:PLAYWRIGHT_CHANNEL='msedge'` before `npm.cmd test`.

Local backend/browser checks and the production build passed during development. Automated GitHub/OSV responses are substituted; application routes and SQLite persistence run for real. [Test scope and manual demo](docs/ex2-guide.md#verify-ex2).

## More details

- [Feature guide, optional runtime lab, troubleshooting and API reference](docs/ex2-guide.md)
- [Security rules and analysis limitations](docs/security-analysis.md)
- [EX2 demonstration and submission checklist](docs/ex2-guide.md#ex2-demonstration-and-submission)

EX2 provides browser CRUD, persistence, validation/error recovery and automated flows. The independent Pydantic AI service and full Compose deployment are EX3 work. Codex assisted implementation and verification; fix suggestions currently use deterministic rules and never apply changes automatically.
