# Setup, daily use and verification

[Project README](../README.md) · [EX1](ex1.md) · [EX2](ex2.md) · [EX3](ex3.md)

Run commands from the repository root unless a different directory is stated. You can use Docker for the application stack or run the services manually. Neither workflow runs the Python projects uploaded for analysis.

## Docker

Install Docker Engine/Desktop with Compose v2 or later and use Linux containers. No host Node.js, Python or uv installation is needed for normal Docker operation. On Windows, follow the [official Docker Desktop installation guide](https://docs.docker.com/desktop/setup/install/windows-install/) and restart your terminal's host application after installation so Docker and its credential helper are on PATH.

### Configure once

On Windows, prepare `.env` with the existing helper:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-ai.ps1
```

On Linux/macOS, copy the template if `.env` does not already exist:

```sh
test -f .env || cp .env.example .env
openssl rand -hex 32
```

Paste the generated value into `AI_SERVICE_TOKEN` in `.env`. This is the shared internal backend/AI-service secret, not a Gemini API key. It must contain at least 32 characters. Keep an existing configured token rather than replacing it unnecessarily. The Windows helper generates a token when it is missing, blank or too short, while preserving a valid existing token and the provider key.

For optional Gemini reviews, add `GEMINI_API_KEY` from [Google AI Studio](https://aistudio.google.com/api-keys). The default provider/model are recorded in `.env.example`. Without a key, static scans and company features work; generating AI reviews remains unavailable. [Provider configuration, consent, quotas and data use](ai-review.md).

### Start, stop and update

```sh
docker compose up --build -d
docker compose ps
docker compose logs -f
```

Open [http://127.0.0.1:5173](http://127.0.0.1:5173). The frontend container serves the built app through Nginx and proxies `/api` to the backend. Backend and AI ports are internal to the Compose network; they are not published on host ports 8000/8001. The API specification is available through the frontend proxy at `/api/openapi.json`.

```sh
docker compose down
docker compose up -d
```

`down` stops the stack while retaining the `guardian-data` database volume. `down -v` removes the volumes and their data. After pulling code updates, run `docker compose up --build -d` to rebuild changed images. Follow one service with `docker compose logs -f backend` or `docker compose logs -f ai-service`.

The local `backend/data/api_guardian.db` is not mounted into Compose. Create accounts in the Docker deployment; locally seeded demo users/companies do not automatically appear there. If manual Vite already uses port 5173, set `FRONTEND_PORT=55173` in `.env`, or `$env:FRONTEND_PORT='55173'` in PowerShell before starting Compose, and open port 55173 instead. Keep the same port selection for later Compose commands.

The default three-service Gemini stack was verified on 30 November 2026: all images built, backend/AI health checks passed, the production Nginx frontend worked in a headless browser, and accounts, roles, source, comments, reports and a real Gemini review survived `down` followed by container recreation with the same volume. Backend and AI containers ran as UID 10001; the Google key was absent from the backend. [Recorded Docker results](docker-verification.json). Optional Ollama/GPU Compose profiles were not tested in this run; they are described in [AI reviews](ai-review.md#docker-compose).

### Client addresses and parallel stacks

Nginx replaces client-supplied `X-Forwarded-For` with the actual peer address. Uvicorn trusts forwarding only from the dedicated proxy network (`GUARDIAN_PROXY_SUBNET`, default `172.30.81.0/24`); the AI service uses a separate network. This prevents a shared proxy address from consuming every user's authentication allowance and prevents incoming forwarding headers from bypassing limits. Do not publish the backend directly or broaden trusted forwarding to `*`.

For concurrent Compose projects, choose a different unused private `/24` subnet for each project and keep that value for all its Compose commands. If a subnet conflicts with your network or another stack, change `GUARDIAN_PROXY_SUBNET` before starting. Native development continues to use loopback forwarding trust. Users behind the same NAT may still share the per-IP limit. The real two-client Docker check and recreated-stack persistence results are [recorded separately](coverage-verification-2026-11-30.json).

### Repeat the Docker smoke check

Use a separate Compose project and port so verification does not affect a working deployment. The optional smoke harness needs the installed native backend Python environment; normal Docker application use does not.

PowerShell, from the repository root:

```powershell
$env:FRONTEND_PORT='55173'
$env:GUARDIAN_PROXY_SUBNET='172.30.82.0/24'
docker compose --project-name guardian-docker-check up --build -d --wait
.\backend\.venv\Scripts\python.exe scripts/docker-smoke.py create --ai
docker compose --project-name guardian-docker-check down
docker compose --project-name guardian-docker-check up -d --wait
.\backend\.venv\Scripts\python.exe scripts/docker-smoke.py verify
docker compose --project-name guardian-docker-check down
```

`create` registers three disposable accounts, invites members, sets roles, uploads only synthetic fixture code, saves a discussion/report and, with `--ai`, generates one real provider review. `verify` checks those records and permissions after restart. Omit `--ai` to test static functionality without provider credentials. State and generated test credentials are saved only in ignored `.ex2-cache/docker-smoke-state.json`; a second `create` refuses to overwrite an existing state file. Use `verify` for an existing run, or a new `--state` file for a new run. The isolated `guardian-docker-check_guardian-data` volume is retained when stopping the test stack.

## Manual development

Install Python **3.12–3.14**, [uv](https://docs.astral.sh/uv/getting-started/installation/), and Node.js **22.12+** with npm. The root `.env`, virtual environments, database, `node_modules` and generated outputs are excluded from Git.

### First installation

PowerShell, starting at the repository root:

```powershell
cd backend
uv sync --locked
cd ../ai-service
uv sync --locked
cd ../frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd ci
cd ..
powershell -ExecutionPolicy Bypass -File .\scripts\setup-ai.ps1
```

On Linux/macOS, run `uv sync --locked` in each Python service and `npm ci` in `frontend/`. Configure `.env` as described in [Docker configuration](#configure-once); the same file works for native services. In native mode, use `AI_SERVICE_URL=http://127.0.0.1:8001`. Do not set it to the Compose hostname `ai-service` on the host.

### Daily startup

Use separate terminals. PowerShell, from the root:

```powershell
# Terminal 1
powershell -ExecutionPolicy Bypass -File .\scripts\start-local.ps1 -Service backend
```

```powershell
# Terminal 2 — needed for AI reviews
powershell -ExecutionPolicy Bypass -File .\scripts\start-local.ps1 -Service ai
```

```powershell
# Terminal 3
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd run dev
```

The scripts load settings from root `.env`. Only the AI service receives the Google key. The standard backend command from `backend/` also loads its limited AI settings automatically:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

On Linux/macOS, the equivalent commands are:

```sh
# Terminal 1, backend/
uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```sh
# Terminal 2, ai-service/; load .env into this terminal first
set -a
. ../.env
set +a
uv run --locked uvicorn service.main:app --host 127.0.0.1 --port 8001
```

```sh
# Terminal 3, frontend/
npm run dev
```

Only source your own trusted `.env` file; shell sourcing executes its contents. Use simple `NAME=value` assignments. The backend reads only its allowed AI settings directly from the root file and does not need the Google key exported into its terminal.

| Service | Native URL |
| --- | --- |
| Frontend | [http://127.0.0.1:5173](http://127.0.0.1:5173) |
| Backend docs | [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs) |
| Backend health | [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health) |
| AI process health | [http://127.0.0.1:8001/health](http://127.0.0.1:8001/health) |

Stop services with Ctrl+C in their terminals. Skip dependency installation on later runs unless dependencies changed. Restart the backend after backend code changes; Vite reloads frontend edits. Restart both Python services after changing the AI provider/model or token. SQLite data remains at `backend/data/api_guardian.db`; startup migrates existing personal projects and reports without converting them into company projects.

## First use

1. Open the app and choose **Get started → Create account**. New checkouts and Docker deployments have no seeded accounts.
2. Create a personal project, or create a company in **Settings → Company association** first and select it when creating the project.
3. Open analysis and upload a ZIP or import a public GitHub repository. No base URL is needed for source analysis.
4. Open a finding to inspect its original file/line evidence, save review status or add a discussion comment.
5. For AI review, start the AI service, check its connection, preview the excerpts and explicitly allow their submission before generating a review.

`frontend/tests/fixtures/security-review.zip` is a synthetic example for static scans. Do not run its code. Public GitHub import, OSV queries and Gemini reviews require internet access. Company invitations target existing usernames and require acceptance. [Team workflow](company-workspaces.md).

The original developer database may contain `guardian_demo` and a seeded demo company. These are local data, not accounts installed by cloning the repository. Additional locally generated team credentials are kept in ignored `.ex2-cache/company-demo-credentials.json` when that seed has been run.

## Tests

From `backend/` and then from `ai-service/`, run:

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

From `frontend/` in PowerShell:

```powershell
npm.cmd run build
npx.cmd playwright install chromium
npm.cmd test
```

Use `npm`/`npx` on Linux/macOS. On Windows with Edge installed, instead of downloading Chromium, set `$env:PLAYWRIGHT_CHANNEL='msedge'` before `npm.cmd test`. Browser tests start isolated servers on **5174, 8010, 8012 and 8013**, use temporary databases and require the installed `backend/.venv`.

The scanner additionally has a [labelled offline evaluation](security-analysis.md#expanded-coverage-and-reproducible-scanner-evidence), with a separately recorded pinned public-repository check. The suite substitutes external GitHub/OSV/Gemini responses where documented; browser success is not a live cloud-provider evaluation. [Recorded AI evaluations](ai-review.md#verification) describe the separate synthetic Gemini/Ollama runs. Tests do not require starting your development servers.

### Recorded company and regression review — 30 November 2026

The local full-suite run passed **225 backend tests**, **13 AI-service tests** and **33 browser tests**, plus strict TypeScript checking, the Vite production build and Python Ruff checks. The browser suite uses the real frontend/backend with temporary SQLite databases and isolated test ports. It does not modify the developer's demo company or accounts.

[Backend company tests](../backend/tests/test_companies.py) cover case-normalized username uniqueness (including simultaneous registration), expired/revoked/declined invitations, duplicate acceptance, competing ownership transfers, role escalation attempts, forged input fields, personal/company and cross-company report isolation, stale write links after removal, comment authorship/moderation and removal during an in-flight AI review. Existing tests also cover database migrations and source-version preservation.

[Adversarial browser tests](../frontend/tests/company-adversarial.spec.ts) exercise lost company-creation confirmation, unknown usernames, revoked invitations left open in another browser, live admin demotion, delayed workspace responses, account switching, escaped comment text, edits and moderation. [Team integration tests](../frontend/tests/companies.spec.ts) exercise the normal invite/accept/shared-project workflow and mobile company management.

This review found and fixed two defects: out-of-range company IDs could produce a SQLite overflow instead of `422`; and an uncertain company-creation response allowed accidental resubmission. Company mutations now block resubmission after an uncertain outcome until **Refresh company access** reconciles the saved state.

Docker was initially unavailable during the native review. A subsequent run on the same date installed Docker Desktop and verified the default Compose builds, startup, production frontend, a real Gemini review and persisted data across container recreation, as recorded above. Optional Ollama/GPU profiles, public production deployment, load behavior and general scanner/model accuracy remain outside that check. These are dated local results, not an official course grade or a CI run.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `node` or `npm` is not recognized | Install Node.js, restart the terminal's host application and check `node --version`. On Windows, use the PATH line above and `npm.cmd`. |
| `uv` is not recognized | Install uv and restart the terminal. After dependencies are installed, the direct `.venv` Python command above can start the backend. |
| Port 8000/8001/5173 is occupied | Stop the existing instance in its terminal before starting another. One process per service is enough. |
| Docker is installed but `docker` or `docker-credential-desktop` is not found | Restart the terminal's host app. For a per-user Docker Desktop installation, the current PowerShell can use `$env:Path = "$env:LOCALAPPDATA\Programs\DockerDesktop\resources\bin;$env:Path"`. |
| AI is not ready | Start the independent AI service, check its logs and `.env` key/token, then choose **Check AI connection**. `/health` only checks the process; it does not guarantee provider readiness or quota. |
| Gemini quota error | Check the provider quota and retry later. The app does not enable billing or automatically change providers. |
| Projects/users differ between Docker and manual runs | The workflows use separate databases. Register or import data in the deployment you are using. |
| A new invitation is missing | In Settings, choose **Refresh company access**. Invitations go only to the exact registered username. |
