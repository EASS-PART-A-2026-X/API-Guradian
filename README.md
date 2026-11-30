# API Guardian

API Guardian helps developers inspect Python API projects for potential security weaknesses. Upload a ZIP or import a public GitHub repository, discover entry points, follow code evidence and review suggestions. Supported frameworks: **FastAPI, Flask and Django/DRF**.

<<<<<<< HEAD
**Stack:** React + Vite + TypeScript, FastAPI + Pydantic, SQLModel + SQLite, independent Pydantic AI service + Gemini (optional local Ollama).

```text
Browser (:5173) -> Frontend /api proxy -> Backend (:8000) -> SQLite
                                             -> AI service (:8001) -> Gemini
=======
**Stack:** React + Vite + TypeScript, FastAPI + Pydantic, SQLModel + SQLite.

```text
Browser (:5173) -> Vite /api proxy -> FastAPI (:8000) -> SQLite
>>>>>>> ddedab16e8115865442cf650b98d774622edac44
```

Only the backend accesses the database. Uploaded code is analyzed without executing it. Static findings are potential weaknesses; optional local-lab checks demonstrate specific access-control behavior.

## EX1 — Backend foundation

Project CRUD API, Pydantic validation, persistent SQLite storage, automated backend tests and a non-root Docker image. EX2 extends this backend with authentication, ownership and analysis routes.

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/health` | Health check |
| POST, GET | `/projects` | Create/list projects |
| GET, PUT, DELETE | `/projects/{id}` | Read/update/delete a project |

Current project routes require sign-in. Invalid input returns `422`; missing or another user's projects return `404`. [Complete API reference](docs/ex2-guide.md#api).

**Run locally** — Python **3.12–3.14** and [uv](https://docs.astral.sh/uv/getting-started/installation/) required. From the repository root:

```powershell
cd backend
uv sync --locked
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

[API docs](http://127.0.0.1:8000/docs) · [Health](http://127.0.0.1:8000/health). SQLite is created at `backend/data/api_guardian.db`; data and `.env` are excluded from Git. On later starts, skip dependency installation unless dependencies changed.

**Backend tests** — from `backend/`:

```sh
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

**Docker alternative** — start Docker with Linux containers, free port 8000 and run from the repository root:

```sh
docker build -t api-guardian-backend:ex2 ./backend
docker volume create api-guardian-ex2-data
docker run -d --name api-guardian-backend-ex2 -p 127.0.0.1:8000:8000 -v api-guardian-ex2-data:/app/data api-guardian-backend:ex2
```

The current EX2 image includes the evolved EX1 backend. Docker data lives in the named volume, separately from local data. Keep that volume when replacing the container. Stop/start with `docker stop api-guardian-backend-ex2` / `docker start api-guardian-backend-ex2`.

Docker execution was **not verified in the editing environment**. [Docker logs, rebuild and persistence instructions](docs/ex2-guide.md#run-ex2-with-the-backend-in-docker).

## EX2 — Browser application and security analysis

- Private user accounts and browser CRUD with validation, loading/error states and recovery.
- ZIP/GitHub source import, discovered entry points, security dashboard and highlighted file/line evidence.
- Input -> helper -> operation traces, reviewable fix suggestions and optional OSV dependency checks.
- Automated browser flows, responsive layout and persistent header/sidebar navigation.
<<<<<<< HEAD
- Workspace overview, cross-project findings and entry points, dependency review, scan comparisons, saved downloadable reports and account preferences.
=======
>>>>>>> ddedab16e8115865442cf650b98d774622edac44

**Run the frontend** — Node.js **22.12+** and npm required. Keep the backend running and open a second PowerShell terminal in the repository root:

```powershell
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd ci
npm.cmd run dev
```

<<<<<<< HEAD
Open **[API Guardian](http://127.0.0.1:5173)** for the public landing page. Choose **Get started** to open the [sign-in/workspace](http://127.0.0.1:5173/app). On later starts, skip `npm.cmd ci` unless dependencies changed. Stop either server with **Ctrl+C**. On macOS/Linux, use `npm` and start the backend through `uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000` from `backend/`.

From sign-in, choose **Create account**, create a project, then open its analysis and upload a ZIP or select GitHub import. Existing project hash links remain supported. Try `frontend/tests/fixtures/security-review.zip` for a static example; never execute that fixture. GitHub imports and OSV lookups need internet access. Rule-based guidance and optional AI reviews never change files automatically.

## AI reviews — Gemini free tier

An independent **Pydantic AI** service uses **Gemini 3.5 Flash-Lite**, currently eligible for Google's free API tier, to explain findings and suggest remediation steps with file/line evidence. Open a finding → **Open AI review** → preview/allow the excerpts → **Generate AI review**. The preview identifies Google as the recipient; free-tier submissions may be used to improve Google's products. [Pricing and data use](https://ai.google.dev/gemini-api/docs/pricing#gemini-3.5-flash-lite).

Run once from the root: `powershell -ExecutionPolicy Bypass -File scripts/setup-ai.ps1`. Create a key in [Google AI Studio](https://aistudio.google.com/api-keys) and set `GEMINI_API_KEY` in the ignored root `.env`. Use a free-tier project and keep paid billing disabled; quotas and billing are controlled by Google. Install AI-service dependencies with `cd ai-service; uv sync --locked`.

From the root, use separate terminals for `powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1 -Service ai` and `powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1 -Service backend`, plus the frontend command above. The scripts load `.env`; the Google key is loaded only into the AI-service process. Restart both services after changing the selected provider/model.

**Docker Compose:** after configuring `.env`, run `docker compose up --build -d` for the three application services, then open port 5173. Data survives `docker compose down`; avoid `down -v` when keeping it. Ollama remains an explicit optional provider. Docker execution remains unverified here. [AI setup, provider options, tests and limitations](docs/ai-review.md).

**Existing local demo:** `guardian_demo` / `z5WvbQm-Ln4FnB-8m5KN7WRH`. This account exists only in the original local database; new clones and Docker require registration.

**Frontend verification** — from `frontend/` after dependency installation:

=======
Open **[API Guardian](http://127.0.0.1:5173)**. On later starts, skip `npm.cmd ci` unless dependencies changed. Stop either server with **Ctrl+C**. On macOS/Linux, use `npm` and start the backend through `uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000` from `backend/`.

Choose **Create account**, create a project, then open its analysis and upload a ZIP or select GitHub import. Try `frontend/tests/fixtures/security-review.zip` for a static example; never execute that fixture. GitHub imports and OSV lookups need internet access. Suggestions use deterministic rules and never change files automatically.

**Existing local demo:** `guardian_demo` / `z5WvbQm-Ln4FnB-8m5KN7WRH`. This account exists only in the original local database; new clones and Docker require registration.

**Frontend verification** — from `frontend/` after dependency installation:

>>>>>>> ddedab16e8115865442cf650b98d774622edac44
```powershell
npm.cmd run build
npx.cmd playwright install chromium
npm.cmd test
```

Tests start isolated servers on **5174, 8010, 8012 and 8013**; free these ports and create `backend/.venv` first. For installed Edge, skip the Chromium download and set `$env:PLAYWRIGHT_CHANNEL='msedge'` before testing. Backend/browser checks and the production build passed locally; GitHub/OSV upstream responses are substituted in automated tests.

The Docker workflow runs the backend in its container and the frontend on the host. The independent Pydantic AI service and full three-service Compose setup remain **EX3** work.

## Open source used

Yes: API Guardian uses open-source components. These are dependencies/tools, rather than evidence of upstream contributions.

| Components | Use |
| --- | --- |
| [FastAPI](https://github.com/fastapi/fastapi), [Pydantic](https://github.com/pydantic/pydantic), [Uvicorn](https://github.com/Kludex/uvicorn) | HTTP API, validation and server |
| [SQLModel](https://github.com/fastapi/sqlmodel), [SQLAlchemy](https://github.com/sqlalchemy/sqlalchemy), [SQLite](https://www.sqlite.org/) | Models and persistence |
| [React](https://github.com/react/react), [Vite](https://github.com/vitejs/vite), [TypeScript](https://github.com/microsoft/TypeScript) | Browser interface and build |
| [HTTPX2](https://github.com/pydantic/httpx2), [AnyIO](https://github.com/agronholm/anyio), [PyYAML](https://github.com/yaml/pyyaml) | HTTP clients, async deadlines and YAML parsing |
| [pytest](https://github.com/pytest-dev/pytest), [Playwright](https://github.com/microsoft/playwright), [Ruff](https://github.com/astral-sh/ruff), [uv](https://github.com/astral-sh/uv) | Tests, linting and Python environment tooling |
| [OSV](https://github.com/google/osv.dev) | External open-source vulnerability advisory service |

**Upstream contributions:** no PR links or merge evidence are currently documented in this repository. Using these components does not establish the course's contribution requirement. [Component licenses and contribution status](docs/open-source.md).

## Documentation and AI use

[Detailed setup and troubleshooting](docs/ex2-guide.md) · [Security rules and limitations](docs/security-analysis.md) · [EX2 demo/submission checklist](docs/ex2-guide.md#ex2-demonstration-and-submission).

Codex assisted implementation, tests and documentation. The student is responsible for understanding and verifying submitted work. Fix guidance is illustrative, not an automatically applied or tested project patch.
