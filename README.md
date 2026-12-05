# API Guardian

**Understand your API's security, from entry point to source code.**

API Guardian reviews Python API projects for potential security weaknesses. Import a public GitHub repository or upload a ZIP, explore discovered endpoints, inspect the flagged code and use AI to understand findings and possible next steps. Work privately or review projects with your company.

## What it does

- Discovers entry points in **FastAPI, Flask, Django/DRF and supported Connexion** projects.
- Flags authentication, authorization and unsafe-code patterns with original **file paths, line numbers and input-to-operation traces**.
- Provides dedicated finding pages, human review status and optional **Gemini AI explanations** with source references.
- Checks declared dependency versions against **OSV**, compares scan history and exports saved reports.
- Supports personal projects and private companies with **username invitations, owner/admin/member roles and finding discussions**.

Uploaded projects are parsed without running their code or installing their dependencies. Static findings identify potential weaknesses; they do not prove exploitability or certify an application as secure. See [analysis coverage](docs/security-analysis.md).

## How it works

```text
Browser → React / Vite / TypeScript frontend
                     ↓ /api
              FastAPI backend → SQLite
                     ↓ HTTP
          Independent Pydantic AI service → Gemini or local Ollama
```

The backend controls access, analyzes source and owns all persistence. The AI service receives limited source excerpts only after the user previews and allows them. Comments, deterministic findings and AI reviews remain separate; suggestions never edit the uploaded project.

## Installation and running

Clone the repository, then choose **Docker** or **manual development**:

```sh
git clone https://github.com/EASS-PART-A-2026-X/API-Guradian.git
cd API-Guradian
```

### Docker

Install Docker with Compose and start Docker Desktop using Linux containers. From the repository root in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup-ai.ps1
```

This prepares the ignored root `.env`. For AI reviews, set `GEMINI_API_KEY` there using a key from [Google AI Studio](https://aistudio.google.com/api-keys). Static analysis works without a Gemini key. If you already have `.env`, keep its existing internal service token and key.

```sh
docker compose up --build -d
docker compose logs -f
```

Open **[API Guardian](http://127.0.0.1:5173)**. Stop with `docker compose down`; the database remains in the named volume. Avoid `down -v` when keeping your data. Docker has a separate database from manual development. Only the frontend is published to the host by this Compose configuration.

[Linux/macOS configuration, persistence and troubleshooting](docs/setup.md#docker). The default Gemini Compose stack was verified on 30 November 2026, including image builds, production browser use and persistence after container recreation.

### Manual development

Requires **Python 3.12–3.14**, **uv**, and **Node.js 22.12+ with npm**. Restart your terminal after installing Node.js. From the repository root in PowerShell, install dependencies once:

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

Set `GEMINI_API_KEY` in `.env` if you want AI reviews. Then open separate terminals:

**Backend — from the repository root:**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start-local.ps1 -Service backend
```

**Backend — from the `backend` folder with its virtual environment activated:**

```powershell
python -m uvicorn app.main:app --reload --port 8000
```

**AI service — from the repository root:**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\start-local.ps1 -Service ai
```

**Frontend — from the repository root:**

```powershell
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd run dev
```

Open **[the app](http://127.0.0.1:5173)** → **Get started** → **Create account**. Create a project, choose Personal or a company workspace, and import source. The sample ZIP at `frontend/tests/fixtures/security-review.zip` demonstrates static findings. Stop servers with **Ctrl+C**; start only one instance of each. Native [API docs](http://127.0.0.1:8000/docs) run on port 8000.

[Daily startup, Linux/macOS commands, tests and troubleshooting](docs/setup.md) · [AI providers and data use](docs/ai-review.md).

## Course checkpoints

| Checkpoint | Scope | Documentation |
| --- | --- | --- |
| **EX1** | REST API, validation, SQLite persistence, backend tests and Docker image | [Backend foundation](docs/ex1.md) |
| **EX2** | Browser integration, project CRUD, validation/recovery and automated user flows | [Frontend and backend](docs/ex2.md) |
| **EX3** | Independent AI service, three-service architecture and persistent AI reviews | [AI and service integration](docs/ex3.md) |

The current code combines these milestones and subsequent product additions. No checkpoint tags are recorded in this checkout; these links describe the implementation, not preserved submission versions. Course acceptance and release evidence are tracked separately from passing tests.

## More documentation

[Setup](docs/setup.md) · [Company workspaces](docs/company-workspaces.md) · [Security rules](docs/security-analysis.md) · [AI reviews](docs/ai-review.md) · [API reference](docs/api.md) · [Open-source components](docs/open-source.md).

API Guardian uses open-source libraries including React, FastAPI, SQLModel and Pydantic AI. Dependency use is documented separately from upstream contribution evidence. Codex assisted implementation, tests and documentation.
