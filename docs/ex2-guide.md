# API Guardian — detailed EX2 guide

[Back to the quick-start README](../README.md)

API Guardian inspects uploaded Python projects for API entry points and security weaknesses. Users sign in, import a source ZIP or public GitHub repository, prioritize findings, follow source traces, review fix guidance, check dependencies and optionally verify access behavior in a controlled lab. The React frontend uses Vite and TypeScript; the FastAPI backend stores private projects and reports in SQLite. Fix guidance uses a deterministic rule catalog; AI-generated project patches and automatic edits remain future work.

## EX2 browser application

The root URL (`/`) is the public Sentinel landing page. **Get started** opens `/app`, where sign-in, registration and the project workspace run. Signed-in users still see the landing page at `/`; entering `/app` restores their session. Old `/#projects/{id}` links are redirected locally to `/app#projects/{id}`. The landing walkthrough and FAQ are presentation interactions. Its AI section describes the implemented AI review service, now using Gemini by default with optional Ollama; see the [AI setup guide](ai-review.md).

EX2 extends the EX1 persistent FastAPI backend with a React + Vite + TypeScript browser application. The required create/read/update/delete flows, validation, error recovery, automated browser flows and reproducible instructions are implemented. Accounts, source analysis, the security dashboard, traces, review suggestions and dependency checks are additional product features. The repository now also contains the EX3-direction independent Pydantic AI service and three-application-service Compose configuration. Native AI execution is verified separately; Compose runtime/build verification and final course submission evidence remain outstanding. The local verification lab is a test fixture, not the AI service.

Quick navigation: [fresh setup](#first-time-setup-or-dependency-updates) · [daily startup](#start-the-existing-project-in-powershell) · [Docker backend + browser UI](#run-ex2-with-the-backend-in-docker) · [tests](#verify-ex2) · [grader walkthrough](#ex2-demonstration-and-submission) · [troubleshooting](#troubleshooting).

### Workspace navigation

The signed-in sidebar includes Overview, Projects, Findings, Entry points, Dependencies, Scan history, Reports and Settings. Each view is restricted to the current account. Restart the backend after updating code so startup creates the new workspace tables; existing projects and source reports are preserved.

- **Overview / Projects:** real counts, review priorities, recent analysis activity and source summaries.
- **Findings:** filter by project, severity, category and review status. Open a finding for its explanation, file path, highlighted source and saved review note. Level-one authentication signals are distinguished from code findings. Reviews are tied to the source hash and finding ID; a new source version starts with open reviews. “Reviewed” and “dismissed” record human triage, not proof of a fix.
- **Entry points / Dependencies:** cross-project inventories link to route evidence or the existing explicit OSV lookup action. Unresolved versions and unscanned packages remain visible.
- **Scan history:** new imports and successful dependency lookups are saved as compact snapshots without historical source files. Existing reports appear as an honest baseline; earlier runs cannot be reconstructed. Comparisons match method/path plus finding categories, files and linked routes, so they are approximate. “No longer detected” does not mean verified fixed. Source links open the current project.
- **Reports:** save a point-in-time project or workspace review, then download Markdown or JSON. Reports include source hashes, findings, review notes, entry points and dependency results. Explicitly saved reports survive later imports and project deletion until deleted from Reports. Deleting a project removes its analysis history and triage records.
- **Settings:** save a display name, initial workspace page and default Findings severity filter. These preferences do not disable analysis checks.

Workspace APIs: `GET /workspace`, `GET/PUT /workspace/preferences`, `PUT /workspace/projects/{id}/findings/{finding_id}`, `GET /workspace/history`, `GET/POST /workspace/reports`, and `GET/DELETE /workspace/reports/{id}`. Writes require the existing verification header and authenticated cookie. Automated tests use isolated databases; the browser test server assigns a separate synthetic client identity per test for rate-limit isolation, which production does not trust.

### Prerequisites and repository layout

- Local development: Python **3.12–3.14**, [uv](https://docs.astral.sh/uv/getting-started/installation/), Node.js **22.12+** and npm, plus Git to clone the repository. npm is included with Node.js.
- Docker workflow: a running Docker Engine / Docker Desktop using **Linux containers**, plus Node.js and npm on the host for the frontend. This workflow does not require host Python or uv for normal application use. Backend and browser tests still need the local Python environment.
- Use separate terminal windows for the backend and frontend. Run commands from the directory stated above each block. Ports **8000** and **5173** must be free.
- No paid account, GitHub token or AI API key is required. ZIP analysis is local; public GitHub import and OSV lookup need backend internet access.

```text
backend/                FastAPI application, uv lockfile, Dockerfile and tests
backend/examples/       Trusted optional verification-lab upload fixture
frontend/               React/Vite/TypeScript app, npm lockfile and Playwright tests
frontend/tests/fixtures/ Synthetic source ZIPs for repeatable demonstrations
docs/security-analysis.md  Rule catalog, coverage and interpretation boundaries
```

For a new checkout, after the EX2 changes have been committed and pushed:

```sh
git clone https://github.com/EASS-PART-A-2026-X/API-Guradian.git
cd API-Guradian
```

The **repository root** means this directory containing both `backend/` and `frontend/`. Virtual environments, `node_modules`, `.env`, SQLite files, caches and generated test/build output are excluded from Git and must be recreated locally.

### Start the existing project in PowerShell

Open two terminals in the repository root and keep both running. With dependencies already installed, use these commands each time you start working.

Backend terminal:

```powershell
cd backend
.\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Frontend terminal:

```powershell
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd run dev
```

Node.js is installed at `C:\Program Files\nodejs` on this computer. The PATH line makes it available immediately in the current terminal, including terminals opened inside an app that was running before Node was installed. It does not change the system PATH. `npm.cmd` invokes npm's Windows launcher directly. After fully restarting the terminal's host app (for example, VS Code or Codex), `npm run dev` should work without the PATH line.

Open [the frontend](http://127.0.0.1:5173). The [backend API docs](http://127.0.0.1:8000/docs) and [health endpoint](http://127.0.0.1:8000/health) are available separately. Stop a server with `Ctrl+C` in its terminal. Restart the backend after backend code changes; Vite refreshes frontend changes automatically.

The backend command uses the existing virtual environment directly, so it does not require `uv` on your PATH or virtual-environment activation. If `npm` is not recognized but `node` is available, start Vite directly from `frontend/`:

```powershell
node .\node_modules\vite\bin\vite.js --host 127.0.0.1
```

The startup script is also available as an alternative from `frontend/`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\start-dev.ps1
```

The script uses Node from PATH, with the installed Codex runtime as a fallback. `-ExecutionPolicy Bypass` applies only to that PowerShell process. Both direct Vite and script startup require the existing `frontend/node_modules` folder; they do not install dependencies.

### Local demo account

Sign in at [API Guardian](http://127.0.0.1:5173) with:

| Field | Value |
| --- | --- |
| Username | `guardian_demo` |
| Password | `z5WvbQm-Ln4FnB-8m5KN7WRH` |

These credentials were verified against the current local `backend/data/api_guardian.db`, which contains three projects owned by this account. The account is not created automatically in a fresh database or repository clone; use **Create account** there. The local database is excluded from Git.

### First-time setup or dependency updates

Install the prerequisites above, then run these commands from the repository root in separate terminals. The lockfiles are included; use `uv sync --locked` and `npm ci` to install the recorded dependency versions. A fresh checkout starts with an empty database and requires **Create account**.

Backend terminal

```sh
cd backend
uv sync --locked
uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000
```

If `uv` is missing from PATH on the current development computer, the repository-local executable is available from the root as `.\.ex1-tools\bin\uv.exe` (or `..\.ex1-tools\bin\uv.exe` while inside `backend/`).

That fallback is an ignored tool on this development computer and is not included in a clone. Install uv using the linked official instructions on another machine. If Python is already installed on Windows, another option is `py -m pip install uv`, then invoke it as `py -m uv sync --locked` from `backend/`. Once installed, the existing-project backend command above starts the virtual environment directly.

Frontend terminal

```sh
cd frontend
npm ci
npm run dev
```

On Windows PowerShell, use `npm.cmd ci` and `npm.cmd run dev`. If Node is installed under `C:\Program Files\nodejs` but the terminal cannot find it, first run `$env:Path = "C:\Program Files\nodejs;$env:Path"`. Restarting the terminal's host application also refreshes PATH. On macOS/Linux, use the `npm` commands above; the backend command works unchanged through uv.

Open [API Guardian](http://127.0.0.1:5173). The React interface sends HTTP requests to `/api/projects` on the frontend origin. Vite forwards these to the FastAPI server at `http://127.0.0.1:8000/projects`. Only the backend accesses SQLite. To use another backend address, copy `frontend/.env.example` to `frontend/.env`, set `BACKEND_URL`, and restart Vite. This setting belongs to the frontend server and is separate from the backend's `DATABASE_URL`.

Choose **Create account** to register a username and password, or **Sign in** for an existing account. Usernames use 3–40 letters, numbers, or underscores and are case-insensitive. Passwords use 12–128 characters. Each account sees only its own projects, including its own project counts and search results. The backend checks ownership for every read, update, and delete by ID. Use **Sign out** to revoke the current session.

Use **New project** to create a project with a name and optional description. Search, edit, and delete remain available. A base URL is optional in the backend for compatibility with earlier API clients and is absent from the source-analysis interface.

### Analyze uploaded source

1. Choose **Open analysis** on a project card.
2. Choose **Upload ZIP** and select a FastAPI, Flask, or Django/DRF source archive, or choose **Import from GitHub** and enter a public repository URL (or `owner/repository`). For GitHub, optionally enter a branch, tag, or commit; leaving it blank uses the default branch. Choose **Analyze source** or **Import and analyze**.
3. Select an entry point to open its investigation: a finding explanation, highlighted Python code, a breakdown of the checks, and an authentication trace. Each code excerpt and evidence link shows the full path within the uploaded project and the original line number. Select evidence to open that file at the highlighted line, including dependencies in other files. Expand the code context or search and filter entry points as needed.

GitHub import supports public repositories without a GitHub account connection or token. Private source can still be uploaded as a ZIP. The backend resolves the selected revision to a full commit SHA, downloads that commit's source archive, and uses the same analysis, private source storage, and ownership checks as ZIP uploads. The report displays the repository, requested revision, and a link to the exact commit. Replacing a GitHub report with a ZIP clears the GitHub attribution. This is an on-demand import; it does not watch the repository or push changes.

Only GitHub API and codeload hosts are contacted, with no forwarded user credentials, environment proxies, or redirects. Downloads have a 30-second total network deadline and a 10 MB archive limit, followed by the existing archive and analysis limits below. An unavailable repository or revision, GitHub rate limit, timeout, invalid archive, or analysis error preserves the last successful report and its source. Moved repositories need their current URL. GitHub API rate limits may apply to the backend's public IP; ZIP upload remains available.

The Python AST reader never imports or executes uploaded code, installs dependencies, or contacts the uploaded project's deployment. It resolves supported decorator routes, static router and blueprint prefixes, local module imports, FastAPI dependency chains and annotated dependencies, recognized FastAPI security tools, and Flask-Login / Flask-JWT-Extended decorators. Middleware, request hooks, unresolved dependencies, and custom guards require manual review.

Django / Django REST Framework analysis follows static `ROOT_URLCONF`, `urlpatterns`, `path()`, `re_path()`, and `include()` references. It resolves local function views, `@api_view` methods, class-based HTTP handlers, supported generic views, ViewSet `.as_view()` action mappings, and standard SimpleRouter/DefaultRouter list/detail routes. It tracks source locations across included URL files and inherited view implementations. `ANY` means a plain Django function has no recognized method restriction; `UNKNOWN` means methods could not be resolved. Regex routes are labeled as patterns rather than resolved request URLs.

Access-policy evidence includes Django login decorators, local class inheritance, DRF permission/authentication attributes and decorators, `as_view()` overrides, and static `REST_FRAMEWORK` defaults. `AllowAny` and empty permission lists override global defaults. `IsAuthenticatedOrReadOnly` is evaluated per HTTP method. A configured JWT/authentication class alone is not reported as requiring login. Custom policies, dynamic access overrides, inline user checks, and incorrectly ordered DRF decorators require manual review. This does not verify object ownership, role enforcement, or runtime authentication.

Detected frameworks are shown in the report. When no routes resolve, the UI explains that routing may be dynamic, external, or unsupported and opens the coverage notices. Third-party URL collections, externally defined views, custom router actions, regex includes, and runtime settings may be incomplete. Re-import or re-upload older Django reports to run the new analysis. The `django-project.zip` and `django-dynamic.zip` browser fixtures demonstrate supported routes and explicit unresolved-routing messages.

Results distinguish **No authentication detected**, **Authentication signals found**, and **Manual review needed**. Absence of a supported signal identifies a potential gap; public routes may be intentional. A recognized credential extractor or decorator is evidence to inspect, not proof that authentication or authorization is enforced. Static analysis cannot certify an endpoint as safe. Dynamic route registration, unsupported class-based view patterns, runtime configuration, and external dependencies can leave routes undiscovered; coverage notices explain these limits. Rule-specific review guidance is available for supported code findings; it does not apply fixes.

Uploads allow 10 MB compressed, 25 MB expanded, 3,000 archive entries, 400 Python files of at most 512 KB each, 150,000 AST nodes, and 2,000 discovered operations. Remove virtual environments and vendored dependencies before zipping. The reader rejects unsafe paths and symbolic links and skips dependency directories without extracting the ZIP. The report, uploaded Python source and supported dependency manifests are saved privately for the project owner; the ZIP itself is discarded. Source and report are replaced together on a successful upload and removed when the project is deleted. Source retrieval requires the matching upload SHA-256 to prevent mixing versions. Failed replacements preserve the previous report. Reading, replacing, and deleting reports require project ownership.

`frontend/tests/fixtures/python-project.zip` is a small synthetic FastAPI/Flask example for trying the upload flow and cross-file dependency navigation. It contains the adjacent `app.py` and `auth.py` fixtures and is never executed. Reports created before source retention remain readable; upload the ZIP again to enable their code viewer and investigation breakdown. Explanations are deterministic descriptions of analyzer evidence, not generated fixes or verified vulnerability claims.

Earlier OpenAPI import and bounded local HTTP-check APIs remain available for compatibility. They are separate from source analysis and are no longer the browser's primary workflow. Existing project records and their earlier inventories are preserved. The demo projects need Python source uploads to populate this new analysis view; a saved OpenAPI contract does not count as a source scan.

### Source code findings (levels 2–4)

New scans run bounded code rules in addition to the authentication declaration inventory. The **Code security** overview counts unique authentication-implementation, access-control and unsafe-code findings. Filter entry points by level, then inspect each finding's severity, confidence, assumptions, and input-to-operation evidence. Selecting an evidence link opens the exact file and highlighted original line. Declared authentication remains labeled separately as level 1; it does not override a code finding.

Level 2 includes explicit unsafe JWT settings/algorithm selection, source-literal signing keys, unverified identity claims, suspicious JWT failure fallbacks, and supported unsafe password handling. Level 3 traces direct caller-controlled identifiers into supported ORM lookups, recognizes supported owner filters and dominating denials, reviews object-permission hooks, and flags caller-controlled privilege assignments without a resolved staff guard. Public endpoints, custom guards and dynamic policies can intentionally differ and require human review. Findings are suspected code weaknesses, not demonstrated bypasses.

Level 4 traces supported request inputs into raw SQL, shell commands, caller-selected executables, eval/exec, unsafe object/YAML deserialization, filesystem paths and outbound HTTP destinations. SQL statement construction is distinguished from bound parameter values; literal executable argument vectors, safe YAML loaders and supported safe-join APIs have separate handling. Custom validation and indirect flows require review. Every finding links input/helper/operation evidence to the uploaded file path and original line.

Re-import or re-upload older scans to include level 4 and the current trace/guidance release (`code_analysis_version: 3`). Reports, evidence and source remain private to the project owner. See the [rule catalog and coverage boundaries](security-analysis.md) and the [five-level roadmap](../PROJECT_CONTEXT.md).

### Dashboard, investigation traces and fix suggestions

Each analyzed project now has a **Security overview** with prioritized unique code findings, affected endpoints, current-source runtime evidence and dependency advisory counts. Priority is ordered by severity, static pattern confidence and linked endpoint count; it is not a probability of exploitation. Select a finding to open its investigation. Runtime cards use at most 20 recent current-source runs and keep demonstrated exposure separate from static suspicions.

Findings include **Input-to-operation traces** with separate input, local helper and flagged-operation steps. Each step opens the original uploaded file at its original line. Multiple supported input paths can appear; these are bounded static data-flow paths, not runtime recordings. **Review fix suggestion** provides rule-specific steps, an illustrative safer code pattern, assumptions, the actual operation location and a validation checklist. Suggestions never modify uploaded source and are not tested project patches. Re-import older projects for this release's traces and guidance (`code_analysis_version: 3`).

### Dependency security

Supported dependency manifests are collected locally during ZIP or GitHub analysis and retained privately with Python source. Choose **Scan dependencies with OSV** to query known advisories. The action sends only bounded package names, ecosystems and exact declared versions to the public [OSV API](https://google.github.io/osv.dev/api/). Source code, manifest contents, registry credentials and dependency URLs are not sent; packages are never installed or imported. This lookup requires backend internet access. Source analysis and suggestions work offline.

Supported inputs are `requirements*.txt` / `requirements*.in`, PEP 621 `pyproject.toml` dependencies (including optional/dependency groups), `uv.lock`, `poetry.lock`, `Pipfile.lock`, exact npm `package.json` declarations and npm lockfile v2/v3 `package-lock.json` / `npm-shrinkwrap.json` package inventories. Supported lockfiles include transitive entries. Version ranges, npm shorthand versions, VCS/local dependencies and custom-registry lock entries remain unresolved rather than guessed. Yarn/pnpm lockfiles and `Pipfile` are retained with unsupported-format notices. Environment markers, platform selection and dependency reachability are not resolved.

The panel shows package inventory, manifest paths/lines where resolvable, OSV advisory IDs and aliases, supplied severity (otherwise **unrated**), and advisory-listed fixed releases. Fix lists can include multiple release branches; review compatibility and all applicable advisories before upgrading. Matches concern declared package versions, not demonstrated endpoint vulnerabilities. Empty results do not certify the project.

Limits: 50 retained manifests, at most 1 MiB each and 5 MiB combined, 500 inventory declarations, 100 exact package versions per lookup, 300 package/advisory associations, details for at most 40 unique advisory IDs, 1 MiB per OSV response and a 20-second total deadline. Additional pages/limits and unavailable details produce partial results. A 25-second project cooldown limits repeated lookups. Failed lookups preserve previous results. Every result is tied to the current source hash and is cleared on a new upload; ownership and source version are rechecked before saving. Re-import older projects to collect manifests.

### Controlled runtime verification (level 5, optional)

ZIP and GitHub scans work without a deployment URL. A selected GET entry point also offers **Level 5 · Controlled runtime verification**. This requires an explicitly authorized isolated read-only lab, disposable owner/other-account bearer credentials, and a synthetic record declared private to the owner. Guardian never runs uploaded code.

To try the trusted included fixture, leave the normal backend and frontend running and start a third PowerShell terminal inside `backend`:

```powershell
.\.venv\Scripts\python.exe -m uvicorn app.verification_lab:app --host 127.0.0.1 --port 8013
```

1. Create a project and upload `backend/examples/verification-lab-source.zip`.
2. Select `GET /vulnerable/records/{record_id}`, expand **Level 5**, and choose **Use included demo lab values**.
3. Confirm the authorization/private-record checkbox and choose **Run controlled verification**. Cross-account exposure is demonstrated with HTTP evidence, control outcomes, source hash and time.
4. Try `/records/{record_id}` to see the same test rejected; `/anonymous/records/{record_id}` and `/broken-token/records/{record_id}` demonstrate the other access gaps. Wait 10 seconds between runs.

The lab contains only a synthetic record and public disposable demo tokens. Tokens and the private marker are cleared from the form after each run and never stored in verification history. No response bodies are saved. Stop the lab with Ctrl+C when finished. After changing trusted lab code, rebuild its ZIP with `.\.venv\Scripts\python.exe examples/build_verification_fixture.py` from `backend`.

Other local labs require an administrator-enabled origin in `VERIFICATION_ALLOWED_ORIGINS`, matching source-hash/read-only attestation, an authenticated identity endpoint and documented JSON response fields. Only literal `127.0.0.1`/`::1` origins are accepted; redirects and environment proxies are disabled. At most eight bounded GETs run, with identity/private-record controls first. Outcomes are **unauthorized canary access demonstrated**, **bypass not reproduced in this test**, or **inconclusive**. This does not verify every static finding or certify an endpoint as safe. SQL, RCE and file exploit payloads are outside this suite. See the [protocol and limits](security-analysis.md#level-5-controlled-runtime-verification).

### Accounts and existing data

Passwords are salted and hashed with scrypt. Random session tokens expire after 24 hours, are stored as hashes in SQLite, and are sent in HttpOnly, SameSite=Strict cookies. Sign-in rotates the current session. Registration and sign-in share a limit of 20 attempts per client IP per 15 minutes. State-changing requests require `X-API-Guardian: 1` to protect against cross-origin form submissions. The frontend supplies this automatically. API clients must retain cookies and send the header as well. In Swagger, set the displayed `x-api-guardian` header to `1` for registration, sign-in, sign-out, and writes.

`COOKIE_SECURE=false` supports the local HTTP workflow. For an HTTPS deployment set `COOKIE_SECURE=true` in the backend environment. These are local username/password accounts. Email delivery and password recovery are future work.

Startup upgrades existing databases automatically. EX1 project records are preserved with an unassigned owner and are hidden from all accounts. To assign **all unassigned legacy records** to a verified existing account, stop the backend and run the following from `backend/`, using the same database configuration as the server. Replace `your_username` with that account's username.

```powershell
.\.venv\Scripts\python.exe -m app.assign_legacy_projects your_username
```

The command leaves already-owned projects with their existing owners. Restart the backend afterwards.

### Verify EX2

From `frontend/`, build the app and install the browser used by the tests once.

`npm run build` runs strict TypeScript checks before building. Run `npm run typecheck` for type checking alone.

```sh
npm run build
npx playwright install chromium
npm test
```

The tests start their own frontend on port 5174, backend on port 8010 with a temporary SQLite database, and synthetic labs on ports 8012 and 8013, using `backend/.venv`. These ports must be free. They exercise optional GitHub import, revision attribution, switching back to ZIP upload, source ZIP upload, authentication evidence, filters, failed replacements, signup, sign-in, sign-out, account separation, session expiration, real backend CRUD, reload persistence, search, server validation, a simulated connection failure and recovery, a committed write with a lost reply, and a mobile viewport. Each test creates its own account. GitHub browser tests use the production import route with a mocked upstream HTTP transport, so they require no network access or GitHub credentials. The failure tests intercept browser requests. They also check that drafts survive errors and uncertain writes cannot be immediately submitted again. Set `BACKEND_PYTHON` to an absolute Python executable path if your backend virtual environment is elsewhere.

OSV browser tests also replace only the upstream HTTP transport with explicitly synthetic advisory data. Source analysis, application routes, ownership checks and persistence run for real. Runtime-verification browser tests launch the trusted synthetic lab. These tests cover the dashboard, cross-file trace navigation, review guidance, dependency results and mobile layout; mocked advisory results are not evidence about real packages. A separate live OSV smoke check used only the public package coordinate Flask 0.12.2.

Stop a manually running demo lab on **8013** before starting Playwright; its test runner starts and stops its own lab. The normal application servers on 8000 and 5173 can remain running. The backend `.venv` must exist even when your ordinary backend runs in Docker.

An installed Chrome or Edge browser can be used instead of downloading Chromium. In PowerShell, run `$env:PLAYWRIGHT_CHANNEL='msedge'` (or `'chrome'`), then `npm test`. In a POSIX shell, run `PLAYWRIGHT_CHANNEL=msedge npm test`.

For a manual check, create a synthetic project, reload the page, edit it and reload again, then cancel and confirm deletion. Stop the backend and choose **Refresh** to see recovery guidance. Restart it and choose **Refresh** again. Upload an invalid ZIP to check the analysis error state and confirm the previous report remains visible. A timeout after a write prompts you to close the form and refresh the list to inspect whether the change reached storage.

`npm run build` produces `frontend/dist`. For a local check of that build, stop the Vite development server first, run `npm run preview` with the backend running, and open the same frontend address. Development and preview both use port 5173. Vite's preview proxy is for local verification. A future production deployment must configure its own `/api` routing.

EX2 follows the [official submission criteria](https://github.com/EASS-PART-A-2026-X/lecture-notes/blob/main/guides/submission-evidence.md#ex2-the-browser-and-backend), due 30 November 2026 at 23:59 Israel time. Submit the same organization repository URL and confirm grader access. The [course guide](https://github.com/EASS-PART-A-2026-X/lecture-notes#three-service-product-requirements) permits React as the browser framework. Frontend CRUD and reliability cover the academic milestone; the additional analysis features have the explicit limits documented above.

### EX2 demonstration and submission

1. Start the backend and frontend with the documented commands, then register a synthetic account on a fresh database.
2. Create a project, refresh the page, edit its name/description, refresh again, and confirm the saved values. Cancel a deletion once, then confirm deletion of a disposable project.
3. Try an empty project name. Confirm an understandable validation error and that correcting it allows submission.
4. Stop the backend and refresh the project list. Confirm recovery guidance, restart the backend, and choose **Refresh**. Draft-preservation and uncertain-write behavior are also covered by Playwright.
5. For the product additions, create a project and upload `frontend/tests/fixtures/security-review.zip`. Inspect the dashboard, select its shell-command finding, follow the helper/sink trace, open the original code, and expand **Review fix suggestion**. This fixture is analyzed statically and must not be launched. An optional real **Scan dependencies with OSV** call uses internet access; advisory data can change.
6. Sign out, register another synthetic account, and confirm that the first account's projects are hidden. Use the separate level-5 instructions only if demonstrating the optional runtime lab.
7. Run the backend checks below and the frontend build/browser tests above. Explain which parts are real and which external responses are substituted.

Before submitting, commit and push the intended source, fixtures, lockfiles, tests and documentation. Confirm `git status`, record `git rev-parse HEAD`, check that the EX2 commit is visible on GitHub, and verify that graders can clone the organization repository. Repeat setup from a fresh checkout to verify that no ignored local file is required. Submit the repository URL through the instructor's channel. Fresh-checkout setup and grader permissions must be checked on the submitted revision; passing local tests do not establish either one.

## Run locally

Install Python 3.12–3.14 and [uv](https://docs.astral.sh/uv/getting-started/installation/). From the repository root:

```sh
cd backend
uv sync --locked
uv run --locked uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Open the [interactive API docs](http://127.0.0.1:8000/docs). The backend creates its SQLite database and schema at startup. The default database path is `backend/data/api_guardian.db`. To change it, copy `.env.example` to `.env` in `backend/`, set `DATABASE_URL` to a SQLite file URL, then launch with `uv run --locked --env-file .env uvicorn app.main:app`. Relative database paths are resolved from the directory where you start Uvicorn.

## API

| Request | Behavior |
| --- | --- |
| `GET /health` | Check that the server responds. |
| `POST /auth/register` | Create an account and start its session. |
| `POST /auth/login` | Sign in and rotate the current session. |
| `GET /auth/me` | Read the signed-in account. |
| `POST /auth/logout` | Revoke the current session and clear its cookie. |
| `POST /projects` | Create a project and return it with status `201`. |
| `GET /projects` | List the signed-in user's projects in ID order. |
| `GET /projects/{id}` | Read one project. |
| `PUT /projects/{id}` | Replace its editable fields. Omit `description` to clear it. |
| `DELETE /projects/{id}` | Delete a project and return an empty `204` response. |
| `GET /projects/{id}/source-analysis` | Read the owner’s saved source report, or `null` before upload. |
| `GET /projects/{id}/source-file?file=PATH&sha256=HASH` | Read one owner-only Python source file or retained dependency manifest from the matching saved upload. A changed upload returns `409`. |
| `POST /projects/{id}/github-import` | Import a public GitHub repository using JSON `repository` and optional `ref`; resolve and record its exact commit before analyzing. |
| `PUT /projects/{id}/source-analysis` | Analyze a raw ZIP request body (`Content-Type: application/zip`) and replace the report. |
| `POST /projects/{id}/dependency-scan` | Check current-source exact package versions against OSV using `source_sha256` and `allow_package_lookup: true`; preserve previous results on failure. |
| `GET /projects/{id}/verifications` | Read owner-only, current-source controlled verification history; optional `endpoint_id` filter. |
| `POST /projects/{id}/verifications` | Run the documented controlled local canary verification after explicit lab/identity controls. |
| `GET /projects/{id}/inventory` | Read the owner's saved inventory, or `null` before import. |
| `PUT /projects/{id}/specification` | Import a contract using a JSON body with `filename` and `content`. |
| `GET /projects/{id}/checks` | Read the latest live result per operation for the current target and contract. |
| `POST /projects/{id}/checks` | Run an authorized local check using `request_id`, `authorized`, `method`, `path`, and parameter `values`. |

Use this synthetic request body to create or replace a project:

```json
{
  "name": "Example API",
  "description": "Synthetic project for the EX1 demo"
}
```

Project routes require a session. Unauthenticated requests return `401`. Invalid input returns `422`. Read, replace, and delete return `404` for missing projects and projects owned by another account. Clients cannot assign ownership through project input. The optional legacy base URL supports HTTP and HTTPS and excludes credentials, queries, and fragments. Omit it or send null for a source-only project.

## Run EX2 with the backend in Docker

The EX2-only Docker workflow below runs the **FastAPI backend in a container** and the **React frontend on the host with npm**. For all three application services plus the free local model, use the new [Compose instructions](ai-review.md#docker-compose). Vite proxies browser `/api` requests to the backend's published host port. Only the backend accesses SQLite.

### Build and start the backend

Start Docker Desktop / Docker Engine with **Linux containers**. Stop a local backend using port 8000 first. From the repository root, in PowerShell or a POSIX shell:

```sh
docker version
docker build -t api-guardian-backend:ex2 ./backend
docker volume create api-guardian-ex2-data
docker run -d --name api-guardian-backend-ex2 -p 127.0.0.1:8000:8000 -v api-guardian-ex2-data:/app/data api-guardian-backend:ex2
docker logs api-guardian-backend-ex2
```

`docker version` must report a running server as well as the client. The image installs locked runtime dependencies, listens on `0.0.0.0:8000` inside the container and runs as non-root user `10001`. The published port is bound to the host's `127.0.0.1`. The named volume stores `/app/data/api_guardian.db`, including accounts, sessions, projects, source/manifests and reports. See [Docker's volume documentation](https://docs.docker.com/engine/storage/volumes/) for its lifecycle.

Open [health](http://127.0.0.1:8000/health); expect `{"status":"ok"}`. [Swagger](http://127.0.0.1:8000/docs) is also available. If this container name already exists, use `docker start api-guardian-backend-ex2` to reuse it, or follow the replacement instructions after a code change.

### Start the frontend on the host

In another terminal, from the repository root:

```powershell
cd frontend
$env:Path = "C:\Program Files\nodejs;$env:Path"
npm.cmd ci
npm.cmd run dev
```

On macOS/Linux, use `npm ci` and `npm run dev` from `frontend/`. Install dependencies again when the lockfile changes or `node_modules` is missing. Open [API Guardian](http://127.0.0.1:5173), choose **Create account** and use the same EX2 flows as with a local backend. Vite's default `BACKEND_URL=http://127.0.0.1:8000` reaches the published Docker port; the frontend process runs on the host.

Local and Docker backends use separate storage: `backend/data/api_guardian.db` on the host versus the named Docker volume. Accounts/projects are not automatically copied, and the local demo account is not seeded into Docker. To intentionally reuse an existing EX1 volume, use its actual name in `-v NAME:/app/data`; startup handles existing schema upgrades.

### Verify persistence and replace the container

Create a synthetic account and project through the browser. Refresh and confirm it appears. From the repository root, replace only the container while keeping the **same volume**:

```sh
docker stop api-guardian-backend-ex2
docker rm api-guardian-backend-ex2
docker run -d --name api-guardian-backend-ex2 -p 127.0.0.1:8000:8000 -v api-guardian-ex2-data:/app/data api-guardian-backend:ex2
```

Wait for health to respond, reload the frontend, sign in if needed, and confirm the saved project and analysis still exist. The volume survives container removal; deleting the volume would delete its data.

After backend source/dependency changes, first rebuild with `docker build -t api-guardian-backend:ex2 ./backend`, then repeat stop/remove/run. Restarting an old container alone does not copy new source into its image. Frontend changes remain on the host and Vite reloads them.

Stop with `docker stop api-guardian-backend-ex2` and Ctrl+C in the frontend terminal. On later starts, run `docker start api-guardian-backend-ex2` and start Vite again. Use `docker ps -a` and `docker logs api-guardian-backend-ex2` for diagnostics.

### Optional lab and Docker verification status

The level-5 demo requires the backend and trusted lab to share the host network namespace. A container's `127.0.0.1` refers to itself, so the host-terminal lab is not reachable through the default loopback-only verification policy. Use the documented **local backend + local lab** workflow for that optional demonstration. Ordinary EX2 CRUD, source scans, GitHub imports and dependency lookups do not need the lab. The backend image does not package the lab's `examples/` ZIP fixture.

These commands were checked against the Dockerfile and documented storage/port settings. Docker was unavailable in the editing environment, so the EX2 image build, container startup and volume-persistence rehearsal are **not verified here**. Run them on Docker Desktop before claiming Docker verification. Passing local tests does not substitute for this check.

## Troubleshooting

| Symptom | Action |
| --- | --- |
| `node` or `npm` is not recognized | Install Node.js, reopen the terminal's host app, or set the Windows PATH shown above. Use `npm.cmd` in PowerShell. |
| PowerShell blocks `npm.ps1` | Use `npm.cmd` instead. |
| `uv` is not recognized | Install uv from its official instructions, or use `py -m uv` after installing its Python package. The ignored `.ex1-tools` fallback exists only on the development computer. |
| `.venv` or frontend dependencies are missing | Run `uv sync --locked` from `backend/` and `npm.cmd ci` (Windows) or `npm ci` from `frontend/`. |
| Frontend cannot reach the API | Check health on 8000, `frontend/.env` / `BACKEND_URL`, and restart Vite after environment changes. With Docker, inspect its logs and port mapping. |
| Port 8000 or 5173 is occupied | Stop the previous instance. Use one backend on 8000; stop Vite dev before starting preview on 5173. |
| Demo credentials fail on a new clone or in Docker | Choose **Create account**. The demo user exists only in the original ignored local database. |
| Docker reports a name conflict | Start the existing container or use the stop/remove/recreate procedure while retaining the named data volume. |
| Docker daemon is unreachable | Start Docker Desktop/Engine, select Linux containers and check `docker version`. |
| Playwright cannot start | Install Chromium or select Edge/Chrome, free ports 5174/8010/8012/8013, and create the local backend `.venv`. |
| GitHub/OSV fails | Preserve the last report, retry later and use ZIP upload for local analysis. External lookups require backend/container internet access. |
| An older report lacks traces, guidance or manifests | Upload/import the project again. |
| Backend `.env` changes have no effect | Plain Uvicorn does not automatically load `.env`. Use the explicit configuration command in [Run locally](#run-locally). Docker uses the environment passed to its container. |

## Tests

From `backend/`:

```sh
uv sync --locked
uv run --locked pytest
uv run --locked ruff check .
uv run --locked ruff format --check .
```

The HTTP tests use isolated SQLite files. They cover authentication and project ownership, CRUD, validation, missing records, persistence across app restarts, ZIP/GitHub source analysis, tracing and fix guidance, controlled verification, dependency inventory, OSV transport failures and source-version races. No uploaded application is executed. External GitHub/OSV HTTP responses are substituted in automated tests; real-service behavior is outside those mocks.

### Recorded verification boundaries

During workspace expansion, all 186 backend tests, Ruff checks, strict TypeScript checking and the Vite production build passed. The 19 existing browser flows passed; three new workspace flows also passed after focused fixes, covering triage persistence, route navigation, dependency lookups, history, report downloads, preferences and mobile navigation. A smoke test against the existing local demo loaded five projects and four analyses without browser runtime errors. Browser tests use real frontend/backend/SQLite integration with clearly substituted GitHub/OSV transports. A public-coordinate OSV network smoke check also succeeded earlier in development.

Docker build/start/persistence, installation from a fresh checkout and grader repository access have not been established by those local runs. Complete the corresponding steps above on the revision being submitted. Record the committed SHA and actual results; do not treat local demo data or the ignored developer tool cache as submission dependencies.

## AI use

OpenAI Codex helped interpret the course requirements and drafted the backend, React interface, tests, Dockerfile, and documentation. EX2 verification used a Vite production build, Playwright browser tests against an isolated FastAPI backend, and the existing pytest and Ruff checks. Failure tests simulate connection loss and a lost reply after the backend commits a write. The Docker build and named-volume check require a Docker engine.
