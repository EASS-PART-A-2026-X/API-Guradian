# Open-source components and contribution status

[Back to the project README](../README.md)

API Guardian uses open-source libraries and development tools. The tables describe actual project dependencies and tooling, not a shortlist of repositories we might contribute to.

## Components used

Licenses below were checked against the installed Python/Node package metadata. Version constraints and resolved versions are recorded in [backend/pyproject.toml](../backend/pyproject.toml), [backend/uv.lock](../backend/uv.lock), [frontend/package.json](../frontend/package.json) and [frontend/package-lock.json](../frontend/package-lock.json). This is a direct-component overview, not a complete transitive dependency inventory.

| Component | Role in API Guardian | Declared license |
| --- | --- | --- |
| [FastAPI](https://github.com/fastapi/fastapi) | Backend HTTP routes and API documentation | MIT |
| [Pydantic](https://github.com/pydantic/pydantic) | Request/response and report validation | MIT |
| [SQLModel](https://github.com/fastapi/sqlmodel) | Persistent models and database sessions | MIT |
| [SQLAlchemy](https://github.com/sqlalchemy/sqlalchemy) | Database engine and SQL operations | MIT |
| [Uvicorn](https://github.com/Kludex/uvicorn) | ASGI application server | BSD-3-Clause |
| [HTTPX2](https://github.com/pydantic/httpx2) | GitHub, OSV and controlled-lab HTTP clients | BSD-3-Clause |
| [AnyIO](https://github.com/agronholm/anyio) | Async request deadlines and concurrency primitives | MIT |
| [PyYAML](https://github.com/yaml/pyyaml) | YAML parsing for the contract-import API | MIT |
| [React / React DOM](https://github.com/react/react) | Browser components, state and rendering | MIT |
| [Vite](https://github.com/vitejs/vite) | Frontend development server, API proxy and build | MIT |
| [TypeScript](https://github.com/microsoft/TypeScript) | Frontend static type checking | Apache-2.0 |
| [pytest](https://github.com/pytest-dev/pytest) | Backend regression tests | MIT |
| [Playwright](https://github.com/microsoft/playwright) | Automated browser and integration flows | Apache-2.0 |
| [Ruff](https://github.com/astral-sh/ruff) | Python linting and formatting checks | MIT |
| [Pydantic AI](https://github.com/pydantic/pydantic-ai) | Independent structured AI-review agent | MIT |
| [Google GenAI SDK](https://github.com/googleapis/python-genai) | Gemini provider transport in the AI service | Apache-2.0 |
| [OpenAI Python SDK](https://github.com/openai/openai-python) | Local Ollama-compatible transport, not paid cloud calls | Apache-2.0 |
| [HTTPX](https://github.com/encode/httpx) | AI service's local model HTTP transport | BSD-3-Clause |
| [Ollama](https://github.com/ollama/ollama) | Free local model runtime | MIT |
| [Qwen2.5-Coder 7B](https://ollama.com/library/qwen2.5-coder:7b) | Local model behind the `api-guardian-review` alias | Apache-2.0 |

[uv](https://github.com/astral-sh/uv) manages Python dependencies/lockfiles and is used by the backend Docker build. Its upstream repository offers MIT or Apache-2.0 licensing. [SQLite](https://www.sqlite.org/) provides the embedded database through Python's SQLite support.

The AI service has its own [dependency manifest](../ai-service/pyproject.toml) and [lockfile](../ai-service/uv.lock). Python component licenses were checked in installed package metadata; runtime/model links identify their upstream licenses. Gemini is the default hosted provider; the Ollama runtime and separately downloaded model are optional local alternatives. The local model alias only sets inference parameters.

## External advisory service and test inputs

The explicit dependency-scan action calls the [OSV API](https://google.github.io/osv.dev/api/), whose implementation is available in [google/osv.dev](https://github.com/google/osv.dev). This is an external advisory service, not an embedded scanner dependency. Guardian sends package names, ecosystems and exact declared versions; source code and manifest contents are not submitted. Advisory records identify their source and aliases, and the UI links to each record. A service implementation's license does not establish the terms of every advisory data feed.

Public GitHub repositories imported for analysis are user-provided scan inputs. Importing or testing another repository does not constitute contributing to it. The browser fixtures and included verification lab are synthetic test inputs; automated GitHub/OSV responses are explicitly substituted in tests.

## Upstream contribution evidence

**No upstream PR links or merge evidence are currently documented in this repository.** This describes the available evidence, not a claim that the student has never contributed elsewhere.

Using dependencies, importing a repository, reporting passing local tests, or committing API Guardian work to the course repository does not establish a qualifying upstream contribution. No classmates' PRs, star counts or contribution claims have been copied into this project.

If upstream work has already been completed, record the actual student identity, official repository, license, stars with check date, PR URL, contribution description and verified merge evidence. Until those details are available, contribution status remains **undocumented**, and this page must not be presented as satisfying the course's upstream contribution requirement.
