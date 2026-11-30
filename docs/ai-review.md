# AI finding reviews — Gemini and optional Ollama

[Project overview](../README.md) · [Setup](setup.md) · [EX3 checkpoint](ex3.md)

## Architecture

The frontend calls only the authenticated backend. The backend validates personal ownership or current company membership, builds bounded source context, calls the independent FastAPI/Pydantic AI service over HTTP, validates the candidate again and saves it in SQLite. The AI service never accesses the database. Ollama is model-serving infrastructure, not a substitute for the independent application service. Checkpoint scope and verification status are described in [EX3](ex3.md).

The default is `AI_PROVIDER=gemini` with `GEMINI_MODEL=gemini-3.5-flash-lite`, using Pydantic AI's Google provider and the Google GenAI SDK. This model currently has [free API input/output pricing](https://ai.google.dev/gemini-api/docs/pricing#gemini-3.5-flash-lite), subject to Google's project eligibility and quotas. Use a free-tier Google AI Studio project with paid billing disabled. The application cannot change or guarantee your Google account's billing tier. It does not upgrade projects, automatically switch models, or fall back to another provider. Quota errors preserve existing results.

The preview and confirmation explicitly identify Google as the recipient. Google may use free-tier inputs/outputs to improve products; do not send code you are not permitted to share. Read the [Gemini terms](https://ai.google.dev/gemini-api/terms). Common-secret masking is best effort, and the source preview should be inspected before generation.

This first AI feature produces explanations and written remediation steps, with exact source references. Its code field is constrained to empty; the existing deterministic rule catalog provides illustrative code separately. This avoids presenting incomplete local-model replacement code as a usable fix.

## Setup and daily startup

1. From the repository root: `powershell -ExecutionPolicy Bypass -File scripts/setup-ai.ps1`. This selects Gemini and prepares the ignored `.env`, preserving its existing API key and internal service secret.
2. Create a key at [Google AI Studio](https://aistudio.google.com/api-keys) and set `GEMINI_API_KEY=...` in the root `.env`. Never paste the key in chat or commit it. `GOOGLE_API_KEY` is also accepted. Google sign-in and any required account/terms steps belong to the account owner.
3. From `ai-service/`: `uv sync --locked`.
4. From the root, use separate terminals:

```powershell
powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1 -Service ai
powershell -ExecutionPolicy Bypass -File scripts/start-local.ps1 -Service backend
```

Run the frontend separately using the README's npm commands. Stop older instances before starting these configured services. Gemini requires an internet connection and an issued API key; it requires no local model download or GPU.

The root `.env.example` documents settings. `AI_SERVICE_TOKEN` is a separate random 32+ character internal secret shared by our backend and AI service; it is not the Google key. `AI_SERVICE_URL` defaults to the local service on port 8001. The startup script loads Google credentials only for the AI-service process. Plain Uvicorn commands do not automatically load `.env`; use the scripts or export variables yourself. Restart both backend and AI service after changing provider/model. Existing reviews are cached separately by source, finding, context, provider and model; consent issued for Ollama cannot authorize a Gemini request.

On macOS/Linux, export the variables from your trusted configuration, then use `uv run --locked uvicorn service.main:app --host 127.0.0.1 --port 8001` from `ai-service/` and the existing backend/frontend commands. Keep the Google key out of the browser and backend environment.

### Optional local provider

To select local inference explicitly, install/open [Ollama](https://ollama.com/download) and run `powershell -ExecutionPolicy Bypass -File scripts/setup-ai.ps1 -Provider ollama`, then restart both services. The one-time download is about 4.7 GB. The [Qwen2.5-Coder 7B model](https://ollama.com/library/qwen2.5-coder:7b) is Apache-2.0; the local `api-guardian-review` alias configures a 16K context window using [Modelfile](../ai-service/Modelfile). `AI_MODEL` selects the local alias and `OLLAMA_BASE_URL` is restricted to local/Docker port 11434/v1. The OpenAI SDK is only the local compatible transport and does not call OpenAI. Local inference needs no API key, uses RAM/VRAM/compute, and never executes uploaded or generated code.

## Docker Compose

Configure `.env`, free port 5173 and run `docker compose up --build -d`. By default this starts the frontend, backend and independent Gemini AI service without downloading Ollama. Only the backend owns the SQLite volume; the Google key is passed only to the AI service. AI ports are not published. For explicit Ollama mode set `AI_PROVIDER=ollama`, then use `docker compose --profile local up --build -d`. Add `-f compose.yaml -f compose.gpu.yaml` before `--profile local` for NVIDIA acceleration when Docker GPU support is installed. CPU inference may exceed review deadlines.

`docker compose down` preserves data and model volumes; `docker compose up -d` starts them again. `docker compose down -v` removes those volumes. Compose uses its own data, separately from the native development database. The default Gemini Docker stack was separately verified on 30 November 2026: image builds, service health, production browser use, a real review and persistence across container recreation passed. See [Docker results](docker-verification.json). Native tests alone do not establish these outcomes; optional Ollama/GPU profiles remain unverified in Docker.

## Contract and behavior

- Authenticated `GET /ai/status` checks service/provider readiness without running inference. Gemini checks the configured key/model through a model-metadata request; readiness does not guarantee remaining free-tier inference quota. Project context and saved reviews separately require personal ownership or current company membership.
- `GET /projects/{id}/ai-context?finding_id=...&source_sha256=...` returns the precise limited context and any matching saved review. Common secret literals, private-key blocks and recognizable tokens are masked while original line numbers remain intact. This is best-effort redaction: inspect the preview for sensitive content it may miss.
- `POST /projects/{id}/ai-review` requires the current source hash, provider/model-bound preview-context hash and `allow_source_review: true`. Cached matching reviews are reused unless regeneration is explicitly requested. Up to 12 new requests/hour/account and one active request/account are permitted; the AI service admits one inference at a time. Provider `429` responses surface quota guidance without automatic retries or fallback. Backend response validation rejects a different provider/model.
- The versioned request/response schemas are independently checked in both services and compared by a contract test. Responses include model identity, token usage, summary, conditional assessment, cited walkthrough, risk, suggestions, validation steps and limitations.
- The tool-free agent treats uploaded content as untrusted data. Invalid output/citations can receive one repair attempt. Both services reject references outside supplied excerpts and incomplete/unsafe `jwt.decode` examples. These checks are bounded safeguards, not a proof that every generated suggestion is correct.
- Context changes before or during inference return `409`. Failures preserve the last matching review. AI output never overwrites scanner severity, source files or human triage. Project deletion removes saved AI reviews. Current Markdown/JSON workspace reports retain deterministic findings; the AI review is shown separately in the finding UI.

## Verification

From `ai-service/`: `uv run --locked pytest`, `uv run --locked ruff check .` and `uv run --locked ruff format --check .`. Offline tests exercise Pydantic AI with `FunctionModel`, authentication, limits, repair retries, source references and contract parity. Gemini-specific tests run the actual Google SDK over a mock HTTP transport to verify key headers, native structured output, missing-key handling and quota errors. No real Google requests are made in those tests.

From `backend/`, the standard pytest suite includes ownership, preview redaction, cache persistence, source/context races, malformed responses, timeouts, rate limits and preservation of saved reviews. Frontend Playwright tests use an explicit HTTP substitute to exercise consent, code links, persistence, failure recovery and offline setup; these are not model-quality evaluations.

With the configured provider ready, from `ai-service/` run:

```sh
uv run --locked python evals/run.py --repeats 2 --interval 7 --output evals/results-local.json
```

The runner sends only 12 labelled synthetic cases, twice each: five issue cases, five controls and two cases with insufficient context. Cases include JWT verification, SQL binding, shell arguments, deserialization, path confinement and instructions embedded in source comments. It validates response contracts, original file/line references, expected assessments, topic rubrics, explicit limitations and provider identity. Invented execution claims, instruction markers, provider failures and abstentions remain visible. Readiness is checked before inference. The default output is ignored `.ex2-cache/ai-evals.json`; use an explicit output path to preserve a dated result.

On 30 November 2026, live Gemini passed **24/24 trials**, with 10 issue classifications, 10 control classifications and four appropriate `needs_context` assessments. No provider errors or abstentions occurred in that run. [Expanded results, complete responses and limitations](../ai-service/evals/results-gemini-expanded-2026-11-30.json). These are machine-checked synthetic rubrics, not independent human semantic review, general model accuracy or prompt-injection immunity. Two repeated trials do not establish reliability across all inputs.

The earlier [four-case Gemini run](../ai-service/evals/results-gemini-2026-11-30.json) and [Ollama run](../ai-service/evals/results-2026-11-29.json) remain historical evidence. Separate backend and Docker smoke checks verified source citations, saved-review persistence and unchanged deterministic scanner output. Offline service tests use mock provider transport; browser tests exercise consent and recovery rather than live model quality. Optional Ollama/GPU profiles remain outside the Docker verification.
