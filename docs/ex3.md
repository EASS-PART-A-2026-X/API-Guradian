# EX3 — AI and service integration(Still on work)

[Project README](../README.md) · [EX1](ex1.md) · [EX2](ex2.md)

## Scope

The project now has three independent application services: the frontend, the backend and a FastAPI/Pydantic AI review service. Gemini is the default provider; local Ollama is an explicit alternative. Ollama itself is model-serving infrastructure, not the third application service.

```text
Frontend → authenticated backend → independent AI service → model provider
                          ↓
                        SQLite
```

The backend remains responsible for authentication, personal/company permissions, source context and persistence. The AI service does not access SQLite and never runs uploaded code.

## Implemented behavior

- Preview of the exact bounded source excerpts and explicit consent naming the provider.
- Structured explanations, source walkthroughs, conditional risk, written remediation steps and verification suggestions.
- Validation that cited files/lines belong to the supplied excerpts.
- Saved reviews bound to the project, source, finding, context, provider and model.
- Readiness checks, internal service authentication, request limits and failure recovery that preserves saved results.
- A three-application-service [Compose configuration](../compose.yaml), including frontend Nginx routing and backend-owned persistent storage.

Human discussions, deterministic scanner results and AI output remain separate. AI does not apply patches, change scanner severity or claim that a potential vulnerability has been exploited. Gemini submissions go to Google; inspect the preview and provider data-use terms before sending source. [Detailed AI design and limitations](ai-review.md).

## Run and demonstrate

Follow [setup](setup.md) and configure the selected provider. Then:

1. Import the synthetic security example into a personal or company project.
2. Open a finding and expand **AI review**.
3. Check connectivity, inspect the source preview, allow submission and generate the review.
4. Follow a generated file/line link and explain how it relates to the scanner evidence.
5. Reload/sign in again to demonstrate persistence. Show that a provider failure preserves the last saved review.

Backend and AI-service tests verify the service contract, permissions and invalid-response handling; browser tests verify consent, navigation and persistence. Separate live Gemini synthetic evaluations are recorded in [the AI verification section](ai-review.md#verification). They are small bounded checks, not a general accuracy benchmark.

## Checkpoint record and remaining evidence

The independent service and native AI workflow are implemented. On 30 November 2026 the default Gemini Compose stack passed image builds, backend/AI health checks, a production browser smoke check, a real AI review and persistence across container recreation. See [Docker verification](docker-verification.json) and the [repeatable smoke workflow](setup.md#repeat-the-docker-smoke-check). Optional Ollama/GPU profiles remain unverified in Docker. No EX3 submission tag is recorded in this checkout, and course acceptance/submission evidence is not asserted here.

The current code also includes company collaboration, which is a product extension rather than proof of any particular course requirement. [Open-source dependency use and upstream contribution evidence](open-source.md) are tracked separately.
