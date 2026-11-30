# EX2 — Browser and backend integration

[Project README](../README.md) · [EX1](ex1.md) · [EX3](ex3.md)

## Scope

EX2 adds a React + Vite + TypeScript frontend to the persistent FastAPI backend. Users can create, list, edit and delete projects through browser forms, with input validation, loading states, useful errors and recovery after failed or uncertain requests. Automated browser tests exercise the frontend, backend and temporary SQLite databases together.

The public landing page is `/`; **Get started** opens `/app`. The frontend sends authenticated `/api` requests through Vite in development or Nginx in Docker. Database access stays behind the backend.

## Product features built on this foundation

- Account registration/sign-in and private personal projects.
- ZIP upload and public GitHub import for FastAPI, Flask and Django/DRF source.
- Entry-point discovery, security findings and highlighted file/line evidence.
- Dedicated finding pages with a back link, review status and source-linked guidance.
- Workspace overview, endpoint inventory, dependency checks, scan history and downloadable reports.
- Responsive layouts with persistent header/sidebar navigation.
- Later team additions: private companies, username invitations, membership roles and attributed finding discussions. [Company workflow](company-workspaces.md).

These product additions extend the browser integration milestone. The independent AI service is described under [EX3](ex3.md), rather than being treated as an unfinished EX2 requirement.

## Implementation

[Frontend](../frontend/src/main.tsx) · [Workspace views](../frontend/src/workspace-views.tsx) · [API client](../frontend/src/api.ts) · [Browser tests](../frontend/tests) · [Backend access rules](../backend/app/project_access.py).

## Run and demonstrate

Use [manual setup](setup.md#manual-development) or the [full Docker stack](setup.md#docker). Static analysis and project management do not require Gemini credentials.

1. Open the landing page and enter the application.
2. Register/sign in, create a project, edit it and demonstrate persistence after reload.
3. Show validation and recovery without losing the form's input; delete a disposable project.
4. Upload the synthetic sample ZIP, open an entry point and follow a finding to its exact file/line.
5. Open a finding detail page, save a review note and use **Back to findings**.
6. For the team extension, invite a second account by username, accept the invitation, review the shared project and verify personal-project isolation.

Run the frontend build and Playwright suite using [verification commands](setup.md#tests). Browser tests isolate accounts, data and ports. Network substitutions are identified in the tests; they do not establish upstream GitHub/OSV/Gemini availability.

## Checkpoint record

Browser integration is implemented in the current code. No EX2 submission tag is recorded in this checkout. This page describes the milestone and its later product extensions; it does not preserve an earlier version or assert grading/submission status.
