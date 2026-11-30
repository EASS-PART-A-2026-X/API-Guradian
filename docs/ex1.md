# EX1 — Backend foundation

[Project README](../README.md) · [EX2](ex2.md) · [EX3](ex3.md)

## Scope

EX1 establishes the persistent REST backend: project creation, listing, reading, updating and deletion; Pydantic input validation; SQLite storage; automated tests; and a backend Docker image.

| Request | Purpose |
| --- | --- |
| `GET /health` | Service health |
| `POST /projects` | Create a project, returning `201` |
| `GET /projects` | List projects in the active workspace |
| `GET /projects/{id}` | Read a project |
| `PUT /projects/{id}` | Replace editable fields |
| `DELETE /projects/{id}` | Delete a project, returning `204` |

The current implementation extends the original foundation with authenticated access and company permissions. Invalid input returns `422`; inaccessible or missing projects return `404`. A project needs a name; a base URL is optional because source analysis does not make requests to a deployed application.

## Implementation

- [Project schemas](../backend/app/projects.py): validated input and persistent project model.
- [Application and migration](../backend/app/main.py): routes, database startup and request verification.
- [Backend tests](../backend/tests/test_projects.py): CRUD, validation, persistence and legacy-data migration.
- [Dockerfile](../backend/Dockerfile): locked Python dependencies and a non-root application process.

Only the backend accesses the database. Native storage is `backend/data/api_guardian.db`; the Compose deployment uses its named volume.

## Run and demonstrate

Follow [manual setup](setup.md#manual-development) or [Docker setup](setup.md#docker). Open the native [API docs](http://127.0.0.1:8000/docs), create an account and demonstrate creating, reading, updating and deleting a project through an authenticated client. Show invalid input, an inaccessible project and persistence after restarting the backend. Mutating API calls require `X-API-Guardian: 1` as well as the session cookie.

Run the backend's pytest and Ruff checks as described in [verification](setup.md#tests). The current backend Docker image was also built and exercised in the default Compose stack; see [Docker results](docker-verification.json).

## Checkpoint record

The backend foundation is present in the current code, alongside later additions. No EX1 submission tag is recorded in this checkout; this page does not identify an immutable historical submission or claim course acceptance.
