# API reference

[Project README](../README.md) · [Setup](setup.md)

The running backend publishes its complete OpenAPI schema at `/openapi.json` and interactive docs at `/docs`. In native development, open [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs). In Compose, the frontend proxies the schema at `/api/openapi.json`; the backend host port is not published by default.

Except for health and authentication entry routes, APIs require a signed-in session. Mutating requests require `X-API-Guardian: 1`. The frontend handles this header and the HttpOnly session cookie. `X-Company-ID` selects company scope for aggregate views; the server independently checks current membership. Without it, aggregates use the personal workspace.

| Area | Routes |
| --- | --- |
| Health | `GET /health` |
| Accounts | `POST /auth/register`, `POST /auth/login`, `GET /auth/me`, `POST /auth/logout` |
| Projects | `GET/POST /projects`, `GET/PUT/DELETE /projects/{id}` |
| Source | `GET/PUT /projects/{id}/source-analysis`, `GET /projects/{id}/source-file`, `POST /projects/{id}/github-import` |
| Dependencies | `POST /projects/{id}/dependency-scan` |
| Workspace | `GET /workspace`, `GET/PUT /workspace/preferences`, `GET /workspace/history` |
| Finding triage | `PUT /workspace/projects/{id}/findings/{finding_id}` |
| Reports | `GET/POST /workspace/reports`, `GET/DELETE /workspace/reports/{id}` |
| Companies | `GET/POST /companies`, `GET/DELETE /companies/{id}` |
| Members | `PUT/DELETE /companies/{id}/members/{user_id}`, `POST /companies/{id}/transfer/{user_id}` |
| Direct invitations | `POST /companies/{id}/invitations`, `DELETE /companies/{id}/invitations/{user_id}`, `GET /company-invitations`, `POST /company-invitations/{id}/{accept-or-decline}` |
| Discussion | `GET /projects/{id}/findings/{finding_id}/discussion`, `POST /projects/{id}/findings/{finding_id}/comments`, `PUT/DELETE /projects/{id}/comments/{comment_id}` |
| AI | `GET /ai/status`, `GET /projects/{id}/ai-context`, `POST /projects/{id}/ai-review` |
| Controlled lab | `GET/POST /projects/{id}/verifications` |
| Legacy contract tools | `GET /projects/{id}/inventory`, `PUT /projects/{id}/specification`, `GET/POST /projects/{id}/checks` |

Example personal-project input:

```json
{
  "name": "Example API",
  "description": "Source review project",
  "company_id": null
}
```

For a company project, provide the ID of a company you belong to. Only authorized owners/admins can edit or delete company projects. Project input does not accept an arbitrary `owner_id`. A base URL is optional and used by legacy contract tools, not required for source analysis.

Common responses: `201` for creation, `204` for deletion, `401` for missing/expired sessions, `403` for insufficient role permissions, `404` for inaccessible/missing resources, `409` for stale source or conflicting changes, `422` for invalid input, and `429` for limits. Source-file and AI-context requests require their documented source/finding parameters; inspect the generated OpenAPI schema for exact bodies and query fields.

[Company permissions](company-workspaces.md) · [AI contract and behavior](ai-review.md#contract-and-behavior) · [Security analysis and controlled-lab boundaries](security-analysis.md).
