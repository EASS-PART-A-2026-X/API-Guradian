import io
import json
import zipfile

import httpx2 as httpx
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.ai_reviews import AIReview, AIReviewLimit, ai_client, redacted_lines
from app.main import create_app
from app.source_analysis import SourceAnalysis

HEADERS = {"X-API-Guardian": "1"}
SOURCE = """from flask import Flask, request
import jwt
JWT_SECRET = "this-is-a-sensitive-example-key"
app = Flask(__name__)
@app.get("/me")
def me():
    token = request.headers.get("Authorization", "")
    return jwt.decode(token, options={"verify_signature": False})
"""


def register(client, name):
    assert (
        client.post(
            "/auth/register",
            json={"username": name, "password": "synthetic-password-123"},
        ).status_code
        == 201
    )


def upload(client, pid, source=SOURCE):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr("api/auth.py", source)
    response = client.put(
        f"/projects/{pid}/source-analysis",
        content=data.getvalue(),
        headers={"Content-Type": "application/zip"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def candidate(context):
    location = context["evidence"][0]
    reference = {
        "file": location["file"],
        "line": location["line"],
        "explanation": "This source operation requires review.",
    }
    return {
        "protocol_version": "1",
        "prompt_version": "guardian-review-v1",
        "model": "test-model",
        "provider": "ollama",
        "input_tokens": 100,
        "output_tokens": 100,
        "content": {
            "summary": "Synthetic AI review for transport tests",
            "assessment": "needs_context",
            "explanation": "Model output is advisory, not a demonstrated vulnerability.",
            "walkthrough": [reference],
            "risk": "Claims may be trusted without validation.",
            "suggestions": [
                {
                    **reference,
                    "title": "Review validation",
                    "steps": ["Validate the token before trusting its claims."],
                    "illustrative_code": "",
                }
            ],
            "verification_steps": [
                "Test rejection of invalid tokens in an authorized test."
            ],
            "limitations": ["The application has not been executed."],
        },
    }


class Body(httpx.AsyncByteStream):
    def __init__(self, value):
        self.value = value

    async def __aiter__(self):
        yield json.dumps(self.value).encode()


def configure(app, monkeypatch, handler):
    monkeypatch.setenv("AI_PROVIDER", "ollama")
    monkeypatch.setenv("AI_MODEL", "test-model")
    monkeypatch.setenv("AI_SERVICE_TOKEN", "a" * 64)
    monkeypatch.setenv("AI_SERVICE_URL", "http://127.0.0.1:8001")

    async def client():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler)
        ) as transport:
            yield transport

    app.dependency_overrides[ai_client] = client


def preview(client, pid, analysis):
    finding = next(
        f
        for f in analysis["code_findings"]
        if f["title"] == "JWT signature verification disabled"
    )
    response = client.get(
        f"/projects/{pid}/ai-context",
        params={"source_sha256": analysis["sha256"], "finding_id": finding["id"]},
    )
    assert response.status_code == 200, response.text
    return response.json()


def body(p):
    return {
        "finding_id": p["context"]["finding_id"],
        "source_sha256": p["context"]["source_sha256"],
        "context_sha256": p["context_sha256"],
        "allow_source_review": True,
    }


def test_owner_only_redacted_source_bound_ai_review_persists_and_reuses_cache(
    tmp_path, monkeypatch
):
    app = create_app(f"sqlite:///{tmp_path / 'ai.db'}")
    calls = []

    def handler(request):
        assert request.headers["Authorization"] == "Bearer " + "a" * 64
        context = json.loads(request.content)
        calls.append(context)
        return httpx.Response(200, stream=Body(candidate(context)))

    configure(app, monkeypatch, handler)
    with (
        TestClient(app, headers=HEADERS) as alice,
        TestClient(app, headers=HEADERS) as bob,
    ):
        register(alice, "ai_alice")
        register(bob, "ai_bob")
        pid = alice.post("/projects", json={"name": "Token API"}).json()["id"]
        analysis = upload(alice, pid)
        p = preview(alice, pid, analysis)
        assert "this-is-a-sensitive-example-key" not in json.dumps(p)
        assert "[REDACTED]" in json.dumps(p)
        assert p["saved_review"] is None
        assert (
            bob.get(
                f"/projects/{pid}/ai-context",
                params={
                    "source_sha256": analysis["sha256"],
                    "finding_id": p["context"]["finding_id"],
                },
            ).status_code
            == 404
        )
        path = f"/projects/{pid}/ai-review"
        assert bob.post(path, json=body(p)).status_code == 404
        assert (
            alice.post(path, json={**body(p), "allow_source_review": False}).status_code
            == 422
        )
        assert (
            alice.post(path, json={**body(p), "context_sha256": "b" * 64}).status_code
            == 409
        )
        result = alice.post(path, json=body(p))
        assert result.status_code == 200, result.text
        assert len(calls) == 1
        assert alice.post(path, json=body(p)).json() == result.json()
        assert len(calls) == 1
        assert preview(alice, pid, analysis)["saved_review"] == result.json()
        monkeypatch.setenv("AI_PROVIDER", "gemini")
        switched = preview(alice, pid, analysis)
        assert switched["target"]["provider"] == "gemini"
        assert switched["context_sha256"] != p["context_sha256"]
        assert switched["saved_review"] is None
        assert alice.post(path, json=body(p)).status_code == 409
        assert len(calls) == 1
        monkeypatch.setenv("AI_PROVIDER", "ollama")
        # AI is stored separately and cannot mutate deterministic findings.
        assert alice.get(f"/projects/{pid}/source-analysis").json() == analysis
        newer = upload(alice, pid, SOURCE + "\n# changed source\n")
        assert alice.post(path, json=body(p)).status_code == 409
        assert preview(alice, pid, newer)["saved_review"] is None
        assert alice.delete(f"/projects/{pid}").status_code == 204
        with Session(app.state.engine) as session:
            assert session.exec(select(AIReview)).all() == []


def test_malformed_citations_failures_and_source_races_do_not_replace_saved_review(
    tmp_path, monkeypatch
):
    app = create_app(f"sqlite:///{tmp_path / 'failure.db'}")
    mode = ["valid"]
    pid = [0]
    analysis = [{}]

    def handler(request):
        if mode[0] == "timeout":
            raise httpx.ReadTimeout("test timeout")
        context = json.loads(request.content)
        value = candidate(context)
        if mode[0] == "invalid-reference":
            value["content"]["walkthrough"][0]["line"] = 999999
        if mode[0] == "malformed":
            value["content"] = {"summary": "invalid output"}
        if mode[0] == "wrong-provider":
            value["provider"] = "gemini"
        if mode[0] == "unsafe-example":
            value["content"]["suggestions"][0]["illustrative_code"] = (
                "jwt.decode(token)"
            )
        if mode[0] == "race":
            with Session(app.state.engine) as session:
                saved = session.get(SourceAnalysis, pid[0])
                changed = dict(analysis[0], sha256="b" * 64)
                saved.report_json = json.dumps(changed)
                session.add(saved)
                session.commit()
        return httpx.Response(200, stream=Body(value))

    configure(app, monkeypatch, handler)
    with TestClient(app, headers=HEADERS) as client:
        register(client, "ai_failure")
        pid[0] = client.post("/projects", json={"name": "API"}).json()["id"]
        analysis[0] = upload(client, pid[0])
        p = preview(client, pid[0], analysis[0])
        path = f"/projects/{pid[0]}/ai-review"
        original = client.post(path, json=body(p)).json()
        for scenario, code in [
            ("invalid-reference", 502),
            ("unsafe-example", 502),
            ("malformed", 502),
            ("wrong-provider", 502),
            ("timeout", 504),
        ]:
            mode[0] = scenario
            assert (
                client.post(path, json={**body(p), "regenerate": True}).status_code
                == code
            )
            assert preview(client, pid[0], analysis[0])["saved_review"] == original
        mode[0] = "race"
        assert (
            client.post(path, json={**body(p), "regenerate": True}).status_code == 409
        )
        with Session(app.state.engine) as session:
            assert len(session.exec(select(AIReview)).all()) == 1
            assert session.get(AIReviewLimit, 1).busy_until == 0


def test_ai_limits_configuration_and_redaction_keep_original_line_numbers(
    tmp_path, monkeypatch
):
    app = create_app(f"sqlite:///{tmp_path / 'limits.db'}")
    configure(app, monkeypatch, lambda request: httpx.Response(503))
    with TestClient(app, headers=HEADERS) as client:
        assert client.get("/ai/status").status_code == 401
        register(client, "ai_limits")
        assert client.get("/ai/status").json()["ready"] is False
        pid = client.post("/projects", json={"name": "API"}).json()["id"]
        analysis = upload(client, pid)
        p = preview(client, pid, analysis)
        with Session(app.state.engine) as session:
            import time

            session.add(AIReviewLimit(user_id=1, attempts=12, window_start=time.time()))
            session.commit()
        assert (
            client.post(f"/projects/{pid}/ai-review", json=body(p)).status_code == 429
        )
        monkeypatch.delenv("AI_SERVICE_TOKEN")
        assert (
            client.post(f"/projects/{pid}/ai-review", json=body(p)).status_code == 503
        )
    lines = redacted_lines(
        'é = "safe"; API_KEY = "private-value"\nPASSWORD = """line1\nline2"""\nverify_signature = False\n'
    )
    assert len(lines) == 4
    assert "private-value" not in "\n".join(lines)
    assert "line1" not in "\n".join(lines)
    assert "verify_signature = False" == lines[3]
