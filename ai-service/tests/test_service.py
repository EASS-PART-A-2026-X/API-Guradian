import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic_ai import models
from pydantic_ai.messages import ModelResponse, TextPart
from pydantic_ai.models.function import FunctionModel

from service.contract import ReviewContent, ReviewRequest
from service.main import app

models.ALLOW_MODEL_REQUESTS = False
TOKEN = "s" * 64
HEADERS = {"Authorization": "Bearer " + TOKEN}


@pytest.fixture(autouse=True)
def local_test_provider(monkeypatch):
    monkeypatch.setenv("AI_PROVIDER", "ollama")


def context():
    return {
        "source_sha256": "a" * 64,
        "finding_id": "jwt-signature",
        "title": "Signature verification disabled",
        "rule": "verify_signature",
        "severity": "high",
        "summary": "Decoded claims are unverified.",
        "impact": "Identity could be trusted without verification.",
        "limitations": ["Runtime unverified"],
        "evidence": [{"file": "api/auth.py", "line": 4, "explanation": "JWT decode"}],
        "snippets": [
            {
                "file": "api/auth.py",
                "lines": [
                    {
                        "number": 4,
                        "text": 'claims = jwt.decode(token, options={"verify_signature": False})',
                    }
                ],
            }
        ],
    }


def output(line=4):
    ref = {
        "file": "api/auth.py",
        "line": line,
        "explanation": "Signature verification is disabled here.",
    }
    return {
        "summary": "Validate the token signature before trusting identity.",
        "assessment": "likely_issue",
        "explanation": "Decoding reads claims but disabled signature checks do not establish their authenticity.",
        "walkthrough": [ref],
        "risk": "If trusted for authentication, caller-changed identity claims may be accepted.",
        "suggestions": [
            {
                **ref,
                "title": "Enable verification",
                "steps": ["Use a trusted key and an explicit algorithm allowlist."],
                "illustrative_code": "",
            }
        ],
        "verification_steps": [
            "Check invalid signatures are rejected in an authorized test."
        ],
        "limitations": ["This is a static review; no runtime test has been performed."],
    }


def test_real_pydantic_ai_agent_uses_structured_output_without_network(monkeypatch):
    monkeypatch.setenv("AI_SERVICE_TOKEN", TOKEN)
    calls = []

    def reply(messages, info):
        calls.append(messages)
        return ModelResponse(parts=[TextPart(json.dumps(output()))])

    with (
        TestClient(app) as client,
        app.state.agent.override(model=FunctionModel(reply)),
    ):
        assert client.get("/health").status_code == 200
        assert client.post("/review", json=context()).status_code == 401
        response = client.post("/review", json=context(), headers=HEADERS)
        assert response.status_code == 200, response.text
        assert response.json()["provider"] == "ollama"
        assert response.json()["content"] == output()
        assert len(calls) == 1
        assert not app.state.busy


def test_invalid_model_citations_invalid_input_and_concurrency_fail_closed(monkeypatch):
    monkeypatch.setenv("AI_SERVICE_TOKEN", TOKEN)

    def reply(messages, info):
        return ModelResponse(parts=[TextPart(json.dumps(output(line=999)))])

    with (
        TestClient(app) as client,
        app.state.agent.override(model=FunctionModel(reply)),
    ):
        assert (
            client.post("/review", json=context(), headers=HEADERS).status_code == 502
        )
        assert (
            client.post(
                "/review", json={"source": "sensitive-invalid-input"}, headers=HEADERS
            ).status_code
            == 422
        )
        assert (
            client.post("/review", content=b"x" * 46000, headers=HEADERS).status_code
            == 413
        )
        app.state.busy = True
        assert (
            client.post("/review", json=context(), headers=HEADERS).status_code == 429
        )
        app.state.busy = False
        monkeypatch.delenv("AI_SERVICE_TOKEN")
        assert (
            client.post("/review", json=context(), headers=HEADERS).status_code == 503
        )


def test_independent_services_publish_the_same_contract():
    # Compare the backend's checked-in contract using exec only on our trusted
    # repository module. Uploaded projects are never imported or executed.
    from runpy import run_path

    backend = Path(__file__).resolve().parents[2] / "backend/app/ai_contract.py"
    schema = run_path(str(backend))
    assert (
        schema["ReviewRequest"].model_json_schema() == ReviewRequest.model_json_schema()
    )
    assert (
        schema["ReviewContent"].model_json_schema() == ReviewContent.model_json_schema()
    )


def test_incomplete_jwt_fix_is_retried_before_accepting_output(monkeypatch):
    monkeypatch.setenv("AI_SERVICE_TOKEN", TOKEN)
    calls = []

    def reply(messages, info):
        value = output()
        if not calls:
            value["suggestions"][0]["illustrative_code"] = "claims = jwt.decode(token)"
        calls.append(messages)
        return ModelResponse(parts=[TextPart(json.dumps(value))])

    with (
        TestClient(app) as client,
        app.state.agent.override(model=FunctionModel(reply)),
    ):
        response = client.post("/review", json=context(), headers=HEADERS)
        assert response.status_code == 200, response.text
        assert len(calls) == 2
        assert response.json()["content"]["suggestions"][0]["illustrative_code"] == ""


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/v1",
        "http://127.0.0.1:9000/v1",
        "http://user:secret@localhost:11434/v1",
    ],
)
def test_runtime_cannot_silently_switch_to_an_external_provider(monkeypatch, url):
    from service.agent import create_client

    monkeypatch.setenv("OLLAMA_BASE_URL", url)
    with pytest.raises(ValueError):
        create_client()
