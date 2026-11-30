import json

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic_ai import models
from test_service import HEADERS, TOKEN, context, output

from service.main import app


def configure(monkeypatch, handler, key="synthetic-google-test-key"):
    monkeypatch.setenv("AI_PROVIDER", "gemini")
    monkeypatch.setenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
    monkeypatch.setenv("GEMINI_API_KEY", key)
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    monkeypatch.setenv("AI_SERVICE_TOKEN", TOKEN)
    # The real GoogleModel/Google SDK runs over an entirely substituted HTTP
    # transport. No external connection or paid inference is possible here.
    monkeypatch.setattr(models, "ALLOW_MODEL_REQUESTS", True)
    monkeypatch.setattr(
        "service.main.create_client",
        lambda: httpx.AsyncClient(
            transport=httpx.MockTransport(handler), trust_env=False
        ),
    )


def test_gemini_native_structured_output_uses_server_key_and_preserves_contract(
    monkeypatch,
):
    calls = []

    def handler(request):
        assert request.url.host == "generativelanguage.googleapis.com"
        assert request.headers["x-goog-api-key"] == "synthetic-google-test-key"
        assert "key=" not in str(request.url)
        calls.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "name": "models/gemini-3.5-flash-lite",
                    "supportedGenerationMethods": ["generateContent"],
                },
            )
        body = json.loads(request.content)
        assert body["generationConfig"]["responseMimeType"] == "application/json"
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "role": "model",
                            "parts": [{"text": json.dumps(output())}],
                        },
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {
                    "promptTokenCount": 100,
                    "candidatesTokenCount": 80,
                    "totalTokenCount": 180,
                },
            },
        )

    configure(monkeypatch, handler)
    with TestClient(app) as client:
        assert client.get("/ready", headers=HEADERS).json()["ready"] is True
        result = client.post("/review", json=context(), headers=HEADERS)
        assert result.status_code == 200, result.text
        assert result.json()["provider"] == "gemini"
        assert result.json()["model"] == "gemini-3.5-flash-lite"
        assert result.json()["content"] == output()
        assert "synthetic-google-test-key" not in result.text
        assert len(calls) == 2


def test_gemini_missing_key_never_makes_a_provider_request(monkeypatch):
    def handler(request):
        pytest.fail("Missing-key requests must not contact Google")

    configure(monkeypatch, handler, key="")
    with TestClient(app) as client:
        assert client.get("/health").status_code == 200
        ready = client.get("/ready", headers=HEADERS).json()
        assert ready["provider"] == "gemini" and not ready["ready"]
        assert (
            client.post("/review", json=context(), headers=HEADERS).status_code == 503
        )


def test_gemini_quota_errors_are_actionable_without_retry_or_fallback(monkeypatch):
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(
            429,
            json={
                "error": {
                    "code": 429,
                    "message": "Synthetic quota exhausted",
                    "status": "RESOURCE_EXHAUSTED",
                }
            },
        )

    configure(monkeypatch, handler)
    with TestClient(app) as client:
        response = client.post("/review", json=context(), headers=HEADERS)
        assert response.status_code == 429, response.text
        assert "quota" in response.json()["detail"].lower()
        assert len(calls) == 1
