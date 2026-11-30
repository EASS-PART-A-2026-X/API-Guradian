"""Browser test app: production routes with deterministic GitHub HTTP responses."""

import json
import os
import re
from pathlib import Path

import httpx2 as httpx

from app.ai_reviews import ai_client
from app.dependency_scan import osv_client
from app.github_import import github_client
from app.main import create_app

app = create_app()

# Test-only AI HTTP substitute. Production never installs this override or token.
os.environ["AI_SERVICE_TOKEN"] = "browser-test-local-ai-secret-" + "x" * 40
os.environ["AI_SERVICE_URL"] = "http://127.0.0.1:8001"
os.environ["AI_PROVIDER"] = "gemini"
os.environ["GEMINI_MODEL"] = "offline-browser-model"


def ai_handler(request):
    if request.url.path == "/ready":
        return httpx.Response(
            200,
            stream=Body(
                json.dumps(
                    {
                        "ready": True,
                        "provider": "gemini",
                        "model": "offline-browser-model",
                    }
                ).encode()
            ),
        )
    context = json.loads(request.content)
    ref = {
        **context["evidence"][0],
        "explanation": "The operation receives request input. Review its validation before trusting it.",
    }
    value = {
        "protocol_version": "1",
        "prompt_version": "guardian-review-v1",
        "model": "offline-browser-model",
        "provider": "gemini",
        "input_tokens": 100,
        "output_tokens": 100,
        "content": {
            "summary": "Review the operation before trusting request input.",
            "assessment": "needs_context",
            "explanation": "This synthetic AI response exercises the browser and storage flow; it is not a real model assessment.",
            "walkthrough": [ref],
            "risk": "Caller input may reach a sensitive operation without adequate validation.",
            "suggestions": [
                {
                    **ref,
                    "title": "Validate the boundary",
                    "steps": ["Check the expected input and authorization policy."],
                    "illustrative_code": "",
                }
            ],
            "verification_steps": [
                "Test rejection of invalid input in an authorized environment."
            ],
            "limitations": ["Runtime exploitability has not been tested."],
        },
    }
    return httpx.Response(200, stream=Body(json.dumps(value).encode()))


async def mock_ai():
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(ai_handler), trust_env=False
    ) as client:
        yield client


app.dependency_overrides[ai_client] = mock_ai


@app.middleware("http")
async def isolate_browser_clients(request, call_next):
    # This app runs only under the browser test runner, with a temporary database.
    # Preserve the real per-client throttle while separating independent tests.
    identity = request.headers.get("X-Guardian-Test-Client", "")
    if re.fullmatch(r"[a-f0-9-]{36}", identity):
        request.scope["client"] = ("browser-" + identity, 0)
    return await call_next(request)


COMMIT = "a" * 40
ARCHIVE = (
    Path(__file__).resolve().parents[2] / "frontend/tests/fixtures/python-project.zip"
)


class Body(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def handler(request):
    url = str(request.url)
    if url == "https://api.github.com/repos/api-guardian-test/python-project":
        data = json.dumps({"private": False, "default_branch": "main"}).encode()
    elif url.startswith(
        "https://api.github.com/repos/api-guardian-test/python-project/commits/"
    ):
        data = COMMIT.encode()
    elif (
        url
        == f"https://codeload.github.com/api-guardian-test/python-project/zip/{COMMIT}"
    ):
        data = ARCHIVE.read_bytes()
    else:
        return httpx.Response(404, stream=Body(b""))
    return httpx.Response(200, stream=Body(data))


async def mock_github():
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False, trust_env=False
    ) as client:
        yield client


app.dependency_overrides[github_client] = mock_github


def osv_handler(request):
    if request.url.path == "/v1/querybatch":
        queries = json.loads(request.content)["queries"]
        return httpx.Response(
            200,
            stream=Body(
                json.dumps(
                    {
                        "results": [
                            {"vulns": [{"id": "GHSA-fixture-0001"}]}
                            if q["package"]["name"] == "flask"
                            and q["version"] == "0.12.2"
                            else {}
                            for q in queries
                        ]
                    }
                ).encode()
            ),
        )
    if request.url.path == "/v1/vulns/GHSA-fixture-0001":
        return httpx.Response(
            200,
            stream=Body(
                json.dumps(
                    {
                        "id": "GHSA-fixture-0001",
                        "summary": "Synthetic advisory used only by browser tests.",
                        "database_specific": {"severity": "HIGH"},
                        "affected": [
                            {
                                "package": {"name": "flask", "ecosystem": "PyPI"},
                                "ranges": [
                                    {
                                        "type": "ECOSYSTEM",
                                        "events": [
                                            {"introduced": "0"},
                                            {"fixed": "1.0"},
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ).encode()
            ),
        )
    return httpx.Response(404, stream=Body(b"{}"))


async def mock_osv():
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(osv_handler),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        yield client


app.dependency_overrides[osv_client] = mock_osv
