"""Browser test app: production routes with deterministic GitHub HTTP responses."""

import json
from pathlib import Path

import httpx2 as httpx

from app.dependency_scan import osv_client
from app.github_import import github_client
from app.main import create_app

app = create_app()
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
