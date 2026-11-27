import io
import json
import zipfile

import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.github_import import GitHubInput, github_client
from app.main import create_app

COMMIT = "a" * 40


def archive(filename="sample/app.py"):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr(
            filename,
            "from flask import Flask\napp=Flask(__name__)\n@app.get('/users')\ndef users(): return []\n",
        )
    return output.getvalue()


class Body(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def response(status=200, data=b"", headers=None):
    return httpx.Response(status, stream=Body(data), headers=headers)


@pytest.fixture
def github(tmp_path):
    state = {"requests": [], "mode": "success"}

    def handler(request):
        state["requests"].append(request)
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        url = str(request.url)
        if state["mode"] == "timeout":
            raise httpx.ReadTimeout("slow", request=request)
        if state["mode"] == "not_found":
            return response(404)
        if state["mode"] == "rate_limit":
            return response(403)
        if state["mode"] == "redirect":
            return response(302, headers={"Location": "http://127.0.0.1/private"})
        if "/commits/" in url:
            assert request.headers["accept"] == "application/vnd.github.sha"
            return response(
                data=b"broken-sha" if state["mode"] == "bad_commit" else COMMIT.encode()
            )
        if request.url.host == "codeload.github.com":
            if state["mode"] == "oversize":
                return response(data=b"x" * (10 * 1024 * 1024 + 1))
            return response(
                data=archive("../app.py")
                if state["mode"] == "unsafe_zip"
                else archive()
            )
        assert url == "https://api.github.com/repos/example/api"
        return response(
            data=json.dumps(
                {"private": state["mode"] == "private", "default_branch": "main"}
            ).encode()
        )

    app = create_app(f"sqlite:///{(tmp_path / 'github.db').as_posix()}")

    async def mock_client():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler),
            follow_redirects=False,
            trust_env=False,
        ) as client:
            yield client

    app.dependency_overrides[github_client] = mock_client
    with TestClient(app) as client:
        client.headers["X-API-Guardian"] = "1"
        assert (
            client.post(
                "/auth/register",
                json={"username": "github_owner", "password": "test-password-123"},
            ).status_code
            == 201
        )
        project = client.post("/projects", json={"name": "GitHub source"}).json()
        yield client, project["id"], state


@pytest.mark.parametrize(
    "repository",
    [
        "example/api",
        "https://github.com/example/api",
        "https://github.com/example/api.git",
    ],
)
def test_repository_inputs_normalize(repository):
    assert GitHubInput(repository=repository).repository == "example/api"


@pytest.mark.parametrize(
    "repository",
    [
        "http://github.com/example/api",
        "https://127.0.0.1/example/api",
        "https://github.com.evil.test/example/api",
        "https://github.com@evil.test/example/api",
        "https://secret@github.com/example/api",
        "https://github.com/example/api?token=secret",
        "example/../api",
        "example/api/tree/main",
        "git@github.com:example/api.git",
    ],
)
def test_external_urls_and_navigation_rejected(repository):
    with pytest.raises(ValidationError):
        GitHubInput(repository=repository)


def test_github_import_pins_commit_saves_source_and_zip_can_replace_it(github):
    client, project_id, state = github
    path = f"/projects/{project_id}"
    imported = client.post(
        path + "/github-import",
        json={"repository": "https://github.com/example/api.git"},
    )
    assert imported.status_code == 200, imported.text
    report = imported.json()
    assert report["github"] == {
        "repository": "example/api",
        "ref": "main",
        "commit": COMMIT,
    }
    assert report["endpoints"][0]["path"] == "/users"
    assert (
        str(state["requests"][-1].url)
        == f"https://codeload.github.com/example/api/zip/{COMMIT}"
    )
    assert client.get(path + "/source-analysis").json() == report
    source = client.get(
        path + "/source-file",
        params={"file": "sample/app.py", "sha256": report["sha256"]},
    )
    assert source.status_code == 200
    assert "def users()" in source.json()["content"]
    branch = client.post(
        path + "/github-import",
        json={"repository": "example/api", "ref": "feature/security"},
    )
    assert branch.status_code == 200
    assert branch.json()["github"]["ref"] == "feature/security"
    assert "/commits/feature%2Fsecurity" in str(state["requests"][-2].url)
    uploaded = client.put(path + "/source-analysis", content=archive())
    assert uploaded.status_code == 200
    assert uploaded.json()["github"] is None
    count = len(state["requests"])
    client.post("/auth/logout")
    assert (
        client.post(
            path + "/github-import", json={"repository": "example/api"}
        ).status_code
        == 401
    )
    client.post(
        "/auth/register",
        json={"username": "other_owner", "password": "test-password-123"},
    )
    assert (
        client.post(
            path + "/github-import", json={"repository": "example/api"}
        ).status_code
        == 404
    )
    assert len(state["requests"]) == count


@pytest.mark.parametrize(
    "mode,status",
    [
        ("not_found", 422),
        ("rate_limit", 429),
        ("redirect", 502),
        ("timeout", 504),
        ("bad_commit", 502),
        ("private", 422),
        ("unsafe_zip", 422),
        ("oversize", 422),
    ],
)
def test_failed_import_preserves_previous_report_and_source(github, mode, status):
    client, project_id, state = github
    path = f"/projects/{project_id}"
    saved = client.put(path + "/source-analysis", content=archive()).json()
    state["mode"] = mode
    result = client.post(path + "/github-import", json={"repository": "example/api"})
    assert result.status_code == status, result.text
    assert client.get(path + "/source-analysis").json() == saved
    assert (
        client.get(
            path + "/source-file",
            params={"file": "sample/app.py", "sha256": saved["sha256"]},
        ).status_code
        == 200
    )
    assert all(
        r.url.host in {"api.github.com", "codeload.github.com"}
        for r in state["requests"]
    )
