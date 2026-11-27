import json
from datetime import UTC, datetime

import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.dependency_inventory import inventory
from app.dependency_scan import DependencyLease, osv_client, perform_scan
from app.main import create_app
from app.source_analysis import SourceAnalysis, analyze_upload, analyze_zip
from tests.test_checks import response
from tests.test_source_analysis import archive

SOURCE = "from fastapi import FastAPI\napp=FastAPI()\n@app.get('/items')\ndef items():return []\n"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def report():
    return analyze_zip(
        archive(
            {
                "repo/app.py": SOURCE,
                "repo/requirements.txt": "Flask==0.12.2\nrequests>=2\n",
            }
        ),
        "source.zip",
    )


def test_inventory_exact_unresolved_transitive_and_original_locations():
    files = {
        "repo/requirements.txt": "# comment\r\nFlask==0.12.2\r\nrequests>=2\r\n-r other.txt\r\nsecret @ https://user:password@example.com/file\r\n",
        "repo/pyproject.toml": '[project]\ndependencies=["Flask==0.12.2", "fastapi>=0.100"]\n',
        "repo/uv.lock": 'version=1\n[[package]]\nname="django"\nversion="2.2"\nsource={registry="https://pypi.org/simple"}\n[[package]]\nname="private"\nversion="1.0"\nsource={editable="."}\n',
        "repo/package.json": json.dumps(
            {"dependencies": {"lodash": "^4.0.0", "express": "4.17.1"}}
        ),
        "repo/package-lock.json": json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    "node_modules/express": {"version": "4.17.1"},
                    "node_modules/@scope/transitive": {"version": "1.2.3"},
                    "node_modules/local": {"version": "1.0", "link": True},
                },
            }
        ),
        "repo/pnpm-lock.yaml": "lockfileVersion: 9\n",
    }
    result = inventory(files)
    flask = next(p for p in result.packages if p.name == "flask")
    assert flask.version == "0.12.2"
    assert len(flask.locations) == 2 and flask.locations[1].line == 2
    assert (
        next(p for p in result.packages if p.name == "@scope/transitive").ecosystem
        == "npm"
    )
    assert next(p for p in result.packages if p.name == "django").version == "2.2"
    assert all(
        next(p for p in result.packages if p.name == name).version is None
        for name in ["private", "secret", "requests", "lodash", "local"]
    )
    assert "password@example" not in result.model_dump_json()
    assert any("not yet parsed" in n for n in result.notices)


def test_manifests_retained_without_executing_or_counting_as_python():
    data = archive(
        {
            "repo/app.py": SOURCE,
            "repo/requirements.txt": "Flask==0.12.2\n",
            "repo/.venv/requirements.txt": "ignored==1.0",
            "repo/package.json": "not json",
        }
    )
    result, files = analyze_upload(data, "source.zip")
    assert result.python_files == 1 and len(result.dependencies.manifests) == 2
    assert files["repo/requirements.txt"] == "Flask==0.12.2\n"
    assert len(result.dependencies.packages) == 1
    assert any("not be fully parsed" in n for n in result.dependencies.notices)


def test_npm_shorthand_is_not_exact_and_unresolved_locations_are_not_invented():
    result = inventory(
        {"package.json": '{"dependencies":{"express":"4.17","\\u0066lask":"1.2.3"}}'}
    )
    assert next(p for p in result.packages if p.name == "express").version is None
    escaped = next(p for p in result.packages if p.name == "flask")
    assert escaped.version == "1.2.3" and not escaped.locations
    assert any("no line is claimed" in notice for notice in result.notices)


def mock_osv(seen, mode="normal"):
    def handler(request):
        seen.append(request)
        assert request.url.host == "api.osv.dev"
        assert (
            "authorization" not in request.headers and "cookie" not in request.headers
        )
        if request.method == "POST":
            queries = json.loads(request.content)["queries"]
            assert queries == [
                {"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "0.12.2"}
            ]
            if mode == "failure":
                return response(503)
            if mode == "bad-id":
                return response(
                    200, b'{"results":[{"vulns":[{"id":"../../outside"}]}]}'
                )
            if mode == "no-matches":
                return response(200, b'{"results":[{}]}')
            return response(
                200,
                json.dumps(
                    {
                        "results": [
                            {
                                "vulns": [{"id": "GHSA-test-advisory"}],
                                **(
                                    {"next_page_token": "next"}
                                    if mode == "pagination"
                                    else {}
                                ),
                            }
                        ]
                    }
                ).encode(),
            )
        if mode == "details-fail":
            return response(503)
        return response(
            200,
            json.dumps(
                {
                    "id": "GHSA-test-advisory",
                    "summary": "Synthetic advisory for testing",
                    "aliases": ["CVE-2020-0000"],
                    "modified": datetime.now(UTC).isoformat(),
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {
                            "package": {"name": "Flask", "ecosystem": "PyPI"},
                            "ranges": [
                                {
                                    "type": "ECOSYSTEM",
                                    "events": [{"introduced": "0"}, {"fixed": "1.0"}],
                                }
                            ],
                        },
                        {
                            "package": {"name": "unrelated", "ecosystem": "PyPI"},
                            "ranges": [
                                {"type": "ECOSYSTEM", "events": [{"fixed": "99.0"}]}
                            ],
                        },
                    ],
                    **({"withdrawn": "2020-01-01"} if mode == "withdrawn" else {}),
                }
            ).encode(),
        )

    return handler


@pytest.mark.anyio
@pytest.mark.parametrize(
    "mode", ["normal", "pagination", "details-fail", "no-matches", "withdrawn"]
)
async def test_osv_scoped_queries_known_matches_and_partial_results(mode):
    seen = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(mock_osv(seen, mode))
    ) as client:
        result = await perform_scan(client, report())
    assert result.queried_packages == 1 and result.unresolved_packages == 1
    assert result.status == (
        "partial" if mode in {"pagination", "details-fail"} else "complete"
    )
    if mode in {"no-matches", "withdrawn"}:
        assert not result.advisories
    else:
        advisory = result.advisories[0]
        assert advisory.fixed_versions == ([] if mode == "details-fail" else ["1.0"])
        assert advisory.severity == ("unknown" if mode == "details-fail" else "high")
    assert "repo/app.py" not in b"".join(r.content for r in seen).decode()


@pytest.mark.anyio
async def test_unresolved_only_never_contacts_osv_and_bad_ids_are_rejected():
    analysis = report()
    analysis.dependencies = inventory({"requirements.txt": "flask>=1\n"})
    seen = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(mock_osv(seen))
    ) as client:
        result = await perform_scan(client, analysis)
    assert result.status == "not_checked" and not seen
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(mock_osv(seen, "bad-id"))
    ) as client:
        with pytest.raises(ValueError):
            await perform_scan(client, report())
    assert len(seen) == 1


def test_dependency_scan_ownership_persistence_staleness_failure_and_cleanup(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'dependencies.db'}")
    seen = []
    mode = ["normal"]

    async def client_override():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(mock_osv(seen, mode[0]))
        ) as client:
            yield client

    app.dependency_overrides[osv_client] = client_override

    def unlock():
        with Session(app.state.engine) as session:
            lease = session.get(DependencyLease, project_id)
            lease.started = 0
            session.add(lease)
            session.commit()

    with TestClient(app) as client:
        client.headers["X-API-Guardian"] = "1"
        client.post(
            "/auth/register",
            json={"username": "owner", "password": "test-password-123"},
        )
        project_id = client.post("/projects", json={"name": "Dependencies"}).json()[
            "id"
        ]
        source = f"/projects/{project_id}/source-analysis"
        scan = f"/projects/{project_id}/dependency-scan"
        uploaded = client.put(
            source,
            content=archive(
                {
                    "repo/app.py": SOURCE,
                    "repo/requirements.txt": "Flask==0.12.2\nrequests>=2\n",
                }
            ),
        ).json()
        body = {"source_sha256": uploaded["sha256"], "allow_package_lookup": True}
        assert (
            client.post(scan, json=body | {"allow_package_lookup": False}).status_code
            == 422
        )
        result = client.post(scan, json=body)
        assert result.status_code == 200, result.text
        saved = result.json()["dependency_scan"]
        assert saved["advisories"][0]["severity"] == "high"
        assert client.get(source).json()["dependency_scan"] == saved
        assert client.post(scan, json=body).status_code == 429
        unlock()
        mode[0] = "failure"
        assert client.post(scan, json=body).status_code == 502
        assert client.get(source).json()["dependency_scan"] == saved
        client.post("/auth/logout")
        client.post(
            "/auth/register",
            json={"username": "outsider", "password": "test-password-123"},
        )
        assert client.post(scan, json=body).status_code == 404
        assert (
            client.get(
                f"/projects/{project_id}/source-file",
                params={"file": "repo/requirements.txt", "sha256": uploaded["sha256"]},
            ).status_code
            == 404
        )
        client.post("/auth/logout")
        client.post(
            "/auth/login", json={"username": "owner", "password": "test-password-123"}
        )
        replacement = client.put(source, content=archive({"app.py": SOURCE})).json()
        assert replacement["dependency_scan"] is None
        assert client.post(scan, json=body).status_code == 409
        client.delete(f"/projects/{project_id}")
        with Session(app.state.engine) as session:
            assert session.get(DependencyLease, project_id) is None


def test_source_replaced_while_lookup_runs_is_not_overwritten(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'race.db'}")
    replacement = report().model_copy(update={"sha256": "b" * 64})

    def race(request):
        with Session(app.state.engine) as session:
            saved = session.get(SourceAnalysis, 1)
            saved.report_json = replacement.model_dump_json()
            session.add(saved)
            session.commit()
        return response(200, b'{"results":[{}]}')

    async def override():
        async with httpx.AsyncClient(transport=httpx.MockTransport(race)) as client:
            yield client

    app.dependency_overrides[osv_client] = override
    with TestClient(app) as client:
        client.headers["X-API-Guardian"] = "1"
        client.post(
            "/auth/register",
            json={"username": "owner", "password": "test-password-123"},
        )
        client.post("/projects", json={"name": "Race"})
        source = "/projects/1/source-analysis"
        saved = client.put(
            source,
            content=archive({"app.py": SOURCE, "requirements.txt": "Flask==0.12.2"}),
        ).json()
        result = client.post(
            "/projects/1/dependency-scan",
            json={"source_sha256": saved["sha256"], "allow_package_lookup": True},
        )
        assert result.status_code == 409
        assert client.get(source).json()["sha256"] == "b" * 64


@pytest.mark.anyio
async def test_inventory_and_query_caps_are_reported_without_installation():
    analysis = report()
    analysis.dependencies = inventory(
        {"requirements.txt": "\n".join(f"package-{i}==1.0" for i in range(510))}
    )
    assert len(analysis.dependencies.packages) == 500
    assert any("limited to 500" in n for n in analysis.dependencies.notices)
    sizes = []

    def handler(request):
        queries = json.loads(request.content)["queries"]
        sizes.append(len(queries))
        return response(200, json.dumps({"results": [{} for _ in queries]}).encode())

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        result = await perform_scan(client, analysis)
    assert sizes == [100] and result.status == "partial"
    assert any("100 exact" in n for n in result.notices)


@pytest.mark.anyio
@pytest.mark.parametrize(
    "reply",
    [
        response(302, headers={"Location": "https://example.com"}),
        response(200, b"x" * (1024 * 1024 + 1)),
        response(200, b'{"results":[]}'),
    ],
)
async def test_redirect_oversize_and_incomplete_batches_are_rejected(reply):
    calls = []

    def handler(request):
        calls.append(request)
        return reply

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False
    ) as client:
        with pytest.raises(ValueError):
            await perform_scan(client, report())
    assert len(calls) == 1 and calls[0].url.host == "api.osv.dev"
