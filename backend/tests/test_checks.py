import json
from datetime import UTC, datetime
from uuid import uuid4

import anyio
import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select as sqlalchemy_select
from sqlmodel import Session

from app.checks import (
    CheckResult,
    EndpointCheck,
    build_target,
    execute_checks,
    probe_client,
)
from app.inventory import Endpoint
from app.main import create_app


@pytest.fixture
def anyio_backend():
    return "asyncio"


def endpoint(path="/data", security=None):
    security = [] if security is None else security
    return Endpoint(
        method="GET",
        path=path,
        summary="",
        description="",
        operation_id="",
        tags=[],
        deprecated=False,
        security=security,
        allows_anonymous=not security,
        parameters=[],
        request_body=None,
        responses={"200": {"description": "Data"}},
        findings=[],
    )


class BodyStream(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def response(status, data=b"{}", headers=None):
    return httpx.Response(
        status,
        headers={
            "Content-Type": "application/json",
            "X-Content-Type-Options": "nosniff",
            **(headers or {}),
        },
        stream=BodyStream(data),
    )


async def execute(handler, operation=None):
    operation = operation or endpoint()
    result = CheckResult(
        id=str(uuid4()),
        method="GET",
        path=operation.path,
        target_url="http://127.0.0.1:5000/data",
        source_sha256="test",
        started_at=datetime.now(UTC).isoformat(),
        status="running",
    )
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler), follow_redirects=False, trust_env=False
    ) as client:
        return await execute_checks(client, operation, result.target_url, result)


@pytest.mark.anyio
async def test_real_rule_logic_reports_fields_without_saving_response_secrets_or_cookies():
    requests = []

    def handler(request):
        requests.append(request)
        assert "authorization" not in request.headers
        assert "cookie" not in request.headers
        return response(
            200,
            b'{"users":[{"password":"should-never-persist-this"}]}',
            {"Set-Cookie": "lab_session=private; Path=/"},
        )

    result = await execute(handler)
    assert result.status == "risk_found"
    assert len(requests) == 2
    assert result.requests[0].status_code == 200
    field_check = next(
        check for check in result.checks if check.rule == "sensitive-fields"
    )
    assert "$.users[0].password" in field_check.evidence
    assert "should-never-persist-this" not in result.model_dump_json()
    assert "lab_session" not in result.model_dump_json()


@pytest.mark.anyio
async def test_protected_endpoint_can_pass_the_tested_checks_and_cors_reflection_is_reported():
    result = await execute(lambda _: response(401), endpoint(security=[{"bearer": []}]))
    assert result.status == "checks_passed"
    assert (
        next(check for check in result.checks if check.rule == "authentication").outcome
        == "passed"
    )
    assert (
        next(
            check for check in result.checks if check.rule == "sensitive-fields"
        ).outcome
        == "not_applicable"
    )

    def reflected(request):
        return response(
            200,
            headers={
                "Access-Control-Allow-Origin": request.headers.get(
                    "origin", "https://trusted.invalid"
                ),
                "Access-Control-Allow-Credentials": "true",
            },
        )

    result = await execute(reflected)
    assert (
        next(check for check in result.checks if check.rule == "cors").outcome == "risk"
    )


@pytest.mark.anyio
async def test_redirect_unreachable_and_large_responses_never_become_blanket_passes():
    seen = []

    def redirect(request):
        seen.append(str(request.url))
        return response(
            302, headers={"Location": "http://169.254.169.254/latest/meta-data"}
        )

    result = await execute(redirect)
    assert result.status == "inconclusive"
    assert len(seen) == 2 and all(
        url.startswith("http://127.0.0.1:5000/") for url in seen
    )

    def unreachable(request):
        raise httpx.ConnectError("offline", request=request)

    result = await execute(unreachable)
    assert result.status == "inconclusive"
    assert len(result.requests) == 1
    result = await execute(lambda _: response(200, b"x" * 100_000))
    assert result.status == "inconclusive"
    assert result.requests[0].truncated
    assert result.requests[0].body_bytes_inspected == 32_768


@pytest.mark.parametrize(
    "base,path",
    [
        ("http://example.com", "/data"),
        ("http://169.254.169.254", "/data"),
        ("http://127.0.0.1:9000", "/data"),
        ("http://127.0.0.1:5000", "/createdb"),
        ("http://127.0.0.1:5000", "/reset/all"),
        ("http://127.0.0.1:5000", "/../admin"),
        ("http://127.0.0.1:5000", "/%252e%252e/admin"),
        ("http://127.0.0.1:5000", "/data?key=value"),
    ],
)
def test_target_boundaries(base, path):
    with pytest.raises(ValueError):
        build_target(base, endpoint(path), {})


@pytest.mark.anyio
async def test_slow_body_is_stopped_by_the_total_request_budget():
    class SlowStream(httpx.AsyncByteStream):
        async def __aiter__(self):
            await anyio.sleep(10)
            yield b"{}"

    result = await execute(lambda _: httpx.Response(200, stream=SlowStream()))
    assert result.status == "inconclusive"
    assert len(result.requests) == 1
    assert result.requests[0].error is not None
    assert result.requests[0].elapsed_ms < 4000


def test_check_route_requires_ownership_authorization_and_is_idempotent(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'checks.db'}")
    calls = []

    def handler(request):
        calls.append(request)
        return response(200, b'{"password":"private-response-value"}')

    async def mock_client():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            yield client

    app.dependency_overrides[probe_client] = mock_client
    headers = {"X-API-Guardian": "1"}
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "Checks", "version": "1"},
        "paths": {"/data": {"get": {"responses": {"200": {"description": "Data"}}}}},
    }
    with TestClient(app, headers=headers) as owner:
        owner.post(
            "/auth/register",
            json={"username": "owner", "password": "checks-password-123"},
        )
        project = owner.post(
            "/projects", json={"name": "Lab", "base_url": "http://127.0.0.1:5000"}
        ).json()
        prefix = f"/projects/{project['id']}"
        assert (
            owner.put(
                prefix + "/specification",
                json={"filename": "api.json", "content": json.dumps(spec)},
            ).status_code
            == 200
        )
        body = {
            "request_id": str(uuid4()),
            "authorized": False,
            "method": "GET",
            "path": "/data",
            "values": {},
        }
        assert owner.post(prefix + "/checks", json=body).status_code == 422
        assert calls == []
        body["authorized"] = True
        first = owner.post(prefix + "/checks", json=body)
        assert first.status_code == 200, first.text
        assert first.json()["status"] == "risk_found"
        assert len(calls) == 2
        assert owner.post(prefix + "/checks", json=body).json() == first.json()
        assert len(calls) == 2
        assert (
            owner.post(
                prefix + "/checks", json={**body, "request_id": str(uuid4())}
            ).status_code
            == 429
        )
        assert owner.get(prefix + "/checks").json() == [first.json()]
        with Session(app.state.engine) as session:
            stored = session.exec(sqlalchemy_select(EndpointCheck)).scalar_one()
            assert "private-response-value" not in stored.result_json
        with TestClient(
            create_app(f"sqlite:///{tmp_path / 'checks.db'}"), headers=headers
        ) as other:
            other.post(
                "/auth/register",
                json={"username": "other", "password": "checks-password-123"},
            )
            assert other.get(prefix + "/checks").status_code == 404
            assert other.post(prefix + "/checks", json=body).status_code == 404
        assert len(calls) == 2
        spec["info"]["title"] = "Updated contract"
        owner.put(
            prefix + "/specification",
            json={"filename": "new.json", "content": json.dumps(spec)},
        )
        assert owner.get(prefix + "/checks").json() == []
        assert owner.delete(prefix).status_code == 204
        with Session(app.state.engine) as session:
            assert session.exec(sqlalchemy_select(EndpointCheck)).all() == []
