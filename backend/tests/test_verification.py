import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import httpx2 as httpx
import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.main import create_app
from app.source_analysis import analyze_zip
from app.verification import (
    VerificationInput,
    VerificationResult,
    VerificationRun,
    execute_verification,
    target_urls,
    verification_client,
)
from app.verification_lab import OTHER_TOKEN, OWNER_TOKEN, RECORD
from app.verification_lab import app as lab_app
from tests.test_checks import response

FIXTURE = Path(__file__).parents[1] / "examples" / "verification-lab-source.zip"
OWNER = "disposable-owner-token-2026"
OTHER = "disposable-other-token-2026"
MARKER = "private-synthetic-marker-2026"


@pytest.fixture
def anyio_backend():
    return "asyncio"


def payload(report=None):
    report = report or analyze_zip(FIXTURE.read_bytes(), "lab.zip")
    endpoint = next(
        e for e in report.endpoints if e.path == "/vulnerable/records/{record_id}"
    )
    return {
        "request_id": str(uuid4()),
        "authorized": True,
        "isolated_read_only_lab": True,
        "expected_private": True,
        "source_sha256": report.sha256,
        "endpoint_id": endpoint.id,
        "target_origin": "http://127.0.0.1:8013",
        "path_values": {"record_id": "1"},
        "owner_token": OWNER,
        "other_token": OTHER,
        "private_marker": MARKER,
    }


def handler(mode, seen):
    def handle(request):
        seen.append(request)
        token = request.headers.get("authorization")
        if request.url.path.endswith("api-guardian-lab"):
            return response(
                200,
                json.dumps(
                    {
                        "api_guardian_lab": True,
                        "read_only": True,
                        "source_sha256": "0" * 64
                        if mode == "wrong-source"
                        else hashlib.sha256(FIXTURE.read_bytes()).hexdigest(),
                    }
                ).encode(),
            )
        if request.url.path == "/me":
            if not token:
                return response(401)
            return response(
                200,
                json.dumps(
                    {
                        "id": "a"
                        if token == "Bearer " + OWNER or mode == "same-identity"
                        else "b"
                    }
                ).encode(),
            )
        canary = json.dumps({"owner_id": "a", "guardian_canary": MARKER}).encode()
        if token == "Bearer " + OWNER:
            return response(200, b"{}" if mode == "wrong-marker" else canary)
        if mode == "redirect":
            return response(302, headers={"Location": "http://example.com"})
        if mode == "oversize":
            return response(200, b"x" * 32769)
        if mode == "timeout":
            raise httpx.ReadTimeout("synthetic failure")
        if mode == "different-data":
            return response(200, b'{"owner_id":"b","guardian_canary":"different"}')
        allowed = (
            mode == "anonymous"
            or mode == "cross-account"
            and token == "Bearer " + OTHER
            or mode == "invalid-token"
            and token
            and token != "Bearer " + OTHER
        )
        return response(200, canary) if allowed else response(403)

    return handle


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("mode", "expected"),
    [
        ("cross-account", "demonstrated"),
        ("anonymous", "demonstrated"),
        ("invalid-token", "demonstrated"),
        ("protected", "not_reproduced"),
        ("different-data", "inconclusive"),
        ("redirect", "inconclusive"),
        ("oversize", "inconclusive"),
        ("timeout", "inconclusive"),
        ("wrong-source", "inconclusive"),
        ("same-identity", "inconclusive"),
        ("wrong-marker", "inconclusive"),
    ],
)
async def test_controls_evidence_and_conservative_outcomes(mode, expected):
    body = VerificationInput(**payload())
    result = VerificationResult(
        id=str(body.request_id),
        endpoint_id=body.endpoint_id,
        source_sha256=body.source_sha256,
        target_origin=body.target_origin,
        status="running",
        started_at=datetime.now(UTC).isoformat(),
    )
    seen = []
    async with httpx.AsyncClient(
        transport=httpx.MockTransport(handler(mode, seen)),
        follow_redirects=False,
        trust_env=False,
    ) as client:
        result = await execute_verification(
            client,
            body,
            result,
            body.target_origin + "/vulnerable/records/1",
            body.target_origin + "/me",
        )
    assert result.status == expected
    assert len(seen) <= 8
    assert all(r.method == "GET" and r.url.host == "127.0.0.1" for r in seen)
    assert not any(
        secret in result.model_dump_json() for secret in [OWNER, OTHER, MARKER]
    )
    if mode == "wrong-source":
        assert len(seen) == 1 and "authorization" not in seen[0].headers
    if mode == "cross-account":
        assert (
            next(
                o.outcome
                for o in result.observations
                if o.test == "cross_account_access"
            )
            == "demonstrated"
        )
    if mode == "oversize":
        assert max(r.bytes_inspected for r in result.requests) == 32768


@pytest.mark.parametrize(
    "updates",
    [
        {"target_origin": "https://github.com"},
        {"target_origin": "http://localhost:8013"},
        {"target_origin": "http://127.0.0.1:8000"},
        {"target_origin": "http://127.0.0.1:8013/path"},
        {"identity_path": "//elsewhere/me"},
        {"identity_path": "/logout"},
        {"path_values": {"record_id": "../secret"}},
        {"path_values": {"record_id": "%2fetc"}},
        {"query_values": {"api_key": "nope"}},
        {"identity_path": "/" + OWNER},
    ],
)
def test_targets_cannot_escape_enabled_lab(updates):
    report = analyze_zip(FIXTURE.read_bytes(), "lab.zip")
    body = VerificationInput(**(payload(report) | updates))
    endpoint = next(e for e in report.endpoints if e.id == body.endpoint_id)
    with pytest.raises(ValueError):
        target_urls(body, endpoint)


@pytest.mark.anyio
@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/records/1", "not_reproduced"),
        ("/vulnerable/records/1", "demonstrated"),
        ("/anonymous/records/1", "demonstrated"),
        ("/broken-token/records/1", "demonstrated"),
    ],
)
async def test_trusted_lab_real_controls_and_protected_vulnerable_routes(
    path, expected
):
    body = VerificationInput(
        **(
            payload()
            | {
                "owner_token": OWNER_TOKEN,
                "other_token": OTHER_TOKEN,
                "private_marker": RECORD["guardian_canary"],
            }
        )
    )
    result = VerificationResult(
        id=str(body.request_id),
        endpoint_id=body.endpoint_id,
        source_sha256=body.source_sha256,
        target_origin=body.target_origin,
        status="running",
        started_at=datetime.now(UTC).isoformat(),
    )
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=lab_app)) as client:
        result = await execute_verification(
            client, body, result, body.target_origin + path, body.target_origin + "/me"
        )
    assert result.controls_passed
    assert result.status == expected


def test_owner_scoped_persistence_idempotency_cooldown_and_redaction(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'verification.db'}")
    seen = []

    async def mock_client():
        async with httpx.AsyncClient(
            transport=httpx.MockTransport(handler("cross-account", seen))
        ) as client:
            yield client

    app.dependency_overrides[verification_client] = mock_client
    with TestClient(app) as client:
        client.headers["X-API-Guardian"] = "1"
        client.post(
            "/auth/register",
            json={"username": "owner", "password": "test-password-123"},
        )
        project_id = client.post("/projects", json={"name": "Lab"}).json()["id"]
        url = f"/projects/{project_id}/verifications"
        report = client.put(
            f"/projects/{project_id}/source-analysis", content=FIXTURE.read_bytes()
        ).json()
        body = payload(analyze_zip(FIXTURE.read_bytes(), "lab.zip"))
        assert report["sha256"] == body["source_sha256"]
        result = client.post(url, json=body)
        assert result.status_code == 200, result.text
        assert result.json()["status"] == "demonstrated"
        assert client.post(url, json=body).json() == result.json()
        assert len(seen) == 8
        assert (
            client.post(url, json=body | {"request_id": str(uuid4())}).status_code
            == 429
        )
        assert client.post(url, json=body | {"owner_token": OTHER}).status_code == 422
        assert client.post(url, json=body | {"authorized": False}).status_code == 422
        invalid = client.post(
            url, json=body | {"owner_token": "secret credential with spaces"}
        )
        assert invalid.status_code == 422
        assert "secret credential" not in invalid.text
        assert (
            client.post(url, json=body | {"source_sha256": "0" * 64}).status_code == 409
        )
        assert client.get(url).json() == [result.json()]
        with Session(app.state.engine) as session:
            stored = session.exec(select(VerificationRun)).one()
            assert not any(
                secret in stored.model_dump_json() for secret in [OWNER, OTHER, MARKER]
            )
        client.post("/auth/logout")
        client.post(
            "/auth/register",
            json={"username": "outsider", "password": "test-password-123"},
        )
        assert client.get(url).status_code == 404
        assert client.post(url, json=body).status_code == 404
        client.post("/auth/logout")
        client.post(
            "/auth/login", json={"username": "owner", "password": "test-password-123"}
        )
        client.put(
            f"/projects/{project_id}/source-analysis",
            content=FIXTURE.read_bytes() + b"changed",
        )
        assert client.get(url).json() == []
        client.delete(f"/projects/{project_id}")
        with Session(app.state.engine) as session:
            assert session.exec(select(VerificationRun)).all() == []
