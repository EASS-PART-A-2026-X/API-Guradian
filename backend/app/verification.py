"""Level-5 read-only canary verification against explicitly enabled local labs."""

import hashlib
import json
import os
import re
import secrets
import time
from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import quote, urlencode, urlsplit
from uuid import UUID

import anyio
import httpx2 as httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator
from sqlalchemy import func
from sqlmodel import Field as Column
from sqlmodel import SQLModel, select

from app.auth import CurrentUser, DatabaseSession
from app.checks import MUTATING_PATH, local_origin
from app.source_analysis import Analysis, SourceAnalysis, SourceProjectId, owned

router = APIRouter()
MAX_BODY = 32768
LAB_PATH = "/.well-known/api-guardian-lab"
DEFAULT_LABS = "http://127.0.0.1:8013"
State = Literal["running", "demonstrated", "not_reproduced", "inconclusive"]
SELECTOR = r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*){0,8}$"


class VerificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    authorized: Literal[True]
    isolated_read_only_lab: Literal[True]
    expected_private: Literal[True]
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    endpoint_id: str = Field(pattern="^[a-f0-9]{20}$")
    target_origin: str = Field(max_length=200)
    path_values: dict[str, str] = Field(default_factory=dict, max_length=20)
    query_values: dict[str, str] = Field(default_factory=dict, max_length=20)
    identity_path: str = Field(default="/me", min_length=1, max_length=300)
    owner_token: SecretStr = Field(min_length=16, max_length=4096)
    other_token: SecretStr = Field(min_length=16, max_length=4096)
    private_marker: SecretStr = Field(min_length=16, max_length=128)
    identity_field: str = Field(default="id", pattern=SELECTOR)
    owner_field: str = Field(default="owner_id", pattern=SELECTOR)
    marker_field: str = Field(default="guardian_canary", pattern=SELECTOR)

    @field_validator("owner_token", "other_token")
    @classmethod
    def valid_token(cls, value):
        if any(ord(c) < 33 or ord(c) > 126 for c in value.get_secret_value()):
            raise ValueError("Use a bearer token without spaces or control characters")
        return value


class HTTPObservation(BaseModel):
    label: str
    url: str
    status_code: int | None = None
    bytes_inspected: int = 0
    elapsed_ms: int = 0
    error: str | None = None


class VerificationObservation(BaseModel):
    test: str
    outcome: Literal["demonstrated", "not_reproduced", "inconclusive"]
    detail: str


class VerificationResult(BaseModel):
    id: str
    endpoint_id: str
    source_sha256: str
    target_origin: str
    status: State
    started_at: str
    completed_at: str | None = None
    controls_passed: bool = False
    observations: list[VerificationObservation] = Field(default_factory=list)
    requests: list[HTTPObservation] = Field(default_factory=list)
    scope: str = "Read-only access to one declared-private synthetic canary record, using two supplied identities. Source/version matching is self-reported by the lab. SQL/RCE/file exploits and all other resources are outside this test."


class VerificationRun(SQLModel, table=True):
    __tablename__ = "verification_runs"
    id: str = Column(primary_key=True)
    project_id: int = Column(foreign_key="api_projects.id", index=True)
    source_sha256: str
    endpoint_id: str
    target_origin: str = Column(index=True)
    signature: str
    started_epoch: float
    result_json: str


def safe_path(path):
    if (
        not path.startswith("/")
        or path.startswith("//")
        or any(c in path for c in ("%", "\\", "?", "#"))
        or any(part in {".", ".."} for part in path.split("/"))
        or any(ord(c) < 33 for c in path)
        or MUTATING_PATH.search(path)
    ):
        raise ValueError(
            "Use a read-only absolute path without encodings, navigation, or query strings"
        )
    return path


def target_urls(body, endpoint):
    origin = local_origin(body.target_origin)
    parsed = urlsplit(body.target_origin)
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError(
            "The lab address must be an origin, without a path, query, or fragment"
        )
    enabled = {
        local_origin(item.strip())
        for item in os.getenv("VERIFICATION_ALLOWED_ORIGINS", DEFAULT_LABS).split(",")
        if item.strip()
    }
    if origin not in enabled:
        raise ValueError(
            "Enable this exact isolated lab origin in VERIFICATION_ALLOWED_ORIGINS on the backend first"
        )
    if endpoint.method != "GET" or endpoint.path_kind != "path":
        raise ValueError("Canary verification supports resolved GET operations only")
    path = endpoint.path
    pattern = r"\{([A-Za-z_]\w*)(?::[^}]+)?\}|<(?:(?:int|str|slug|uuid|path):)?([A-Za-z_]\w*)>"
    names = [match.group(1) or match.group(2) for match in re.finditer(pattern, path)]
    if set(names) != set(body.path_values):
        raise ValueError("Supply exactly the selected operation's path parameters")
    secrets_in_request = {
        body.owner_token.get_secret_value(),
        body.other_token.get_secret_value(),
        body.private_marker.get_secret_value(),
    }
    for value in body.path_values.values():
        if (
            not 1 <= len(value) <= 128
            or any(c in value for c in "/\\%?#")
            or value in {".", ".."}
            or any(ord(c) < 33 for c in value)
            or value in secrets_in_request
        ):
            raise ValueError(
                "Use simple synthetic path values, without secrets, navigation, or encoded separators"
            )
    path = re.sub(
        pattern,
        lambda m: quote(body.path_values[m.group(1) or m.group(2)], safe=""),
        path,
    )
    safe_path(path)
    identity = safe_path(body.identity_path)
    if any(secret in path or secret in identity for secret in secrets_in_request):
        raise ValueError(
            "Credentials and the private marker must not occur in request paths"
        )
    if identity == path or identity == LAB_PATH or path == LAB_PATH:
        raise ValueError(
            "Identity, private resource, and lab-attestation paths must be different"
        )
    for key, value in body.query_values.items():
        if (
            not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,79}", key)
            or len(value) > 300
            or re.search(
                r"token|password|secret|credential|authorization|cookie|api_key",
                key,
                re.IGNORECASE,
            )
            or value in secrets_in_request
        ):
            raise ValueError(
                "Query values must be bounded test data; credentials belong only in the bearer fields"
            )
    query = urlencode(body.query_values)
    return origin, origin + path + ("?" + query if query else ""), origin + identity


def select_value(data, selector):
    for key in selector.split("."):
        if not isinstance(data, dict) or key not in data:
            return None
        data = data[key]
    return data


def identity(value):
    return (
        str(value)
        if isinstance(value, (str, int))
        and not isinstance(value, bool)
        and 1 <= len(str(value)) <= 128
        else None
    )


def redacted_url(url):
    parts = urlsplit(url)
    return (
        parts.scheme
        + "://"
        + parts.netloc
        + parts.path
        + ("?<test-values-redacted>" if parts.query else "")
    )


async def get_json(client, url, token, label, result):
    item = HTTPObservation(label=label, url=redacted_url(url))
    started = time.monotonic()
    data = bytearray()
    try:
        with anyio.fail_after(2.5):
            client.cookies.clear()
            headers = {"Accept": "application/json", "Cache-Control": "no-cache"}
            if token:
                headers["Authorization"] = "Bearer " + token
            async with client.stream("GET", url, headers=headers) as response:
                item.status_code = response.status_code
                if response.headers.get("content-encoding", "identity") != "identity":
                    item.error = "Compressed response inspection is unsupported"
                    return None
                async for chunk in response.aiter_raw():
                    data.extend(chunk)
                    if len(data) > MAX_BODY:
                        item.error = "Response exceeds the inspection limit"
                        return None
                if not data:
                    return None
                try:
                    return json.loads(data)
                except (ValueError, UnicodeError):
                    item.error = "Response is not readable JSON"
                    return None
    except (httpx.HTTPError, TimeoutError):
        item.error = "Request failed or timed out"
        return None
    finally:
        item.elapsed_ms = int((time.monotonic() - started) * 1000)
        item.bytes_inspected = min(len(data), MAX_BODY)
        result.requests.append(item)


async def execute_verification(client, body, result, resource_url, identity_url):
    def finish(reason=None):
        if reason:
            result.observations.append(
                VerificationObservation(
                    test="controls", outcome="inconclusive", detail=reason
                )
            )
        outcomes = {item.outcome for item in result.observations}
        result.status = (
            "demonstrated"
            if "demonstrated" in outcomes
            else "inconclusive"
            if "inconclusive" in outcomes or not outcomes
            else "not_reproduced"
        )
        result.completed_at = datetime.now(UTC).isoformat()
        return result

    lab = await get_json(
        client, result.target_origin + LAB_PATH, None, "Lab attestation", result
    )
    if (
        result.requests[-1].status_code != 200
        or not isinstance(lab, dict)
        or lab.get("api_guardian_lab") is not True
        or lab.get("read_only") is not True
        or lab.get("source_sha256") != body.source_sha256
    ):
        return finish(
            "The target did not attest to an isolated read-only lab matching this source hash. No credentials were sent."
        )
    await get_json(client, identity_url, None, "Anonymous identity control", result)
    if result.requests[-1].status_code not in {401, 403}:
        return finish(
            "The identity endpoint did not reject anonymous access; identity controls are unresolved."
        )
    owner_data = await get_json(
        client,
        identity_url,
        body.owner_token.get_secret_value(),
        "Owner identity control",
        result,
    )
    owner_id = identity(select_value(owner_data, body.identity_field))
    if result.requests[-1].status_code != 200 or owner_id is None:
        return finish("The owner identity could not be authenticated and identified.")
    other_data = await get_json(
        client,
        identity_url,
        body.other_token.get_secret_value(),
        "Other identity control",
        result,
    )
    other_id = identity(select_value(other_data, body.identity_field))
    if (
        result.requests[-1].status_code != 200
        or other_id is None
        or other_id == owner_id
    ):
        return finish("Two different authenticated identities were not established.")
    owner_resource = await get_json(
        client,
        resource_url,
        body.owner_token.get_secret_value(),
        "Owner private-record control",
        result,
    )

    def matches(data):
        return (
            identity(select_value(data, body.owner_field)) == owner_id
            and select_value(data, body.marker_field)
            == body.private_marker.get_secret_value()
        )

    if result.requests[-1].status_code != 200 or not matches(owner_resource):
        return finish(
            "The owner response did not establish the expected owned synthetic private record and marker."
        )
    result.controls_passed = True
    owner_token = body.owner_token.get_secret_value()
    pieces = owner_token.split(".")
    invalid = (
        ".".join(
            [
                pieces[0],
                pieces[1],
                ("B" if pieces[2][0] == "A" else "A") + pieces[2][1:],
            ]
        )
        if len(pieces) == 3
        and all(re.fullmatch(r"[A-Za-z0-9_-]+", part) for part in pieces)
        else "guardian-invalid-" + secrets.token_urlsafe(24)
    )
    for test, token in [
        ("anonymous_access", None),
        ("cross_account_access", body.other_token.get_secret_value()),
        ("altered_credential_access", invalid),
    ]:
        data = await get_json(
            client, resource_url, token, test.replace("_", " ").title(), result
        )
        status = result.requests[-1].status_code
        if status == 200 and matches(data) and result.requests[-1].error is None:
            outcome = "demonstrated"
            detail = "The response exposed the owner-matching synthetic private canary to this unauthorized test identity, contrary to the declared private-record expectation. Response values are omitted."
        elif status in {401, 403, 404}:
            outcome = "not_reproduced"
            detail = "The request was rejected or concealed the record. This applies only to this credential, record, and request; it does not certify the endpoint."
        else:
            outcome = "inconclusive"
            detail = "The response did not establish either a matching private-record exposure or a recognized denial."
        result.observations.append(
            VerificationObservation(test=test, outcome=outcome, detail=detail)
        )
    return finish()


async def verification_client():
    async with httpx.AsyncClient(
        timeout=2.5, follow_redirects=False, trust_env=False
    ) as client:
        yield client


def current_analysis(project_id, session, user):
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    if saved is None:
        raise HTTPException(409, "Import source before running verification")
    return Analysis.model_validate_json(saved.report_json)


@router.get("/projects/{project_id}/verifications")
def list_verifications(
    project_id: SourceProjectId,
    session: DatabaseSession,
    user: CurrentUser,
    endpoint_id: str | None = None,
) -> list[VerificationResult]:
    analysis = current_analysis(project_id, session, user)
    query = select(VerificationRun).where(
        VerificationRun.project_id == project_id,
        VerificationRun.source_sha256 == analysis.sha256,
    )
    if endpoint_id:
        query = query.where(VerificationRun.endpoint_id == endpoint_id)
    rows = session.exec(
        query.order_by(VerificationRun.started_epoch.desc()).limit(20)
    ).all()
    results = []
    for row in rows:
        result = VerificationResult.model_validate_json(row.result_json)
        if result.status == "running" and time.time() - row.started_epoch > 35:
            result.status = "inconclusive"
            result.observations = [
                VerificationObservation(
                    test="interrupted",
                    outcome="inconclusive",
                    detail="The run did not save a completed result. Start a new authorized run if needed.",
                )
            ]
        results.append(result)
    return results


@router.post("/projects/{project_id}/verifications")
async def verify_endpoint(
    project_id: SourceProjectId,
    body: VerificationInput,
    session: DatabaseSession,
    user: CurrentUser,
    client: Annotated[httpx.AsyncClient, Depends(verification_client)],
) -> VerificationResult:
    analysis = current_analysis(project_id, session, user)
    if analysis.sha256 != body.source_sha256:
        raise HTTPException(409, "Source changed. Reload the analysis before verifying")
    endpoint = next((e for e in analysis.endpoints if e.id == body.endpoint_id), None)
    if endpoint is None:
        raise HTTPException(422, "Select an entry point from the current source report")
    if body.owner_token.get_secret_value() == body.other_token.get_secret_value():
        raise HTTPException(422, "Use credentials for two different test identities")
    try:
        origin, resource_url, identity_url = target_urls(body, endpoint)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from None
    signature = hashlib.sha256(
        json.dumps(
            [project_id, analysis.sha256, endpoint.id, resource_url, identity_url],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    current = current_analysis(project_id, session, user)
    if current.sha256 != analysis.sha256:
        raise HTTPException(409, "Source changed before verification started")
    previous = session.get(VerificationRun, str(body.request_id))
    if previous:
        if previous.project_id != project_id or previous.signature != signature:
            raise HTTPException(
                409, "Request ID already belongs to another verification"
            )
        return VerificationResult.model_validate_json(previous.result_json)
    recent = session.exec(
        select(func.max(VerificationRun.started_epoch)).where(
            VerificationRun.target_origin == origin
        )
    ).one()
    if recent and time.time() - recent < 10:
        raise HTTPException(
            429, "Wait 10 seconds between verification runs on this lab"
        )
    result = VerificationResult(
        id=str(body.request_id),
        endpoint_id=endpoint.id,
        source_sha256=analysis.sha256,
        target_origin=origin,
        status="running",
        started_at=datetime.now(UTC).isoformat(),
    )
    record = VerificationRun(
        id=result.id,
        project_id=project_id,
        source_sha256=analysis.sha256,
        endpoint_id=endpoint.id,
        target_origin=origin,
        signature=signature,
        started_epoch=time.time(),
        result_json=result.model_dump_json(),
    )
    session.add(record)
    session.commit()
    result = await execute_verification(
        client, body, result, resource_url, identity_url
    )
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    current = current_analysis(project_id, session, user)
    record = session.get(VerificationRun, result.id)
    if record is None or current.sha256 != analysis.sha256:
        raise HTTPException(
            409,
            "The project or source changed during verification; reload the analysis",
        )
    record.result_json = result.model_dump_json()
    session.add(record)
    session.commit()
    return result
