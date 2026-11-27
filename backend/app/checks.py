import hashlib
import ipaddress
import json
import os
import re
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Annotated, Literal
from urllib.parse import quote, unquote, urlencode, urlsplit
from uuid import UUID

import anyio
import httpx2 as httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func
from sqlmodel import Field as Column
from sqlmodel import SQLModel, select

from app.auth import CurrentUser, DatabaseSession
from app.inventory import Endpoint, Inventory, ProjectId, ProjectSpecification
from app.projects import ApiProject

DEFAULT_LABS = "http://127.0.0.1:5000,http://127.0.0.1:8888,http://127.0.0.1:8082"
TEST_ORIGIN = "https://guardian-check.invalid"
MAX_RESPONSE_BYTES = 32_768
MUTATING_PATH = re.compile(
    r"(?:^|[/_-])(createdb|reset|delete|remove|purge|logout|signout|shutdown|restart|reboot|send|trigger|create)(?:[/_.-]|$)",
    re.IGNORECASE,
)
Outcome = Literal["passed", "risk", "review", "inconclusive", "not_applicable"]


class CheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    request_id: UUID
    authorized: Literal[True]
    method: Literal["GET", "HEAD"]
    path: str = Field(min_length=1, max_length=2048)
    values: dict[
        Annotated[str, Field(max_length=120)], Annotated[str, Field(max_length=300)]
    ] = Field(default_factory=dict, max_length=30)


class Observation(BaseModel):
    rule: str
    title: str
    outcome: Outcome
    evidence: str
    explanation: str


class RequestEvidence(BaseModel):
    label: str
    method: str
    url: str
    status_code: int | None = None
    elapsed_ms: int
    response_headers: dict[str, str] = Field(default_factory=dict)
    body_bytes_inspected: int = 0
    truncated: bool = False
    error: str | None = None


class CheckResult(BaseModel):
    id: str
    method: str
    path: str
    target_url: str
    source_sha256: str
    started_at: str
    completed_at: str | None = None
    status: Literal[
        "running", "risk_found", "review_needed", "checks_passed", "inconclusive"
    ]
    checks: list[Observation] = Field(default_factory=list)
    requests: list[RequestEvidence] = Field(default_factory=list)


class EndpointCheck(SQLModel, table=True):
    __tablename__ = "endpoint_checks"
    id: str = Column(primary_key=True)
    project_id: int = Column(foreign_key="api_projects.id", index=True)
    method: str
    path: str
    base_url: str
    source_sha256: str
    target_origin: str = Column(index=True)
    started_epoch: float
    signature: str
    result_json: str


def local_origin(url: str) -> str:
    parsed = urlsplit(url)
    if parsed.scheme not in {"http", "https"} or parsed.username or parsed.password:
        raise ValueError("Use an HTTP(S) local lab address without credentials")
    try:
        address = ipaddress.ip_address(parsed.hostname or "")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise ValueError(
            "Live checks currently require a literal loopback IP such as 127.0.0.1"
        ) from None
    if address not in {ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}:
        raise ValueError("Live checks are restricted to local loopback lab deployments")
    host = f"[{address}]" if address.version == 6 else str(address)
    return f"{parsed.scheme}://{host}:{port}"


def build_target(
    base_url: str,
    endpoint: Endpoint,
    values: dict[str, str],
    schemes: dict | None = None,
) -> str:
    origin = local_origin(base_url)
    allowed = {
        local_origin(item.strip())
        for item in os.getenv("SCAN_ALLOWED_ORIGINS", DEFAULT_LABS).split(",")
        if item.strip()
    }
    if origin not in allowed:
        raise ValueError(
            "This lab origin is not enabled. Add its exact address to SCAN_ALLOWED_ORIGINS on the backend"
        )
    if endpoint.method not in {"GET", "HEAD"}:
        raise ValueError("This check suite supports GET and HEAD operations only")
    path = endpoint.path
    if "%" in path:
        raise ValueError(
            "Percent-encoded contract paths are unsupported by this check suite"
        )
    if MUTATING_PATH.search(unquote(path)):
        raise ValueError(
            "This path appears to change state and is excluded from read-only checks"
        )
    known = {
        f"{p.location}:{p.name}"
        for p in endpoint.parameters
        if p.location in {"path", "query"}
    }
    if set(values) - known:
        raise ValueError(
            "Only the operation's declared path and query parameters are supported"
        )
    query = []
    query_credentials = {
        scheme.get("name")
        for scheme in (schemes or {}).values()
        if scheme.get("type") == "apiKey" and scheme.get("in") == "query"
    }
    for parameter in endpoint.parameters:
        if parameter.location not in {"path", "query"}:
            if parameter.required and not (
                parameter.location == "header" and parameter.name.lower() == "accept"
            ):
                raise ValueError(
                    "This operation needs a header or cookie that the unauthenticated check suite does not send"
                )
            continue
        value = values.get(f"{parameter.location}:{parameter.name}", "")
        if value and (
            parameter.name in query_credentials
            or re.sub(r"[^a-z0-9]", "", parameter.name.lower())
            in {"apikey", "token", "accesstoken", "password", "secret", "authorization"}
        ):
            raise ValueError(
                "Credential parameters cannot be supplied to unauthenticated checks"
            )
        if len(value) > 256:
            raise ValueError("Parameter values must be at most 256 characters")
        if (
            re.search(
                r"password|secret|token|api.?key|authorization",
                parameter.name,
                re.IGNORECASE,
            )
            and value
        ):
            raise ValueError(
                "Credentials must not be supplied to unauthenticated checks"
            )
        if parameter.required and not value:
            raise ValueError(
                f"Enter a value for {parameter.location} parameter {parameter.name}"
            )
        if parameter.location == "path":
            if (
                not value
                or value in {".", ".."}
                or any(char in value for char in "/\\%")
            ):
                raise ValueError(
                    "Path values must be a single non-empty segment without slash or percent characters"
                )
            path = path.replace("{" + parameter.name + "}", quote(value, safe=""))
        elif value:
            query.append((parameter.name, value))
    if any(char in path for char in "{}?#\\") or any(
        part in {".", ".."} for part in unquote(path).split("/")
    ):
        raise ValueError(
            "The operation path must be fully resolved and must not contain navigation segments"
        )
    if MUTATING_PATH.search(unquote(path)):
        raise ValueError("This resolved path appears to change state and is excluded")
    target = base_url.rstrip("/") + path
    if local_origin(target) != origin:
        raise ValueError("The operation must stay on the configured lab origin")
    return target + ("?" + urlencode(query) if query else "")


async def probe(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    label: str,
    headers: dict[str, str],
) -> tuple[RequestEvidence, bytes]:
    start = time.monotonic()
    body = bytearray()
    evidence = RequestEvidence(label=label, method=method, url=url, elapsed_ms=0)
    try:
        # Every request has a total wall-clock budget as well as socket timeouts.
        with anyio.fail_after(2.0):
            client.cookies.clear()
            async with client.stream(
                method, url, headers={"Accept-Encoding": "identity", **headers}
            ) as response:
                evidence.status_code = response.status_code
                evidence.response_headers = {
                    name: response.headers[name][:180]
                    for name in [
                        "content-type",
                        "x-content-type-options",
                        "access-control-allow-origin",
                        "access-control-allow-credentials",
                    ]
                    if name in response.headers
                }
                async for chunk in response.aiter_raw(chunk_size=4096):
                    available = MAX_RESPONSE_BYTES - len(body)
                    body.extend(chunk[:available])
                    if len(chunk) > available or len(body) >= MAX_RESPONSE_BYTES:
                        evidence.truncated = True
                        break
    except (httpx.HTTPError, TimeoutError):
        evidence.error = "The lab did not return a complete response within the request limits. Check that it is running at the registered address."
    evidence.elapsed_ms = int((time.monotonic() - start) * 1000)
    evidence.body_bytes_inspected = len(body)
    return evidence, bytes(body)


def sensitive_fields(value, prefix: str = "$", depth: int = 0) -> list[str]:
    if depth > 10:
        return []
    paths = []
    if isinstance(value, dict):
        for key, item in list(value.items())[:100]:
            path = f"{prefix}.{str(key)[:80]}"
            normalized = re.sub(r"[^a-z0-9]", "", str(key).lower())
            if (
                normalized
                in {
                    "password",
                    "passwordhash",
                    "secret",
                    "apikey",
                    "accesstoken",
                    "refreshtoken",
                    "authtoken",
                    "privatekey",
                }
                and isinstance(item, str)
                and item
                and item not in {"***", "****", "********", "[REDACTED]", "<redacted>"}
            ):
                paths.append(path)
            paths.extend(sensitive_fields(item, path, depth + 1))
            if len(paths) >= 20:
                break
    elif isinstance(value, list):
        for index, item in enumerate(value[:20]):
            paths.extend(sensitive_fields(item, f"{prefix}[{index}]", depth + 1))
    return paths[:20]


async def execute_checks(
    client: httpx.AsyncClient, endpoint: Endpoint, url: str, result: CheckResult
) -> CheckResult:
    baseline, body = await probe(
        client,
        endpoint.method,
        url,
        "Unauthenticated request",
        {"Accept": "application/json", "User-Agent": "API-Guardian-Lab-Checks/0.1"},
    )
    result.requests.append(baseline)
    if baseline.error:
        result.checks.append(
            Observation(
                rule="reachability",
                title="Lab response",
                outcome="inconclusive",
                evidence=baseline.error,
                explanation="No security conclusion can be made from an incomplete request.",
            )
        )
    else:
        code = baseline.status_code
        usable = code is not None and (200 <= code < 300 or code in {401, 403})
        is_json = "json" in baseline.response_headers.get("content-type", "").lower()
        auth_outcome: Outcome = "not_applicable"
        auth_note = "The contract allows anonymous access. Authentication enforcement is not required by this declaration."
        if not endpoint.allows_anonymous:
            auth_outcome = (
                "passed"
                if code in {401, 403}
                else "risk"
                if usable and is_json
                else "inconclusive"
            )
            auth_note = "Compare the observed response with the contract's authentication requirement. A successful anonymous JSON response needs investigation for unintended access."
        result.checks.append(
            Observation(
                rule="authentication",
                title="Unauthenticated access",
                outcome=auth_outcome,
                evidence=f"Request sent without Authorization or cookies. HTTP {code}. Contract security = {json.dumps(endpoint.security)}",
                explanation=auth_note,
            )
        )
        if not usable:
            result.checks.append(
                Observation(
                    rule="response",
                    title="Operation response",
                    outcome="inconclusive",
                    evidence=f"HTTP {code}; redirects were not followed.",
                    explanation="A redirect, missing route, server error, or validation failure does not establish the endpoint's security behavior.",
                )
            )
        paths = []
        json_complete = False
        if (
            usable
            and code is not None
            and 200 <= code < 300
            and is_json
            and not baseline.truncated
        ):
            try:
                paths = sensitive_fields(json.loads(body))
                json_complete = True
            except (ValueError, RecursionError):
                pass
        exposure: Outcome = (
            "not_applicable"
            if endpoint.method == "HEAD" or code in {204, 401, 403}
            else "risk"
            if paths
            else "passed"
            if json_complete
            else "inconclusive"
        )
        result.checks.append(
            Observation(
                rule="sensitive-fields",
                title="Sensitive-looking fields in anonymous JSON",
                outcome=exposure,
                evidence="Non-empty fields observed: " + ", ".join(paths)
                if paths
                else "No matching fields in the inspected JSON."
                if json_complete
                else "No successful body was returned, so this check does not apply."
                if endpoint.method == "HEAD" or code in {204, 401, 403}
                else "A complete successful JSON body was not available for this check.",
                explanation="Potential exposure requires review of the data's meaning. Only field paths are saved, and response values are omitted. This rule looks for a small set of credential and secret field names.",
            )
        )
        nosniff = (
            baseline.response_headers.get("x-content-type-options", "").lower()
            == "nosniff"
        )
        result.checks.append(
            Observation(
                rule="nosniff",
                title="Content-type hardening",
                outcome="passed" if nosniff else "review",
                evidence=f"X-Content-Type-Options = {baseline.response_headers.get('x-content-type-options', '(absent)')}",
                explanation="The nosniff header helps browsers avoid guessing content types. A missing header is a hardening review item.",
            )
        )
        await anyio.sleep(0.2)
        cors, _ = await probe(
            client,
            endpoint.method,
            url,
            "Untrusted-origin request",
            {"Accept": "application/json", "Origin": TEST_ORIGIN},
        )
        result.requests.append(cors)
        origin = cors.response_headers.get("access-control-allow-origin", "")
        credentials = (
            cors.response_headers.get("access-control-allow-credentials", "").lower()
            == "true"
        )
        cors_outcome: Outcome = (
            "inconclusive"
            if cors.error or cors.status_code not in {200, 201, 202, 204, 401, 403}
            else "risk"
            if origin == TEST_ORIGIN and credentials
            else "review"
            if origin == "*" and credentials
            else "passed"
        )
        result.checks.append(
            Observation(
                rule="cors",
                title="Credentialed cross-origin policy",
                outcome=cors_outcome,
                evidence=f"Sent Origin: {TEST_ORIGIN}. HTTP {cors.status_code}. Allow-Origin = {origin or '(absent)'}, Allow-Credentials = {cors.response_headers.get('access-control-allow-credentials', '(absent)')}",
                explanation="Reflecting this untrusted origin with credential support needs review against intended trusted origins. Wildcard plus credentials is an invalid browser policy. This probe does not use a victim account or demonstrate data theft.",
            )
        )
    outcomes = {check.outcome for check in result.checks}
    result.status = (
        "risk_found"
        if "risk" in outcomes
        else "review_needed"
        if "review" in outcomes
        else "inconclusive"
        if "inconclusive" in outcomes
        else "checks_passed"
    )
    result.completed_at = datetime.now(UTC).isoformat()
    return result


async def probe_client() -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        timeout=2.0,
        follow_redirects=False,
        trust_env=False,
        limits=httpx.Limits(max_connections=1),
    ) as client:
        yield client


ProbeClient = Annotated[httpx.AsyncClient, Depends(probe_client)]
router = APIRouter(prefix="/projects", tags=["Live local security checks"])


@router.get("/{project_id}/checks")
def list_checks(
    project_id: ProjectId, session: DatabaseSession, user: CurrentUser
) -> list[CheckResult]:
    project = session.get(ApiProject, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(404, "API project not found")
    specification = session.get(ProjectSpecification, project_id)
    if specification is None:
        return []
    inventory = Inventory.model_validate_json(specification.inventory_json)
    ranked = (
        select(
            EndpointCheck.id,
            func.row_number()
            .over(
                partition_by=[EndpointCheck.method, EndpointCheck.path],
                order_by=EndpointCheck.started_epoch.desc(),
            )
            .label("position"),
        )
        .where(
            EndpointCheck.project_id == project_id,
            EndpointCheck.base_url == project.base_url,
            EndpointCheck.source_sha256 == inventory.source_sha256,
        )
        .subquery()
    )
    records = session.exec(
        select(EndpointCheck).where(
            EndpointCheck.id.in_(select(ranked.c.id).where(ranked.c.position == 1))
        )
    ).all()
    results = []
    for record in records:
        result = CheckResult.model_validate_json(record.result_json)
        if result.status == "running" and time.time() - record.started_epoch > 15:
            result.status = "inconclusive"
            result.checks = [
                Observation(
                    rule="interrupted",
                    title="Interrupted check",
                    outcome="inconclusive",
                    evidence="The previous request did not save a completed result.",
                    explanation="Run another check after verifying the local lab.",
                )
            ]
        results.append(result)
    return results


@router.post("/{project_id}/checks")
async def run_check(
    project_id: ProjectId,
    body: CheckInput,
    session: DatabaseSession,
    user: CurrentUser,
    client: ProbeClient,
) -> CheckResult:
    project = session.get(ApiProject, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(404, "API project not found")
    specification = session.get(ProjectSpecification, project_id)
    if specification is None:
        raise HTTPException(409, "Import a specification before running checks")
    inventory = Inventory.model_validate_json(specification.inventory_json)
    endpoint = next(
        (
            item
            for item in inventory.endpoints
            if item.method == body.method and item.path == body.path
        ),
        None,
    )
    if endpoint is None:
        raise HTTPException(
            422, "Select an operation from the current imported contract"
        )
    base_url = project.base_url
    try:
        url = build_target(base_url, endpoint, body.values, inventory.security_schemes)
    except ValueError as error:
        raise HTTPException(422, str(error)) from None
    signature = hashlib.sha256(
        json.dumps(
            {
                "project": project_id,
                "source": inventory.source_sha256,
                "url": url,
                "method": body.method,
            },
            sort_keys=True,
        ).encode()
    ).hexdigest()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    session.expire_all()
    current_project = session.get(ApiProject, project_id)
    current_specification = session.get(ProjectSpecification, project_id)
    if (
        current_project is None
        or current_project.owner_id != user.id
        or current_specification is None
        or current_project.base_url != base_url
        or Inventory.model_validate_json(
            current_specification.inventory_json
        ).source_sha256
        != inventory.source_sha256
    ):
        raise HTTPException(
            409, "The project changed. Reload its workspace before running checks"
        )
    previous = session.get(EndpointCheck, str(body.request_id))
    if previous:
        if previous.project_id != project_id or previous.signature != signature:
            raise HTTPException(409, "Request ID already belongs to another check")
        return CheckResult.model_validate_json(previous.result_json)
    recent = session.exec(
        select(func.max(EndpointCheck.started_epoch)).where(
            EndpointCheck.target_origin == local_origin(url)
        )
    ).one()
    if recent and time.time() - recent < 10:
        raise HTTPException(
            429, "Wait 10 seconds between checks against the same local lab"
        )
    result = CheckResult(
        id=str(body.request_id),
        method=body.method,
        path=body.path,
        target_url=url,
        source_sha256=inventory.source_sha256,
        started_at=datetime.now(UTC).isoformat(),
        status="running",
    )
    record = EndpointCheck(
        id=result.id,
        project_id=project_id,
        method=body.method,
        path=body.path,
        base_url=base_url,
        source_sha256=inventory.source_sha256,
        target_origin=local_origin(url),
        started_epoch=time.time(),
        signature=signature,
        result_json=result.model_dump_json(),
    )
    session.add(record)
    session.commit()
    # No database transaction is held open during the bounded network work.
    result = await execute_checks(client, endpoint, url, result)
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    session.expire_all()
    record = session.get(EndpointCheck, result.id)
    if record is None:
        raise HTTPException(
            409, "The project was deleted before these checks completed"
        )
    record.result_json = result.model_dump_json()
    session.add(record)
    session.commit()
    return result
