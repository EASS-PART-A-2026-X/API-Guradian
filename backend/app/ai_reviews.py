"""Owner-only, source-bound reviews through the independent local AI service."""

import ast
import hashlib
import json
import os
import re
import time
from typing import Annotated, Literal
from urllib.parse import urlsplit

import anyio
import httpx2 as httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Field as Column
from sqlmodel import SQLModel

from app.ai_contract import ReviewRequest, ReviewResponse, validate_references
from app.auth import CurrentUser, DatabaseSession
from app.source_analysis import ProjectSource, SourceAnalysis, SourceProjectId, owned
from app.workspace_store import all_findings, now

router = APIRouter()
SHA = Annotated[str, Query(pattern="^[a-f0-9]{64}$")]
FindingId = Annotated[str, Query(min_length=1, max_length=200)]


class AIReview(SQLModel, table=True):
    __tablename__ = "ai_reviews"
    project_id: int = Column(primary_key=True, foreign_key="api_projects.id")
    source_sha256: str = Column(primary_key=True)
    finding_id: str = Column(primary_key=True)
    context_sha256: str = Column(primary_key=True)
    created_at: str
    response_json: str


class AIReviewLimit(SQLModel, table=True):
    __tablename__ = "ai_review_limits"
    user_id: int = Column(primary_key=True, foreign_key="users.id")
    window_start: float = 0
    attempts: int = 0
    busy_until: float = 0


class ReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    context_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    finding_id: str = Field(min_length=1, max_length=200)
    allow_source_review: Literal[True]
    regenerate: bool = False


def service_config():
    url = os.getenv("AI_SERVICE_URL", "http://127.0.0.1:8001").rstrip("/")
    token = os.getenv("AI_SERVICE_TOKEN", "")
    parsed = urlsplit(url)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1", "ai-service"}
        or parsed.path
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
        or parsed.port != 8001
    ):
        raise HTTPException(503, "Configure a local AI service URL on port 8001")
    if len(token) < 32:
        raise HTTPException(
            503, "Local AI is not configured. Run the local AI setup or Docker Compose."
        )
    return url, token


def review_target():
    provider = os.getenv("AI_PROVIDER", "gemini").strip().lower()
    if provider not in {"gemini", "ollama"}:
        raise HTTPException(503, "AI_PROVIDER must be gemini or ollama")
    model = (
        os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
        if provider == "gemini"
        else os.getenv("AI_MODEL", "api-guardian-review")
    )
    return {"provider": provider, "model": model}


async def ai_client():
    async with httpx.AsyncClient(
        timeout=175,
        follow_redirects=False,
        trust_env=False,
        headers={"Accept-Encoding": "identity"},
    ) as client:
        yield client


async def read_service(client, path, payload=None):
    url, token = service_config()
    async with client.stream(
        "POST" if payload is not None else "GET",
        url + path,
        json=payload,
        headers={"Authorization": "Bearer " + token},
    ) as response:
        if response.status_code != 200:
            if response.status_code == 429:
                raise HTTPException(
                    429,
                    "AI is busy or the provider quota is exhausted. Wait and retry; check your free-tier quota in Google AI Studio when using Gemini.",
                )
            if response.status_code == 504:
                raise HTTPException(
                    504,
                    "AI review timed out. Wait and retry.",
                )
            raise HTTPException(
                503 if response.status_code in {401, 503} else 502,
                "AI review is unavailable or invalid. Check the AI service, provider credentials and configured model.",
            )
        data = bytearray()
        async for chunk in response.aiter_bytes():
            data.extend(chunk)
            if len(data) > 80000:
                raise ValueError("AI response exceeded the limit")
        return json.loads(data)


@router.get("/ai/status")
async def status(
    user: CurrentUser, client: Annotated[httpx.AsyncClient, Depends(ai_client)]
):
    try:
        with anyio.fail_after(5):
            remote = await read_service(client, "/ready")
        target = review_target()
        matches = (
            remote.get("provider") == target["provider"]
            and remote.get("model") == target["model"]
        )
        return {
            "ready": remote.get("ready") is True and matches,
            **target,
            "detail": str(remote.get("detail", ""))[:300]
            if matches
            else "Backend and AI service provider settings do not match. Restart both with the same configuration.",
        }
    except (
        HTTPException,
        TimeoutError,
        httpx.HTTPError,
        ValueError,
        TypeError,
        AttributeError,
    ):
        return {
            "ready": False,
            **review_target(),
            "detail": "Start the AI service and configure the selected provider. See the AI setup guide.",
        }


def redacted_lines(content):
    lines = content.splitlines()
    spans = []
    try:
        tree = ast.parse(content)
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                targets = (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                )
                if not any(
                    re.search(
                        r"secret|password|passwd|api_?key|private_?key|access_?token",
                        ast.unparse(target),
                        re.IGNORECASE,
                    )
                    for target in targets
                ):
                    continue
                values = (
                    [node.value]
                    if isinstance(node.value, ast.Constant)
                    else node.value.args[1:]
                    if isinstance(node.value, ast.Call)
                    else []
                )
                for value in values:
                    if isinstance(value, ast.Constant) and isinstance(value.value, str):
                        spans.append(
                            (
                                value.lineno,
                                value.col_offset,
                                value.end_lineno,
                                value.end_col_offset,
                            )
                        )
    except (SyntaxError, ValueError, RecursionError):
        pass
    # AST columns are UTF-8 byte offsets; preserve original line numbering.
    for start, col, end, end_col in sorted(spans, reverse=True):
        for number in range(start, end + 1):
            raw = lines[number - 1].encode()
            left, right = (
                col if number == start else 0,
                end_col if number == end else len(raw),
            )
            lines[number - 1] = (raw[:left] + b'"[REDACTED]"' + raw[right:]).decode(
                errors="replace"
            )
    result = []
    pem = False
    for line in lines:
        if "-----BEGIN " in line and "PRIVATE KEY" in line:
            pem = True
        masked = "[REDACTED PRIVATE KEY]" if pem else line
        if "-----END " in line and "PRIVATE KEY" in line:
            pem = False
        masked = re.sub(
            r"\b(?:sk-[\w-]{12,}|gh[pousr]_[\w]{16,}|eyJ[\w-]+\.[\w-]+\.[\w-]+)\b",
            "[REDACTED TOKEN]",
            masked,
        )
        masked = re.sub(r"(https?://)[^\s/@]+:[^\s/@]+@", r"\1[REDACTED]@", masked)
        result.append(masked[:500])
    return result


def build_context(project_id, finding_id, source_sha256, session, user):
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    analysis = json.loads(saved.report_json) if saved else None
    source = session.get(ProjectSource, project_id)
    if (
        not analysis
        or analysis["sha256"] != source_sha256
        or not source
        or source.sha256 != source_sha256
    ):
        raise HTTPException(
            409,
            "Source changed or is unavailable. Reload or re-import before requesting AI review.",
        )
    finding = next((f for f in all_findings(analysis) if f["id"] == finding_id), None)
    if finding is None:
        raise HTTPException(404, "Finding not found in the current analysis")
    files = json.loads(source.files_json)
    evidence = sorted(finding["evidence"], key=lambda e: e.get("kind") != "operation")
    snippets, locations, seen = [], [], set()
    total = 0
    masked_files = {}
    for entry in evidence:
        file, line = entry["file"], entry["line"]
        if file not in files or len(file) > 1000 or (file, line) in seen:
            continue
        if file not in masked_files:
            masked_files[file] = redacted_lines(files[file])
        lines = masked_files[file]
        if not 1 <= line <= len(lines):
            continue
        excerpt = [
            {"number": i + 1, "text": lines[i]}
            for i in range(max(0, line - 5), min(len(lines), line + 7))
        ]
        size = sum(len(l["text"]) for l in excerpt)
        if total + size > 12000:
            continue
        total += size
        snippets.append({"file": file[:1000], "lines": excerpt})
        locations.append(
            {
                "file": file[:1000],
                "line": line,
                "explanation": entry["message"][:3000] or "Static evidence",
            }
        )
        seen.add((file, line))
        if len(snippets) >= 6:
            break
    if not snippets:
        raise HTTPException(
            409,
            "Source excerpts are unavailable for this finding. Re-import the project.",
        )
    context = ReviewRequest(
        source_sha256=source_sha256,
        finding_id=finding_id,
        title=finding["title"][:300],
        rule=finding["rule"][:300],
        severity=finding["severity"],
        summary=finding["summary"][:3000],
        impact=finding["impact"][:3000],
        limitations=[s[:3000] for s in finding["limitations"][:8]],
        evidence=locations,
        snippets=snippets,
    )
    digest = hashlib.sha256(
        (
            "guardian-review-v1:"
            + json.dumps(review_target(), sort_keys=True)
            + ":"
            + context.model_dump_json()
        ).encode()
    ).hexdigest()
    return context, digest


def cached_review(project_id, context, digest, session):
    saved = session.get(
        AIReview, (project_id, context.source_sha256, context.finding_id, digest)
    )
    return (
        {
            "created_at": saved.created_at,
            "source_sha256": saved.source_sha256,
            "context_sha256": digest,
            "response": json.loads(saved.response_json),
        }
        if saved
        else None
    )


@router.get("/projects/{project_id}/ai-context")
def preview(
    project_id: SourceProjectId,
    finding_id: FindingId,
    source_sha256: SHA,
    session: DatabaseSession,
    user: CurrentUser,
):
    context, digest = build_context(
        project_id, finding_id, source_sha256, session, user
    )
    return {
        "target": review_target(),
        "context": context.model_dump(),
        "context_sha256": digest,
        "saved_review": cached_review(project_id, context, digest, session),
    }


@router.post("/projects/{project_id}/ai-review")
async def generate(
    project_id: SourceProjectId,
    body: ReviewInput,
    session: DatabaseSession,
    user: CurrentUser,
    client: Annotated[httpx.AsyncClient, Depends(ai_client)],
):
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    context, digest = build_context(
        project_id, body.finding_id, body.source_sha256, session, user
    )
    if digest != body.context_sha256:
        raise HTTPException(
            409,
            "Review context changed. Preview the current excerpts before continuing.",
        )
    cached = cached_review(project_id, context, digest, session)
    if cached and not body.regenerate:
        session.rollback()
        return cached
    service_config()
    limit = session.get(AIReviewLimit, user.id) or AIReviewLimit(user_id=user.id)
    current_time = time.time()
    if limit.busy_until > current_time:
        raise HTTPException(
            429, "A review is already running for your account. Please wait."
        )
    if current_time - limit.window_start >= 3600:
        limit.window_start, limit.attempts = current_time, 0
    if limit.attempts >= 12:
        raise HTTPException(
            429, "Local AI review limit reached: 12 new requests per hour per account."
        )
    limit.attempts += 1
    limit.busy_until = current_time + 190
    session.add(limit)
    session.commit()
    try:
        with anyio.fail_after(175):
            response = ReviewResponse.model_validate(
                await read_service(client, "/review", context.model_dump(mode="json"))
            )
        validate_references(response.content, context)
        if (
            response.provider != review_target()["provider"]
            or response.model != review_target()["model"]
        ):
            raise ValueError(
                "AI service returned a review from an unexpected provider or model"
            )
        session.rollback()
        session.connection().exec_driver_sql("BEGIN IMMEDIATE")
        _, current_digest = build_context(
            project_id, body.finding_id, body.source_sha256, session, user
        )
        if current_digest != digest:
            raise HTTPException(
                409,
                "Source or evidence changed during AI review. Reload before continuing.",
            )
        saved = AIReview(
            project_id=project_id,
            source_sha256=body.source_sha256,
            finding_id=body.finding_id,
            context_sha256=digest,
            created_at=now(),
            response_json=response.model_dump_json(),
        )
        session.merge(saved)
        session.commit()
        return cached_review(project_id, context, digest, session)
    except HTTPException:
        raise
    except (TimeoutError, httpx.TimeoutException):
        raise HTTPException(
            504, "Local AI review timed out. The last saved review is preserved."
        ) from None
    except (ValueError, TypeError, httpx.HTTPError):
        raise HTTPException(
            502,
            "Local AI returned an invalid review or could not be reached. The last saved review is preserved.",
        ) from None
    finally:
        session.rollback()
        limit = session.get(AIReviewLimit, user.id)
        if limit:
            limit.busy_until = 0
            session.add(limit)
            session.commit()
