"""Public GitHub imports. Only GitHub API and codeload URLs are constructed."""

import json
import re
from typing import Annotated
from urllib.parse import quote, urlsplit

import anyio
import httpx2 as httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, StringConstraints, field_validator
from starlette.concurrency import run_in_threadpool

from app.auth import CurrentUser, DatabaseSession
from app.source_analysis import (
    MAX_UPLOAD,
    Analysis,
    GitHubOrigin,
    SourceProjectId,
    analyze_upload,
    owned,
    save_analysis,
)

router = APIRouter()
REPOSITORY = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_.-]{1,100}")


class GitHubInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository: Annotated[
        str, StringConstraints(strip_whitespace=True, min_length=3, max_length=300)
    ]
    ref: (
        Annotated[
            str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)
        ]
        | None
    ) = None

    @field_validator("repository")
    @classmethod
    def repository_path(cls, value):
        if value.startswith("https://"):
            url = urlsplit(value)
            if url.netloc != "github.com" or url.query or url.fragment:
                raise ValueError(
                    "Use a public https://github.com/owner/repository URL without query parameters or a fragment."
                )
            value = url.path.strip("/")
        value = value.removesuffix(".git")
        if not REPOSITORY.fullmatch(value) or value.rsplit("/", 1)[-1] in {".", ".."}:
            raise ValueError(
                "Enter owner/repository or its GitHub repository URL. Set a branch, tag, or commit in the separate optional field."
            )
        return value

    @field_validator("ref")
    @classmethod
    def valid_ref(cls, value):
        if value is not None and (
            any(ord(c) < 33 for c in value)
            or any(c in value for c in "?#\\")
            or ".." in value
            or value.startswith("/")
        ):
            raise ValueError("Enter a branch name, tag, or commit SHA.")
        return value


async def github_client():
    async with httpx.AsyncClient(
        timeout=10,
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": "API-Guardian", "Accept": "application/vnd.github+json"},
    ) as client:
        yield client


async def fetch(client, url, limit, accept=None):
    async with client.stream(
        "GET", url, headers={"Accept": accept} if accept else {}
    ) as response:
        if response.status_code in {403, 429}:
            raise HTTPException(
                429,
                "GitHub refused the request or its public API rate limit was reached. Try later or upload a ZIP.",
            )
        if response.status_code == 404:
            raise HTTPException(
                422,
                "Repository or revision not found. Use a public GitHub repository and check the branch, tag, or commit.",
            )
        if response.status_code != 200:
            raise HTTPException(
                502,
                "GitHub could not provide the source. Try again or upload a ZIP. Repository redirects are not followed; use its current URL.",
            )
        data = bytearray()
        async for chunk in response.aiter_bytes():
            data.extend(chunk)
            if len(data) > limit:
                raise HTTPException(
                    422,
                    "GitHub download exceeds the import limit. Upload a smaller source ZIP.",
                )
        return bytes(data)


@router.post("/projects/{project_id}/github-import")
async def import_github(
    project_id: SourceProjectId,
    body: GitHubInput,
    session: DatabaseSession,
    user: CurrentUser,
    client: Annotated[httpx.AsyncClient, Depends(github_client)],
) -> Analysis:
    owned(project_id, session, user)
    # No database transaction is held while waiting for the network.
    session.rollback()
    try:
        with anyio.fail_after(30):
            metadata = json.loads(
                await fetch(
                    client,
                    f"https://api.github.com/repos/{body.repository}",
                    512 * 1024,
                )
            )
            if not isinstance(metadata, dict) or metadata.get("private") is not False:
                raise HTTPException(
                    422,
                    "GitHub import currently supports public repositories. Use ZIP upload for private source.",
                )
            ref = body.ref or metadata.get("default_branch")
            if not isinstance(ref, str) or not 1 <= len(ref) <= 200:
                raise HTTPException(
                    422, "This repository has no importable default branch."
                )
            commit = (
                (
                    await fetch(
                        client,
                        f"https://api.github.com/repos/{body.repository}/commits/{quote(ref, safe='')}",
                        256,
                        "application/vnd.github.sha",
                    )
                )
                .decode("ascii")
                .strip()
            )
            if not re.fullmatch(r"[a-f0-9]{40}", commit):
                raise HTTPException(
                    502,
                    "GitHub returned an unreadable revision. Try again or upload a ZIP.",
                )
            archive = await fetch(
                client,
                f"https://codeload.github.com/{body.repository}/zip/{commit}",
                MAX_UPLOAD,
            )
        result, files = await run_in_threadpool(
            analyze_upload,
            archive,
            f"{body.repository.rsplit('/', 1)[-1]}-{commit[:12]}.zip",
        )
        result.github = GitHubOrigin(repository=body.repository, ref=ref, commit=commit)
    except (httpx.TimeoutException, TimeoutError) as exc:
        raise HTTPException(
            504, "GitHub import timed out. Try again or upload a ZIP."
        ) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(
            502, "Cannot reach GitHub. Try again or upload a ZIP."
        ) from exc
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise HTTPException(
            422,
            str(exc)
            if isinstance(exc, ValueError) and not isinstance(exc, json.JSONDecodeError)
            else "GitHub source could not be read. Try another repository or upload a ZIP.",
        ) from exc
    return save_analysis(project_id, session, user, result, files)
