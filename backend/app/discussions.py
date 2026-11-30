"""Source-version-aware finding discussions and an attributed activity trail."""

import hashlib
import json
from typing import Annotated

from fastapi import APIRouter, HTTPException, Path
from pydantic import BaseModel, ConfigDict
from pydantic import Field as InputField
from sqlmodel import Field, SQLModel, select

from app.auth import CurrentUser, DatabaseSession, User
from app.companies import Membership, company_role, locked, membership
from app.project_access import access_project
from app.workspace_store import all_findings, now

ResourceId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class FindingComment(SQLModel, table=True):
    __table_args__ = {"sqlite_autoincrement": True}
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="api_projects.id", index=True)
    thread_key: str = Field(index=True)
    source_sha256: str
    author_id: int = Field(foreign_key="users.id")
    content: str
    created_at: str = Field(default_factory=now)
    edited_at: str | None = None


class FindingActivity(SQLModel, table=True):
    __table_args__ = {"sqlite_autoincrement": True}
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="api_projects.id", index=True)
    thread_key: str = Field(index=True)
    source_sha256: str
    actor_id: int = Field(foreign_key="users.id")
    description: str
    created_at: str = Field(default_factory=now)


class CommentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_sha256: str = InputField(pattern="^[a-f0-9]{64}$")
    content: str = InputField(min_length=1, max_length=4000)


def thread(session, project_id, finding_id, sha=None):
    from app.source_analysis import SourceAnalysis

    saved = session.get(SourceAnalysis, project_id)
    analysis = json.loads(saved.report_json) if saved else None
    if not analysis or (sha and sha != analysis["sha256"]):
        raise HTTPException(409, "Source changed. Refresh before commenting.")
    findings = all_findings(analysis)
    finding = next((f for f in findings if f["id"] == finding_id), None)
    if not finding:
        raise HTTPException(404, "Finding not found in the current analysis")
    routes = {e["id"]: (e["method"], e["path"]) for e in analysis.get("endpoints", [])}

    def identity(f):
        return [
            f["rule"],
            f["title"],
            sorted({e["file"] for e in f["evidence"]}),
            sorted(routes[i] for i in f["endpoint_ids"]),
            [e.get("message", "") for e in f["evidence"]],
        ]

    key = identity(finding)
    # Ambiguous identities remain tied to this exact upload instead of merging
    # separate findings' discussions when evidence/line numbers move.
    if sum(identity(f) == key for f in findings) > 1:
        key += [analysis["sha256"], finding_id]
    return hashlib.sha256(
        json.dumps(key, sort_keys=True).encode()
    ).hexdigest(), analysis["sha256"]


def record_activity(session, project_id, finding_id, sha, user, description):
    key, _ = thread(session, project_id, finding_id, sha)
    session.add(
        FindingActivity(
            project_id=project_id,
            thread_key=key,
            source_sha256=sha,
            actor_id=user.id,
            description=description,
        )
    )


router = APIRouter(prefix="/projects", tags=["Finding discussions"])


@router.get("/{project_id}/findings/{finding_id}/discussion")
def discussion(
    project_id: ResourceId, finding_id: str, session: DatabaseSession, user: CurrentUser
):
    project = access_project(project_id, session, user)
    key, sha = thread(session, project_id, finding_id)
    role = (
        membership(session, user, project.company_id)[1].role
        if project.company_id
        else None
    )
    company_owner = (
        membership(session, user, project.company_id)[0].owner_id == user.id
        if project.company_id
        else False
    )
    author_roles = {}
    if project.company_id is not None:
        company, _ = membership(session, user, project.company_id)
        author_roles = {
            m.user_id: company_role(company, m)
            for m in session.exec(
                select(Membership).where(Membership.company_id == project.company_id)
            ).all()
        }
    comments = [
        {
            "id": c.id,
            "author": u.username,
            "author_id": u.id,
            "author_role": author_roles.get(u.id, "former member")
            if project.company_id
            else "project owner",
            "content": c.content,
            "created_at": c.created_at,
            "edited_at": c.edited_at,
            "source_sha256": c.source_sha256,
            "previous_version": c.source_sha256 != sha,
            "can_edit": u.id == user.id,
            "can_delete": u.id == user.id or role == "admin" or company_owner,
        }
        for c, u in session.exec(
            select(FindingComment, User)
            .join(User, FindingComment.author_id == User.id)
            .where(
                FindingComment.project_id == project_id,
                FindingComment.thread_key == key,
            )
            .order_by(FindingComment.id)
        ).all()
    ]
    activity = [
        {
            "id": a.id,
            "actor": u.username,
            "description": a.description,
            "created_at": a.created_at,
            "source_sha256": a.source_sha256,
        }
        for a, u in session.exec(
            select(FindingActivity, User)
            .join(User, FindingActivity.actor_id == User.id)
            .where(
                FindingActivity.project_id == project_id,
                FindingActivity.thread_key == key,
            )
            .order_by(FindingActivity.id.desc())
        ).all()
    ]
    return {"comments": comments, "activity": activity}


@router.post("/{project_id}/findings/{finding_id}/comments", status_code=201)
def add_comment(
    project_id: ResourceId,
    finding_id: str,
    body: CommentInput,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    access_project(project_id, session, user)
    key, sha = thread(session, project_id, finding_id, body.source_sha256)
    if not body.content.strip():
        raise HTTPException(422, "Comment cannot be empty")
    saved = FindingComment(
        project_id=project_id,
        thread_key=key,
        source_sha256=sha,
        author_id=user.id,
        content=body.content.strip(),
    )
    session.add(saved)
    record_activity(session, project_id, finding_id, sha, user, "added a comment")
    session.commit()
    return {"id": saved.id}


@router.put("/{project_id}/comments/{comment_id}")
def edit_comment(
    project_id: ResourceId,
    comment_id: ResourceId,
    body: CommentInput,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    access_project(project_id, session, user)
    saved = session.get(FindingComment, comment_id)
    if not saved or saved.project_id != project_id:
        raise HTTPException(404, "Comment not found")
    if saved.author_id != user.id:
        raise HTTPException(403, "Only the author can edit a comment")
    if saved.source_sha256 != body.source_sha256:
        raise HTTPException(409, "Comment source version does not match")
    if not body.content.strip():
        raise HTTPException(422, "Comment cannot be empty")
    saved.content = body.content.strip()
    saved.edited_at = now()
    session.add(saved)
    session.add(
        FindingActivity(
            project_id=project_id,
            thread_key=saved.thread_key,
            source_sha256=saved.source_sha256,
            actor_id=user.id,
            description="edited a comment",
        )
    )
    session.commit()
    return {"status": "edited"}


@router.delete("/{project_id}/comments/{comment_id}", status_code=204)
def delete_comment(
    project_id: ResourceId,
    comment_id: ResourceId,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    project = access_project(project_id, session, user)
    saved = session.get(FindingComment, comment_id)
    if not saved or saved.project_id != project_id:
        raise HTTPException(404, "Comment not found")
    if saved.author_id != user.id:
        if project.company_id is None:
            raise HTTPException(403, "Only the author can delete a personal comment")
        membership(session, user, project.company_id, manage=True)
    session.add(
        FindingActivity(
            project_id=project_id,
            thread_key=saved.thread_key,
            source_sha256=saved.source_sha256,
            actor_id=user.id,
            description="removed a comment",
        )
    )
    session.delete(saved)
    session.commit()
