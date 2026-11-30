"""Authenticated workspace views; every aggregate is scoped by project owner."""

import json
from collections import Counter
from typing import Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import select

from app.auth import CurrentUser, DatabaseSession
from app.companies import ActiveCompany, locked, membership
from app.discussions import record_activity
from app.project_access import scope_projects
from app.projects import ApiProject, ProjectRead
from app.source_analysis import SourceAnalysis, SourceProjectId, owned
from app.workspace_store import (
    AnalysisHistory,
    FindingReview,
    SavedReport,
    WorkspacePreference,
    all_findings,
    compact_snapshot,
    now,
)

router = APIRouter(prefix="/workspace", tags=["Workspace"])


class Preferences(BaseModel):
    model_config = ConfigDict(extra="forbid")
    display_name: str = Field(default="", max_length=80)
    default_page: Literal["overview", "projects"] = "projects"
    finding_severity: Literal["all", "high", "medium", "low"] = "all"


class ReviewInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    status: Literal["open", "reviewing", "reviewed", "dismissed"]
    note: str = Field(default="", max_length=2000)


class ReportInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str = Field(min_length=1, max_length=120)
    project_id: int | None = Field(default=None, ge=1, le=2**63 - 1)


def workspace_data(session, user, company=None):
    rows = session.exec(
        select(ApiProject, SourceAnalysis)
        .outerjoin(SourceAnalysis, ApiProject.id == SourceAnalysis.project_id)
        .where(scope_projects(user, company))
        .order_by(ApiProject.id)
    ).all()
    reviews = session.exec(
        select(FindingReview).join(ApiProject).where(scope_projects(user, company))
    ).all()
    review_map = {(r.project_id, r.source_sha256, r.finding_id): r for r in reviews}
    projects = []
    for project, saved in rows:
        analysis = json.loads(saved.report_json) if saved else None
        findings = []
        for finding in all_findings(analysis) if analysis else []:
            review = review_map.get((project.id, analysis["sha256"], finding["id"]))
            findings.append(
                {
                    **finding,
                    "review": {
                        "status": review.status,
                        "note": review.note,
                        "updated_at": review.updated_at,
                    }
                    if review
                    else {"status": "open", "note": "", "updated_at": None},
                }
            )
        projects.append(
            {
                "project": ProjectRead.model_validate(project).model_dump(mode="json"),
                "analysis": analysis,
                "findings": findings,
            }
        )
    return {"projects": projects, "generated_at": now()}


@router.get("")
def read_workspace(session: DatabaseSession, user: CurrentUser, company: ActiveCompany):
    return workspace_data(session, user, company)


@router.get("/preferences", response_model=Preferences)
def read_preferences(session: DatabaseSession, user: CurrentUser):
    return session.get(WorkspacePreference, user.id) or Preferences()


@router.put("/preferences", response_model=Preferences)
def save_preferences(body: Preferences, session: DatabaseSession, user: CurrentUser):
    saved = WorkspacePreference(user_id=user.id, **body.model_dump())
    session.merge(saved)
    session.commit()
    return body


@router.put("/projects/{project_id}/findings/{finding_id}")
def review_finding(
    project_id: SourceProjectId,
    finding_id: str,
    body: ReviewInput,
    session: DatabaseSession,
    user: CurrentUser,
):
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    analysis = json.loads(saved.report_json) if saved else None
    if not analysis or analysis["sha256"] != body.source_sha256:
        raise HTTPException(
            409, "Source changed. Refresh before updating review status."
        )
    if not any(f["id"] == finding_id for f in all_findings(analysis)):
        raise HTTPException(404, "Finding not found in the current analysis")
    review = FindingReview(
        project_id=project_id,
        finding_id=finding_id,
        **body.model_dump(),
        updated_at=now(),
    )
    session.merge(review)
    record_activity(
        session,
        project_id,
        finding_id,
        body.source_sha256,
        user,
        f"marked the finding {body.status}",
    )
    session.commit()
    return {
        "status": review.status,
        "note": review.note,
        "updated_at": review.updated_at,
    }


@router.get("/history")
def history(session: DatabaseSession, user: CurrentUser, company: ActiveCompany):
    rows = session.exec(
        select(AnalysisHistory, ApiProject)
        .join(ApiProject)
        .where(scope_projects(user, company))
        .order_by(AnalysisHistory.id)
    ).all()
    result, previous, seen = [], {}, set()
    for record, project in rows:
        snapshot = json.loads(record.snapshot_json)
        before = previous.get(project.id)
        changes = None
        if before and record.kind != "dependencies":
            old, new = (
                Counter(f["key"] for f in before["findings"]),
                Counter(f["key"] for f in snapshot["findings"]),
            )
            changes = {
                "entry_points_added": sorted(
                    set(snapshot["endpoints"]) - set(before["endpoints"])
                ),
                "entry_points_removed": sorted(
                    set(before["endpoints"]) - set(snapshot["endpoints"])
                ),
                "findings_added": sum((new - old).values()),
                "findings_no_longer_detected": sum((old - new).values()),
            }
        if record.kind != "dependencies":
            previous[project.id] = snapshot
        seen.add(project.id)
        result.append(
            {
                "id": record.id,
                "project_id": project.id,
                "project_name": project.name,
                "kind": record.kind,
                "created_at": record.created_at,
                "snapshot": snapshot,
                "changes": changes,
            }
        )
    # Older installations retained only the latest analysis. Show that baseline
    # honestly; never fabricate previously executed scans.
    for item in workspace_data(session, user, company)["projects"]:
        if item["analysis"] and item["project"]["id"] not in seen:
            a, p = item["analysis"], item["project"]
            result.append(
                {
                    "id": -p["id"],
                    "project_id": p["id"],
                    "project_name": p["name"],
                    "kind": "baseline",
                    "created_at": a["analyzed_at"],
                    "snapshot": compact_snapshot(a),
                    "changes": None,
                }
            )
    return sorted(result, key=lambda r: (r["created_at"], r["id"]), reverse=True)


@router.get("/reports")
def reports(session: DatabaseSession, user: CurrentUser, company: ActiveCompany):
    return [
        {"id": r.id, "title": r.title, "created_at": r.created_at}
        for r in session.exec(
            select(SavedReport)
            .where(
                SavedReport.company_id == company
                if company is not None
                else (
                    SavedReport.company_id.is_(None) & (SavedReport.user_id == user.id)
                )
            )
            .order_by(SavedReport.id.desc())
        ).all()
    ]


@router.post("/reports", status_code=201)
def save_report(
    body: ReportInput,
    session: DatabaseSession,
    user: CurrentUser,
    company: ActiveCompany,
):
    locked(session)
    if company is not None:
        membership(session, user, company)
    if not body.title.strip():
        raise HTTPException(422, "Report title is required")
    data = workspace_data(session, user, company)
    if body.project_id is not None:
        project = owned(body.project_id, session, user)
        if project.company_id != company:
            raise HTTPException(409, "Choose a project in the selected workspace")
        data["projects"] = [
            p for p in data["projects"] if p["project"]["id"] == body.project_id
        ]
    if not any(p["analysis"] for p in data["projects"]):
        raise HTTPException(409, "Analyze at least one project before saving a report.")
    saved = SavedReport(
        user_id=user.id,
        company_id=company,
        title=body.title.strip(),
        content_json=json.dumps(data),
    )
    session.add(saved)
    session.commit()
    session.refresh(saved)
    return {"id": saved.id, "title": saved.title, "created_at": saved.created_at}


@router.get("/reports/{report_id}")
def read_report(
    report_id: SourceProjectId, session: DatabaseSession, user: CurrentUser
):
    saved = session.get(SavedReport, report_id)
    if saved is None:
        raise HTTPException(404, "Report not found")
    if saved.company_id is not None:
        membership(session, user, saved.company_id)
    elif saved.user_id != user.id:
        raise HTTPException(404, "Report not found")
    return {
        "id": saved.id,
        "title": saved.title,
        "created_at": saved.created_at,
        "data": json.loads(saved.content_json),
    }


@router.delete("/reports/{report_id}", status_code=204)
def delete_report(
    report_id: SourceProjectId, session: DatabaseSession, user: CurrentUser
):
    locked(session)
    saved = session.get(SavedReport, report_id)
    if saved is None:
        raise HTTPException(404, "Report not found")
    if saved.company_id is not None:
        membership(session, user, saved.company_id, manage=True)
    elif saved.user_id != user.id:
        raise HTTPException(404, "Report not found")
    session.delete(saved)
    session.commit()
