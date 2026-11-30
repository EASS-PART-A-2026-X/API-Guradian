"""Persist workspace preferences, triage and compact source-analysis history."""

import hashlib
import json
from datetime import UTC, datetime

from sqlmodel import Field, SQLModel, select


def now():
    return datetime.now(UTC).isoformat()


class WorkspacePreference(SQLModel, table=True):
    user_id: int = Field(primary_key=True, foreign_key="users.id")
    display_name: str = ""
    default_page: str = "projects"
    finding_severity: str = "all"


class FindingReview(SQLModel, table=True):
    project_id: int = Field(primary_key=True, foreign_key="api_projects.id")
    source_sha256: str = Field(primary_key=True)
    finding_id: str = Field(primary_key=True)
    status: str = "open"
    note: str = ""
    updated_at: str = Field(default_factory=now)


class AnalysisHistory(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    project_id: int = Field(foreign_key="api_projects.id", index=True)
    kind: str = "source"
    created_at: str = Field(default_factory=now)
    snapshot_json: str


class SavedReport(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    title: str
    created_at: str = Field(default_factory=now)
    content_json: str
    company_id: int | None = Field(default=None, foreign_key="company.id", index=True)


def auth_findings(analysis):
    """Keep level-one review signals distinct from code vulnerability findings."""
    result = []
    for entry in analysis.get("endpoints", []):
        if entry["status"] == "auth_signals":
            continue
        unresolved = entry["status"] != "no_auth_detected"
        result.append(
            {
                "id": "auth-" + entry["id"],
                "rule": "authentication-signal",
                "level": 1,
                "severity": "low" if unresolved else "medium",
                "confidence": "medium",
                "title": "Authentication needs review"
                if unresolved
                else "No authentication signal detected",
                "summary": (entry.get("assessment") or {}).get(
                    "summary",
                    "Review the route protection and surrounding configuration.",
                ),
                "impact": "A static signal requires review; public routes may be intentional.",
                "evidence": [
                    {
                        "file": entry["file"],
                        "line": entry["line"],
                        "message": entry["method"] + " " + entry["path"],
                    }
                ],
                "limitations": [
                    "Absence of a recognized guard does not demonstrate anonymous runtime access."
                ],
                "endpoint_ids": [entry["id"]],
            }
        )
    return result


def all_findings(analysis):
    return auth_findings(analysis) + [
        {
            **finding,
            "endpoint_ids": [
                e["id"]
                for e in analysis.get("endpoints", [])
                if finding["id"] in e.get("finding_ids", [])
            ],
        }
        for finding in analysis.get("code_findings", [])
    ]


def compact_snapshot(analysis):
    endpoints = {e["method"] + " " + e["path"] for e in analysis.get("endpoints", [])}
    # IDs/line numbers can change when unrelated lines move. Match rule, file and
    # linked route identity for comparisons, retaining multiplicity in the list.
    entries = {e["id"]: e for e in analysis.get("endpoints", [])}
    findings = []
    for finding in all_findings(analysis):
        routes = sorted(
            entries[i]["method"] + " " + entries[i]["path"]
            for i in finding["endpoint_ids"]
        )
        files = sorted({e["file"] for e in finding.get("evidence", [])})
        key = hashlib.sha256(
            json.dumps(
                [finding["rule"], files, routes, finding["title"]], sort_keys=True
            ).encode()
        ).hexdigest()
        findings.append(
            {
                "key": key,
                "title": finding["title"],
                "severity": finding["severity"],
                "files": files,
            }
        )
    return {
        "sha256": analysis["sha256"],
        "analyzed_at": analysis["analyzed_at"],
        "filename": analysis["filename"],
        "frameworks": analysis.get("frameworks", []),
        "github": analysis.get("github"),
        "endpoints": sorted(endpoints),
        "findings": findings,
        "dependency_scan": analysis.get("dependency_scan"),
    }


def record_analysis(session, project_id, analysis, kind="source"):
    session.add(
        AnalysisHistory(
            project_id=project_id,
            kind=kind,
            created_at=analysis["analyzed_at"] if kind == "baseline" else now(),
            snapshot_json=json.dumps(compact_snapshot(analysis)),
        )
    )


def seed_previous(session, project_id, previous):
    if (
        previous
        and session.exec(
            select(AnalysisHistory.id)
            .where(AnalysisHistory.project_id == project_id)
            .limit(1)
        ).first()
        is None
    ):
        record_analysis(
            session, project_id, json.loads(previous.report_json), "baseline"
        )
