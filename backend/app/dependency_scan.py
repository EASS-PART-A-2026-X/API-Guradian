"""Owner-only source-bound OSV lookups; sends package coordinates, never source."""

import json
import re
import time
from datetime import UTC, datetime
from typing import Annotated, Literal

import anyio
import httpx2 as httpx
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlmodel import Field as Column
from sqlmodel import SQLModel

from app.auth import CurrentUser, DatabaseSession
from app.dependency_inventory import Advisory, DependencyScan, normalize
from app.source_analysis import Analysis, SourceAnalysis, SourceProjectId, owned

router = APIRouter()


class DependencyLease(SQLModel, table=True):
    __tablename__ = "dependency_scan_leases"
    project_id: int = Column(primary_key=True, foreign_key="api_projects.id")
    started: float


class ScanInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_sha256: str = Field(pattern="^[a-f0-9]{64}$")
    allow_package_lookup: Literal[True]


async def osv_client():
    async with httpx.AsyncClient(
        timeout=5,
        follow_redirects=False,
        trust_env=False,
        headers={"Accept": "application/json", "Accept-Encoding": "identity"},
    ) as client:
        yield client


async def read_json(client, method, path, payload=None):
    async with client.stream(
        method, "https://api.osv.dev/v1/" + path, json=payload
    ) as response:
        if (
            response.status_code != 200
            or response.headers.get("content-encoding", "identity") != "identity"
        ):
            raise ValueError("OSV did not return a supported response")
        data = bytearray()
        async for chunk in response.aiter_raw():
            data.extend(chunk)
            if len(data) > 1024 * 1024:
                raise ValueError("OSV response exceeded the inspection limit")
        parsed = json.loads(data)
        if not isinstance(parsed, dict):
            raise TypeError("OSV returned an unreadable response")
        return parsed


def enrich(advisory, record, package):
    if record.get("id") != advisory.id:
        raise ValueError("Mismatched advisory")
    if record.get("withdrawn"):
        return False
    advisory.summary = str(
        record.get("summary")
        or "Known advisory reported for this declared package version."
    )[:1000]
    advisory.aliases = [str(a)[:150] for a in record.get("aliases", [])[:20]]
    advisory.modified = str(record.get("modified", ""))[:60] or None
    severity = record.get("database_specific", {}).get("severity", "")
    matching = [
        item
        for item in record.get("affected", [])
        if item.get("package", {}).get("ecosystem") == package.ecosystem
        and normalize(item.get("package", {}).get("name", ""), package.ecosystem)
        == package.name
    ]
    if not severity:
        severity = next(
            (
                item.get("database_specific", {}).get("severity")
                for item in matching
                if item.get("database_specific", {}).get("severity")
            ),
            "",
        )
    advisory.severity = {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MODERATE": "medium",
        "MEDIUM": "medium",
        "LOW": "low",
    }.get(str(severity).upper(), "unknown")
    fixed = {
        event["fixed"]
        for item in matching
        for range_ in item.get("ranges", [])
        for event in range_.get("events", [])
        if isinstance(event.get("fixed"), str)
        and len(event["fixed"]) <= 100
        and range_.get("type") in {"ECOSYSTEM", "SEMVER"}
    }
    advisory.fixed_versions = sorted(fixed)[:20]
    advisory.details_available = True
    return True


async def perform_scan(client, analysis):
    packages = analysis.dependencies.packages
    pinned = [p for p in packages if p.version]
    queried = pinned[:100]
    result = DependencyScan(
        source_sha256=analysis.sha256,
        checked_at=datetime.now(UTC).isoformat(),
        status="complete",
        queried_packages=len(queried),
        unresolved_packages=len(packages) - len(pinned),
    )
    if len(pinned) > 100:
        result.status = "partial"
        result.notices.append(
            "Only the first 100 exact package versions were queried; remaining packages were not checked."
        )
    if result.unresolved_packages:
        result.notices.append(
            "Version ranges, local/git sources and unresolved declarations were not queried. Upload an exact lockfile for better coverage."
        )
    if not queried:
        result.status = "not_checked"
        result.notices.append(
            "No exact supported package versions are available for lookup."
        )
        return result
    batch = await read_json(
        client,
        "POST",
        "querybatch",
        {
            "queries": [
                {
                    "package": {"name": p.name, "ecosystem": p.ecosystem},
                    "version": p.version,
                }
                for p in queried
            ]
        },
    )
    rows = batch.get("results")
    if not isinstance(rows, list) or len(rows) != len(queried):
        raise ValueError("OSV returned an incomplete batch")
    ids = []
    for package, row in zip(queried, rows, strict=True):
        if (
            not isinstance(row, dict)
            or "error" in row
            or not isinstance(row.get("vulns", []), list)
        ):
            raise ValueError("OSV could not check every requested package")
        if row.get("next_page_token"):
            result.status = "partial"
            result.notices.append(
                "OSV has additional result pages; this bounded lookup did not inspect them."
            )
        for item in row.get("vulns", [])[:100]:
            identifier = item.get("id") if isinstance(item, dict) else None
            if not isinstance(identifier, str) or not re.fullmatch(
                r"[A-Za-z0-9][A-Za-z0-9._-]{0,149}", identifier
            ):
                raise ValueError("OSV returned an unsupported advisory ID")
            if len(result.advisories) >= 300:
                result.status = "partial"
                result.notices.append("Advisory associations limited to 300.")
                break
            if not any(
                a.id == identifier and a.package_id == package.id
                for a in result.advisories
            ):
                result.advisories.append(
                    Advisory(
                        id=identifier,
                        package_id=package.id,
                        summary="OSV reported an advisory for this exact declared version; details are not yet available.",
                    )
                )
            if identifier not in ids:
                ids.append(identifier)
        if len(row.get("vulns", [])) > 100:
            result.status = "partial"
            result.notices.append(
                "A package exceeded 100 advisory matches; additional matches were not inspected."
            )
    for identifier in ids[:40]:
        try:
            record = await read_json(client, "GET", "vulns/" + identifier)
            for advisory in list(result.advisories):
                if advisory.id == identifier:
                    package = next(p for p in queried if p.id == advisory.package_id)
                    if not enrich(advisory, record, package):
                        result.advisories.remove(advisory)
        except (
            ValueError,
            TypeError,
            AttributeError,
            httpx.HTTPError,
            TimeoutError,
            RecursionError,
        ):
            result.status = "partial"
            result.notices.append(
                "Some advisory details could not be retrieved or parsed. IDs remain visible, with unknown severity and no inferred fix."
            )
    if len(ids) > 40:
        result.status = "partial"
        result.notices.append(
            "Detailed advisory retrieval limited to 40 unique IDs; other matches remain visible without details."
        )
    result.notices = list(dict.fromkeys(result.notices))
    result.notices.append(
        "Matches concern declared package versions, not confirmed runtime reachability. No known matches is not a security certificate. Advisory fix versions may belong to different release branches; review compatibility before upgrading."
    )
    return result


@router.post("/projects/{project_id}/dependency-scan")
async def scan_dependencies(
    project_id: SourceProjectId,
    body: ScanInput,
    session: DatabaseSession,
    user: CurrentUser,
    client: Annotated[httpx.AsyncClient, Depends(osv_client)],
) -> Analysis:
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    analysis = Analysis.model_validate_json(saved.report_json) if saved else None
    if not analysis or analysis.sha256 != body.source_sha256:
        raise HTTPException(
            409,
            "Source changed or is unavailable. Reload the analysis before scanning dependencies.",
        )
    if analysis.dependencies is None:
        raise HTTPException(
            409, "Re-import this older report to collect dependency manifests."
        )
    lease = session.get(DependencyLease, project_id)
    if lease and time.time() - lease.started < 25:
        raise HTTPException(
            429, "Wait 25 seconds between dependency scans on this project."
        )
    session.merge(DependencyLease(project_id=project_id, started=time.time()))
    session.commit()
    try:
        with anyio.fail_after(20):
            result = await perform_scan(client, analysis)
    except TimeoutError:
        raise HTTPException(
            504,
            "Dependency lookup timed out. Previous results are preserved; try again later.",
        ) from None
    except (ValueError, TypeError, AttributeError, httpx.HTTPError, RecursionError):
        raise HTTPException(
            502,
            "OSV lookup failed or returned an unreadable reply. Previous results are preserved.",
        ) from None
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    current = Analysis.model_validate_json(saved.report_json) if saved else None
    if not current or current.sha256 != analysis.sha256:
        raise HTTPException(
            409,
            "Source changed during the dependency lookup. Reload and scan the current source.",
        )
    current.dependency_scan = result
    from app.workspace_store import record_analysis, seed_previous

    seed_previous(session, project_id, saved)
    record_analysis(
        session, project_id, current.model_dump(mode="json"), "dependencies"
    )
    saved.report_json = current.model_dump_json()
    session.add(saved)
    session.commit()
    return current
