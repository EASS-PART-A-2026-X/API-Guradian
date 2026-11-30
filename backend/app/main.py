import os
from contextlib import asynccontextmanager
from pathlib import Path as FilePath
from typing import Annotated

from fastapi import (
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Path,
    Request,
    Response,
    status,
)
from fastapi.exception_handlers import request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from sqlalchemy import delete, update
from sqlalchemy.engine import Engine
from sqlmodel import SQLModel, create_engine, select

from app.ai_reviews import AIReview
from app.ai_reviews import router as ai_router
from app.auth import CurrentUser, DatabaseSession
from app.auth import router as auth_router
from app.checks import EndpointCheck
from app.checks import router as checks_router
from app.companies import ActiveCompany, locked, membership
from app.companies import router as company_router
from app.dependency_scan import DependencyLease
from app.dependency_scan import router as dependency_router
from app.discussions import FindingActivity, FindingComment
from app.discussions import router as discussion_router
from app.github_import import router as github_router
from app.inventory import ProjectSpecification
from app.inventory import router as inventory_router
from app.local_config import load_local_ai_settings
from app.project_access import access_project, scope_projects
from app.projects import ApiProject, ProjectInput, ProjectRead
from app.source_analysis import ProjectSource, SourceAnalysis
from app.source_analysis import router as source_router
from app.verification import VerificationRun
from app.verification import router as verification_router
from app.workspace import router as workspace_router
from app.workspace_store import AnalysisHistory, FindingReview

DEFAULT_DATABASE_URL = "sqlite:///data/api_guardian.db"
ProjectId = Annotated[int, Path(ge=1, le=2**63 - 1)]


def verify_request(
    request: Request, x_api_guardian: Annotated[str | None, Header()] = None
) -> None:
    # Cross-origin HTML forms cannot send this header, and no CORS policy
    # permits other origins to send authenticated writes.
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and x_api_guardian != "1":
        raise HTTPException(403, "Missing request verification header")


def initialize_database(engine: Engine) -> None:
    with engine.begin() as connection:
        # SQLite needs an explicit transaction for atomic DDL. The write lock
        # also prevents another startup from migrating the same table.
        connection.exec_driver_sql("BEGIN IMMEDIATE")
        schema = connection.exec_driver_sql(
            "SELECT sql FROM sqlite_schema WHERE type = 'table' AND name = 'api_projects'"
        ).scalar_one_or_none()
        if schema is None:
            SQLModel.metadata.create_all(connection)
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username_normalized ON users(lower(username))"
            )
            return

        columns = {
            row[1]
            for row in connection.exec_driver_sql("PRAGMA table_info(api_projects)")
        }
        if "company_id" not in columns:
            connection.exec_driver_sql(
                "ALTER TABLE api_projects ADD COLUMN company_id INTEGER REFERENCES company(id)"
            )
        report_columns = {
            r[1] for r in connection.exec_driver_sql("PRAGMA table_info(savedreport)")
        }
        if report_columns and "company_id" not in report_columns:
            connection.exec_driver_sql(
                "ALTER TABLE savedreport ADD COLUMN company_id INTEGER REFERENCES company(id)"
            )
        if "AUTOINCREMENT" in schema.upper():
            if "owner_id" not in columns:
                connection.exec_driver_sql(
                    "ALTER TABLE api_projects ADD COLUMN owner_id INTEGER REFERENCES users(id)"
                )
            SQLModel.metadata.create_all(connection)
            connection.exec_driver_sql(
                "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username_normalized ON users(lower(username))"
            )
            connection.exec_driver_sql(
                "CREATE INDEX IF NOT EXISTS ix_api_projects_owner_id ON api_projects(owner_id)"
            )
            return

        connection.exec_driver_sql(
            "ALTER TABLE api_projects RENAME TO api_projects_old"
        )
        SQLModel.metadata.create_all(connection)
        connection.exec_driver_sql(
            "CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username_normalized ON users(lower(username))"
        )
        owner_column = "owner_id" if "owner_id" in columns else "NULL"
        connection.exec_driver_sql(
            "INSERT INTO api_projects (id, name, base_url, description, owner_id) "
            f"SELECT id, name, base_url, description, {owner_column} FROM api_projects_old"
        )
        connection.exec_driver_sql("DROP TABLE api_projects_old")


def create_app(database_url: str | None = None) -> FastAPI:
    engine = create_engine(
        database_url or os.getenv("DATABASE_URL", DEFAULT_DATABASE_URL),
        connect_args={"check_same_thread": False},
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        FilePath(engine.url.database).parent.mkdir(parents=True, exist_ok=True)
        try:
            initialize_database(engine)
            yield
        finally:
            engine.dispose()

    app = FastAPI(
        title="API Guardian",
        version="0.2.0",
        lifespan=lifespan,
        dependencies=[Depends(verify_request)],
    )
    app.state.engine = engine
    app.include_router(auth_router)
    app.include_router(inventory_router)
    app.include_router(checks_router)
    app.include_router(source_router)
    app.include_router(github_router)
    app.include_router(dependency_router)
    app.include_router(verification_router)
    app.include_router(workspace_router)
    app.include_router(ai_router)
    app.include_router(company_router)
    app.include_router(discussion_router)

    @app.middleware("http")
    async def protect_requests(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith(
            (
                "/auth",
                "/projects",
                "/workspace",
                "/ai",
                "/companies",
                "/company-invitations",
            )
        ):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(RequestValidationError)
    async def redact_base_url_errors(
        request: Request, exc: RequestValidationError
    ) -> Response:
        errors = [error.copy() for error in exc.errors()]
        for error in errors:
            location = tuple(error["loc"])
            if (
                request.url.path.startswith("/auth")
                or request.url.path.endswith("/verifications")
                or location == ("body",)
                or location[:2] == ("body", "base_url")
                or location[:2] == ("body", "content")
                or location[:2] == ("body", "repository")
            ):
                error.pop("input", None)
        return await request_validation_exception_handler(
            request, RequestValidationError(errors)
        )

    def project_not_found() -> HTTPException:
        return HTTPException(status.HTTP_404_NOT_FOUND, "API project not found")

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/projects", status_code=status.HTTP_201_CREATED)
    def create_project(
        body: ProjectInput, session: DatabaseSession, user: CurrentUser
    ) -> ProjectRead:
        locked(session)
        if body.company_id is not None:
            membership(session, user, body.company_id)
        project = ApiProject.model_validate(
            {
                **body.model_dump(mode="json"),
                "base_url": str(body.base_url) if body.base_url else "",
                "owner_id": user.id,
            }
        )
        session.add(project)
        session.flush()
        result = ProjectRead.model_validate(project)
        session.commit()
        return result

    @app.get("/projects", response_model=list[ProjectRead])
    def list_projects(
        session: DatabaseSession, user: CurrentUser, company: ActiveCompany
    ) -> list[ApiProject]:
        return list(
            session.exec(
                select(ApiProject)
                .where(scope_projects(user, company))
                .order_by(ApiProject.id)
            ).all()
        )

    @app.get("/projects/{project_id}", response_model=ProjectRead)
    def read_project(
        project_id: ProjectId, session: DatabaseSession, user: CurrentUser
    ) -> ApiProject:
        return access_project(project_id, session, user)

    @app.put("/projects/{project_id}")
    def replace_project(
        project_id: ProjectId,
        body: ProjectInput,
        session: DatabaseSession,
        user: CurrentUser,
    ) -> ProjectRead:
        locked(session)
        project_before = access_project(project_id, session, user, manage=True)
        if project_before.company_id != body.company_id:
            if project_before.company_id is not None or body.company_id is None:
                raise HTTPException(
                    409, "Company projects cannot be moved to another workspace"
                )
            membership(session, user, body.company_id)
        statement = (
            update(ApiProject)
            .where(ApiProject.id == project_id)
            .values(
                **{
                    **body.model_dump(mode="json"),
                    "base_url": str(body.base_url) if body.base_url else "",
                }
            )
            .returning(ApiProject)
        )
        project = session.exec(statement).scalar_one_or_none()
        if project is None:
            raise project_not_found()
        result = ProjectRead.model_validate(project)
        session.commit()
        return result

    @app.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_project(
        project_id: ProjectId, session: DatabaseSession, user: CurrentUser
    ) -> Response:
        locked(session)
        access_project(project_id, session, user, manage=True)
        session.exec(
            delete(FindingComment).where(FindingComment.project_id == project_id)
        )
        session.exec(
            delete(FindingActivity).where(FindingActivity.project_id == project_id)
        )
        session.exec(
            delete(EndpointCheck).where(EndpointCheck.project_id == project_id)
        )
        session.exec(
            delete(VerificationRun).where(VerificationRun.project_id == project_id)
        )
        session.exec(
            delete(DependencyLease).where(DependencyLease.project_id == project_id)
        )
        session.exec(
            delete(SourceAnalysis).where(SourceAnalysis.project_id == project_id)
        )
        session.exec(
            delete(AnalysisHistory).where(AnalysisHistory.project_id == project_id)
        )
        session.exec(delete(AIReview).where(AIReview.project_id == project_id))
        session.exec(
            delete(FindingReview).where(FindingReview.project_id == project_id)
        )
        session.exec(
            delete(ProjectSource).where(ProjectSource.project_id == project_id)
        )
        session.exec(
            delete(ProjectSpecification).where(
                ProjectSpecification.project_id == project_id
            )
        )
        statement = (
            delete(ApiProject)
            .where(ApiProject.id == project_id)
            .returning(ApiProject.id)
        )
        if session.exec(statement).scalar_one_or_none() is None:
            raise project_not_found()
        session.commit()
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    return app


load_local_ai_settings()
app = create_app()
