"""One access rule for projects and all their source-derived resources."""

from fastapi import HTTPException
from sqlalchemy import and_, or_
from sqlmodel import select

from app.companies import Membership, membership
from app.projects import ApiProject


def visible_projects(user):
    companies = select(Membership.company_id).where(Membership.user_id == user.id)
    return or_(
        and_(ApiProject.company_id.is_(None), ApiProject.owner_id == user.id),
        ApiProject.company_id.in_(companies),
    )


def scope_projects(user, company_id):
    if company_id is not None:
        return ApiProject.company_id == company_id
    return and_(ApiProject.company_id.is_(None), ApiProject.owner_id == user.id)


def access_project(project_id, session, user, manage=False):
    project = session.exec(
        select(ApiProject).where(ApiProject.id == project_id, visible_projects(user))
    ).first()
    if project is None:
        raise HTTPException(404, "API project not found")
    if project.company_id is not None:
        membership(session, user, project.company_id, manage=manage)
    return project
