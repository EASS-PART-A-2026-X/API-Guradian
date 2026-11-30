"""Private companies, username invitations and membership administration."""

import time
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Path
from pydantic import BaseModel, ConfigDict
from pydantic import Field as InputField
from sqlalchemy import delete
from sqlmodel import Field, SQLModel, select

from app.auth import CurrentUser, DatabaseSession, User, Username
from app.workspace_store import now

ResourceId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class Company(SQLModel, table=True):
    __table_args__ = {"sqlite_autoincrement": True}
    id: int | None = Field(default=None, primary_key=True)
    name: str
    owner_id: int = Field(foreign_key="users.id")
    created_at: str = Field(default_factory=now)


class Membership(SQLModel, table=True):
    company_id: int = Field(primary_key=True, foreign_key="company.id")
    user_id: int = Field(primary_key=True, foreign_key="users.id")
    role: str = "member"
    joined_at: str = Field(default_factory=now)


class CompanyInvitation(SQLModel, table=True):
    company_id: int = Field(primary_key=True, foreign_key="company.id")
    user_id: int = Field(primary_key=True, foreign_key="users.id")
    invited_by: int = Field(foreign_key="users.id")
    created_at: str = Field(default_factory=now)
    expires_at: int


class CompanyInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = InputField(min_length=1, max_length=100)


class InviteInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Username


class RoleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: Literal["admin", "member"]


def locked(session):
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")


def membership(session, user, company_id, manage=False, owner=False):
    company = session.get(Company, company_id)
    member = session.get(Membership, (company_id, user.id))
    if not company or not member:
        raise HTTPException(404, "Company not found")
    if owner and company.owner_id != user.id:
        raise HTTPException(403, "Only the company owner can do this")
    if manage and company.owner_id != user.id and member.role != "admin":
        raise HTTPException(403, "Company owner or admin access is required")
    return company, member


def company_role(company, member):
    return "owner" if company.owner_id == member.user_id else member.role


def active_company(
    session: DatabaseSession,
    user: CurrentUser,
    x_company_id: Annotated[int | None, Header(ge=1, le=2**63 - 1)] = None,
):
    if x_company_id is not None:
        membership(session, user, x_company_id)
    return x_company_id


ActiveCompany = Annotated[int | None, Depends(active_company)]
router = APIRouter(tags=["Private company workspaces"])


@router.get("/companies")
def my_companies(session: DatabaseSession, user: CurrentUser):
    return [
        {"id": c.id, "name": c.name, "role": company_role(c, m)}
        for c, m in session.exec(
            select(Company, Membership)
            .join(Membership)
            .where(Membership.user_id == user.id)
        ).all()
    ]


@router.post("/companies", status_code=201)
def create_company(body: CompanyInput, session: DatabaseSession, user: CurrentUser):
    if not body.name.strip():
        raise HTTPException(422, "Company name is required")
    company = Company(name=body.name.strip(), owner_id=user.id)
    session.add(company)
    session.flush()
    session.add(Membership(company_id=company.id, user_id=user.id))
    session.commit()
    return {"id": company.id, "name": company.name, "role": "owner"}


@router.get("/companies/{company_id}")
def company_detail(company_id: ResourceId, session: DatabaseSession, user: CurrentUser):
    company, actor = membership(session, user, company_id)
    members = [
        {"user_id": u.id, "username": u.username, "role": company_role(company, m)}
        for m, u in session.exec(
            select(Membership, User)
            .join(User)
            .where(Membership.company_id == company_id)
        ).all()
    ]
    invitations = []
    if company_role(company, actor) in {"owner", "admin"}:
        invitations = [
            {"user_id": u.id, "username": u.username, "expires_at": i.expires_at}
            for i, u in session.exec(
                select(CompanyInvitation, User)
                .join(User, CompanyInvitation.user_id == User.id)
                .where(
                    CompanyInvitation.company_id == company_id,
                    CompanyInvitation.expires_at > time.time(),
                )
            ).all()
        ]
    return {
        "id": company.id,
        "name": company.name,
        "role": company_role(company, actor),
        "members": members,
        "invitations": invitations,
    }


@router.post("/companies/{company_id}/invitations", status_code=201)
def invite(
    company_id: ResourceId,
    body: InviteInput,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    membership(session, user, company_id, manage=True)
    target = session.exec(select(User).where(User.username == body.username)).first()
    if not target:
        raise HTTPException(404, "No registered user has that username")
    if session.get(Membership, (company_id, target.id)):
        raise HTTPException(409, "This user is already a company member")
    existing = session.get(CompanyInvitation, (company_id, target.id))
    if existing and existing.expires_at > time.time():
        raise HTTPException(409, "This user already has a pending invitation")
    session.merge(
        CompanyInvitation(
            company_id=company_id,
            user_id=target.id,
            invited_by=user.id,
            expires_at=int(time.time()) + 7 * 86400,
        )
    )
    session.commit()
    return {"username": target.username, "status": "invited"}


@router.delete("/companies/{company_id}/invitations/{user_id}", status_code=204)
def revoke_invite(
    company_id: ResourceId,
    user_id: ResourceId,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    membership(session, user, company_id, manage=True)
    session.exec(
        delete(CompanyInvitation).where(
            CompanyInvitation.company_id == company_id,
            CompanyInvitation.user_id == user_id,
        )
    )
    session.commit()


@router.get("/company-invitations")
def invitations(session: DatabaseSession, user: CurrentUser):
    return [
        {
            "company_id": c.id,
            "company_name": c.name,
            "invited_by": u.username,
            "expires_at": i.expires_at,
        }
        for i, c, u in session.exec(
            select(CompanyInvitation, Company, User)
            .join(Company, CompanyInvitation.company_id == Company.id)
            .join(User, CompanyInvitation.invited_by == User.id)
            .where(
                CompanyInvitation.user_id == user.id,
                CompanyInvitation.expires_at > time.time(),
            )
        ).all()
    ]


@router.post("/company-invitations/{company_id}/{decision}")
def respond_invite(
    company_id: ResourceId,
    decision: Literal["accept", "decline"],
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    invitation = session.get(CompanyInvitation, (company_id, user.id))
    if not invitation or invitation.expires_at <= time.time():
        raise HTTPException(404, "Invitation not found or expired")
    if decision == "accept" and not session.get(Membership, (company_id, user.id)):
        session.add(Membership(company_id=company_id, user_id=user.id))
    session.delete(invitation)
    session.commit()
    return {"status": decision}


@router.put("/companies/{company_id}/members/{user_id}")
def change_role(
    company_id: ResourceId,
    user_id: ResourceId,
    body: RoleInput,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    company, _ = membership(session, user, company_id, owner=True)
    target = session.get(Membership, (company_id, user_id))
    if not target:
        raise HTTPException(404, "Member not found")
    if company.owner_id == user_id:
        raise HTTPException(409, "Transfer ownership before changing the owner's role")
    target.role = body.role
    session.add(target)
    session.commit()
    return {"role": body.role}


@router.delete("/companies/{company_id}/members/{user_id}", status_code=204)
def remove_member(
    company_id: ResourceId,
    user_id: ResourceId,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    company, actor = membership(session, user, company_id)
    target = session.get(Membership, (company_id, user_id))
    if not target:
        raise HTTPException(404, "Member not found")
    if company.owner_id == user_id:
        raise HTTPException(409, "Transfer ownership before leaving the company")
    if user_id != user.id and (
        company_role(company, actor) == "member"
        or (
            actor.role == "admin"
            and company.owner_id != user.id
            and target.role == "admin"
        )
    ):
        raise HTTPException(
            403, "Only the owner can remove admins; admins can remove members"
        )
    session.delete(target)
    session.commit()


@router.post("/companies/{company_id}/transfer/{user_id}")
def transfer_owner(
    company_id: ResourceId,
    user_id: ResourceId,
    session: DatabaseSession,
    user: CurrentUser,
):
    locked(session)
    company, previous = membership(session, user, company_id, owner=True)
    target = session.get(Membership, (company_id, user_id))
    if not target or user_id == user.id:
        raise HTTPException(409, "Choose another existing member")
    company.owner_id = user_id
    previous.role = "admin"
    target.role = "member"
    session.add(company)
    session.add(previous)
    session.add(target)
    session.commit()
    return {"status": "transferred"}


@router.delete("/companies/{company_id}", status_code=204)
def delete_company(company_id: ResourceId, session: DatabaseSession, user: CurrentUser):
    from app.projects import ApiProject
    from app.workspace_store import SavedReport

    locked(session)
    company, _ = membership(session, user, company_id, owner=True)
    if session.exec(
        select(ApiProject.id).where(ApiProject.company_id == company_id)
    ).first():
        raise HTTPException(409, "Delete company projects before deleting the company")
    session.exec(delete(SavedReport).where(SavedReport.company_id == company_id))
    session.exec(
        delete(CompanyInvitation).where(CompanyInvitation.company_id == company_id)
    )
    session.exec(delete(Membership).where(Membership.company_id == company_id))
    session.delete(company)
    session.commit()
