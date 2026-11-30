from typing import Annotated

from pydantic import (
    BaseModel,
    ConfigDict,
    HttpUrl,
    StringConstraints,
    field_validator,
)
from sqlmodel import Field, SQLModel

ProjectName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)
]
ProjectDescription = Annotated[
    str, StringConstraints(strip_whitespace=True, max_length=1000)
]


class ProjectInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: ProjectName
    base_url: HttpUrl | None = None
    description: ProjectDescription | None = None
    company_id: int | None = Field(default=None, ge=1, le=2**63 - 1)

    @field_validator("base_url")
    @classmethod
    def validate_base_url(cls, url: HttpUrl | None) -> HttpUrl | None:
        if url is None:
            return None
        if url.username is not None or url.password is not None:
            raise ValueError("Base URL must not include credentials")
        if url.query is not None or url.fragment is not None:
            raise ValueError("Base URL must not include a query string or fragment")
        return url


class ProjectRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: ProjectName
    base_url: HttpUrl | None
    description: ProjectDescription | None
    company_id: int | None = None

    @field_validator("base_url", mode="before")
    @classmethod
    def empty_url(cls, value):
        return value or None


class ApiProject(SQLModel, table=True):
    __tablename__ = "api_projects"
    __table_args__ = {"sqlite_autoincrement": True}

    id: int | None = Field(default=None, primary_key=True)
    name: str
    base_url: str
    description: str | None = None

    owner_id: int | None = Field(default=None, foreign_key="users.id", index=True)
    company_id: int | None = Field(default=None, foreign_key="company.id", index=True)
