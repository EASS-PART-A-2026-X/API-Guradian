import hashlib
import hmac
import os
import secrets
import time
from collections.abc import Iterator
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, StringConstraints
from pydantic import Field as InputField
from sqlalchemy import delete
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.exc import IntegrityError
from sqlmodel import Field, Session, SQLModel, select

COOKIE_NAME = "guardian_session"
SESSION_SECONDS = 24 * 60 * 60
Username = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True, to_lower=True, pattern=r"^[a-zA-Z0-9_]{3,40}$"
    ),
]


class User(SQLModel, table=True):
    __tablename__ = "users"
    id: int | None = Field(default=None, primary_key=True)
    username: str = Field(unique=True, index=True)
    password_hash: str


class LoginSession(SQLModel, table=True):
    __tablename__ = "login_sessions"
    token_hash: str = Field(primary_key=True)
    user_id: int = Field(foreign_key="users.id", index=True)
    expires_at: int


class AuthLimit(SQLModel, table=True):
    __tablename__ = "auth_limits"
    address: str = Field(primary_key=True)
    attempts: int = 0
    expires_at: int


class Credentials(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: Username
    password: str = InputField(min_length=12, max_length=128)


class UserRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    username: str


def get_session(request: Request) -> Iterator[Session]:
    with Session(request.app.state.engine) as session:
        yield session


DatabaseSession = Annotated[Session, Depends(get_session)]


def password_hash(password: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(
        password.encode(),
        salt=bytes.fromhex(salt),
        n=2**17,
        r=8,
        p=1,
        maxmem=256 * 1024 * 1024,
    )
    return f"scrypt${salt}${digest.hex()}"


DUMMY_HASH = password_hash("dummy password for timing")


def current_user(request: Request, session: DatabaseSession) -> User:
    token = request.cookies.get(COOKIE_NAME, "")
    record = session.get(LoginSession, hashlib.sha256(token.encode()).hexdigest())
    if record is None or record.expires_at <= int(time.time()):
        raise HTTPException(401, "Sign in to access your projects")
    user = session.get(User, record.user_id)
    if user is None:
        raise HTTPException(401, "Sign in to access your projects")
    return user


CurrentUser = Annotated[User, Depends(current_user)]
router = APIRouter(prefix="/auth", tags=["Authentication"])


def throttle(request: Request, session: Session) -> None:
    now = int(time.time())
    session.exec(delete(AuthLimit).where(AuthLimit.expires_at <= now))
    address = request.client.host if request.client else "unknown"
    statement = insert(AuthLimit).values(
        address=address, attempts=1, expires_at=now + 900
    )
    statement = statement.on_conflict_do_update(
        index_elements=["address"],
        set_={"attempts": AuthLimit.attempts + 1},
    ).returning(AuthLimit.attempts)
    attempts = session.exec(statement).scalar_one()
    session.commit()
    if attempts > 20:
        raise HTTPException(429, "Too many sign-in attempts. Try again in 15 minutes.")


def start_session(
    user: User, request: Request, response: Response, session: Session
) -> UserRead:
    now = int(time.time())
    session.exec(delete(LoginSession).where(LoginSession.expires_at <= now))
    old_token = request.cookies.get(COOKIE_NAME, "")
    session.exec(
        delete(LoginSession).where(
            LoginSession.token_hash == hashlib.sha256(old_token.encode()).hexdigest()
        )
    )
    token = secrets.token_urlsafe(32)
    session.add(
        LoginSession(
            token_hash=hashlib.sha256(token.encode()).hexdigest(),
            user_id=user.id,
            expires_at=now + SESSION_SECONDS,
        )
    )
    result = UserRead.model_validate(user)
    session.commit()
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=SESSION_SECONDS,
        httponly=True,
        samesite="strict",
        secure=os.getenv("COOKIE_SECURE", "false").lower() == "true",
        path="/",
    )
    return result


@router.post("/register", status_code=201)
def register(
    body: Credentials, request: Request, response: Response, session: DatabaseSession
) -> UserRead:
    throttle(request, session)
    user = User(username=body.username, password_hash=password_hash(body.password))
    session.add(user)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "This username is already taken") from None
    return start_session(user, request, response, session)


@router.post("/login")
def login(
    body: Credentials, request: Request, response: Response, session: DatabaseSession
) -> UserRead:
    throttle(request, session)
    user = session.exec(select(User).where(User.username == body.username)).first()
    stored = user.password_hash if user else DUMMY_HASH
    candidate = password_hash(body.password, stored.split("$")[1])
    if not hmac.compare_digest(candidate, stored) or user is None:
        raise HTTPException(401, "Incorrect username or password")
    return start_session(user, request, response, session)


@router.get("/me")
def me(user: CurrentUser) -> UserRead:
    return UserRead.model_validate(user)


@router.post("/logout", status_code=204)
def logout(request: Request, session: DatabaseSession) -> Response:
    token = request.cookies.get(COOKIE_NAME, "")
    session.exec(
        delete(LoginSession).where(
            LoginSession.token_hash == hashlib.sha256(token.encode()).hexdigest()
        )
    )
    session.commit()
    response = Response(status_code=204)
    response.delete_cookie(COOKIE_NAME, path="/", httponly=True, samesite="strict")
    return response
