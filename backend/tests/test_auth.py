import hashlib
import time

from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlmodel import Session, select

from app.auth import COOKIE_NAME, LoginSession, User
from app.main import create_app

PASSWORD = "synthetic-password-123"
PROJECT = {"name": "Private API", "base_url": "https://api.example.com"}
HEADERS = {"X-API-Guardian": "1"}


def register(client, username):
    response = client.post(
        "/auth/register",
        json={"username": username, "password": PASSWORD},
        headers=HEADERS,
    )
    assert response.status_code == 201
    return response


def test_ownership_blocks_direct_read_update_delete_and_owner_injection(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'test.db'}")
    with (
        TestClient(app, headers=HEADERS) as alice,
        TestClient(app, headers=HEADERS) as bob,
    ):
        register(alice, "alice")
        register(bob, "bob")
        project = alice.post("/projects", json=PROJECT).json()
        path = f"/projects/{project['id']}"
        assert bob.get("/projects").json() == []
        assert bob.get(path).status_code == 404
        assert bob.put(path, json=PROJECT).status_code == 404
        assert bob.delete(path).status_code == 404
        assert alice.get(path).json() == project
        assert bob.post("/projects", json={**PROJECT, "owner_id": 1}).status_code == 422
        assert alice.put(path, json={**PROJECT, "name": "Changed"}).status_code == 200
        assert alice.delete(path).status_code == 204


def test_authentication_session_rotation_logout_and_expiry(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'test.db'}")
    with TestClient(app, headers=HEADERS) as client:
        assert client.get("/projects").status_code == 401
        assert client.post("/projects", json=PROJECT).status_code == 401
        response = register(client, "Alice")
        assert response.json() == {"id": 1, "username": "alice"}
        cookie = response.headers["set-cookie"].lower()
        assert "httponly" in cookie and "samesite=strict" in cookie
        first_token = client.cookies.get(COOKIE_NAME)
        assert client.get("/auth/me").json()["username"] == "alice"
        assert (
            client.post(
                "/auth/login",
                json={"username": "alice", "password": "incorrect-password"},
            ).status_code
            == 401
        )
        assert (
            client.post(
                "/auth/login", json={"username": "ALICE", "password": PASSWORD}
            ).status_code
            == 200
        )
        assert client.cookies.get(COOKIE_NAME) != first_token
        with Session(app.state.engine) as session:
            assert (
                session.get(
                    LoginSession, hashlib.sha256(first_token.encode()).hexdigest()
                )
                is None
            )
            session.exec(update(LoginSession).values(expires_at=int(time.time()) - 1))
            session.commit()
        assert client.get("/projects").status_code == 401
        client.post("/auth/login", json={"username": "alice", "password": PASSWORD})
        token = client.cookies.get(COOKIE_NAME)
        assert client.post("/auth/logout").status_code == 204
        assert client.get("/projects").status_code == 401
        client.cookies.set(COOKIE_NAME, token)
        assert client.get("/projects").status_code == 401


def test_credentials_redaction_hashes_uniqueness_and_csrf(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'test.db'}")
    with TestClient(app, headers=HEADERS) as client:
        register(client, "alice")
        assert (
            client.post(
                "/auth/register", json={"username": "ALICE", "password": PASSWORD}
            ).status_code
            == 409
        )
        result = client.post(
            "/auth/register", json={"username": "bob", "password": "too-short"}
        )
        assert result.status_code == 422
        assert "too-short" not in result.text
        with Session(app.state.engine) as session:
            user = session.exec(select(User)).one()
            assert PASSWORD not in user.password_hash
            assert user.password_hash.startswith("scrypt$")
            token = client.cookies.get(COOKIE_NAME)
            assert session.exec(select(LoginSession)).one().token_hash != token
        client.headers.pop("X-API-Guardian")
        assert client.post("/projects", json=PROJECT).status_code == 403
        assert client.post("/auth/logout").status_code == 403


def test_login_attempts_are_rate_limited(tmp_path):
    with TestClient(
        create_app(f"sqlite:///{tmp_path / 'test.db'}"), headers=HEADERS
    ) as client:
        for _ in range(20):
            assert (
                client.post(
                    "/auth/login", json={"username": "missing", "password": PASSWORD}
                ).status_code
                == 401
            )
        assert (
            client.post(
                "/auth/login", json={"username": "missing", "password": PASSWORD}
            ).status_code
            == 429
        )
