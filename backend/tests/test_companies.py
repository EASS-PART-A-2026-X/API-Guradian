import io
import json
import sqlite3
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import IntegrityError
from sqlmodel import Session, select

from app.auth import User, password_hash
from app.companies import Company, CompanyInvitation, Membership
from app.main import create_app

HEADERS = {"X-API-Guardian": "1"}
SOURCE = """from flask import Flask, request
import jwt
app = Flask(__name__)
@app.get("/me")
def me():
    token = request.headers.get("Authorization", "")
    return jwt.decode(token, options={"verify_signature": False})
"""


@pytest.fixture
def team(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'team.db'}")
    with ExitStack() as stack:
        clients = {}
        for name in ("owner", "admin", "member", "outsider"):
            client = stack.enter_context(TestClient(app, headers=HEADERS))
            response = client.post(
                "/auth/register",
                json={"username": name, "password": "company-password-123"},
            )
            assert response.status_code == 201
            client.user_id = response.json()["id"]
            clients[name] = client
        yield app, clients


def company(clients):
    response = clients["owner"].post("/companies", json={"name": "Sentinel team"})
    assert response.status_code == 201
    return response.json()["id"]


def join(clients, cid, username):
    assert (
        clients["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": username})
        .status_code
        == 201
    )
    assert (
        clients[username].post(f"/company-invitations/{cid}/accept").status_code == 200
    )


def source(client, pid, content=SOURCE):
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("api/app.py", content)
    response = client.put(
        f"/projects/{pid}/source-analysis",
        content=archive.getvalue(),
        headers={"Content-Type": "application/zip"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_username_uniqueness_is_normalized_and_enforced_by_database(team):
    app, c = team
    assert (
        c["outsider"]
        .post(
            "/auth/register",
            json={"username": " OWNER ", "password": "company-password-123"},
        )
        .status_code
        == 409
    )
    with Session(app.state.engine) as session:
        session.add(User(username="OWNER", password_hash="synthetic"))
        with pytest.raises(IntegrityError):
            session.commit()


def test_companies_are_private_and_invitations_target_existing_usernames(team):
    app, c = team
    cid = company(c)
    assert c["outsider"].get("/companies").json() == []
    assert c["outsider"].get(f"/companies/{cid}").status_code == 404
    assert (
        c["outsider"].get("/projects", headers={"X-Company-ID": str(cid)}).status_code
        == 404
    )
    assert (
        c["outsider"]
        .post("/projects", json={"name": "Forged", "company_id": cid})
        .status_code
        == 404
    )
    assert (
        c["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": "does_not_exist"})
        .status_code
        == 404
    )
    assert (
        c["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": " MEMBER "})
        .status_code
        == 201
    )
    assert c["member"].get(f"/companies/{cid}").status_code == 404
    assert c["outsider"].post(f"/company-invitations/{cid}/accept").status_code == 404
    assert c["member"].get("/company-invitations").json()[0]["company_id"] == cid
    assert (
        c["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": "member"})
        .status_code
        == 409
    )
    assert c["member"].post(f"/company-invitations/{cid}/accept").status_code == 200
    assert c["member"].post(f"/company-invitations/{cid}/accept").status_code == 404
    assert c["member"].get("/companies").json()[0]["role"] == "member"
    assert (
        c["member"]
        .post(f"/companies/{cid}/invitations", json={"username": "outsider"})
        .status_code
        == 403
    )
    assert (
        c["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": "admin"})
        .status_code
        == 201
    )
    with Session(app.state.engine) as session:
        invitation = session.get(CompanyInvitation, (cid, c["admin"].user_id))
        invitation.expires_at = int(time.time()) - 1
        session.add(invitation)
        session.commit()
    assert c["admin"].post(f"/company-invitations/{cid}/accept").status_code == 404
    assert (
        c["owner"]
        .post(f"/companies/{cid}/invitations", json={"username": "admin"})
        .status_code
        == 201
    )
    assert (
        c["owner"]
        .delete(f"/companies/{cid}/invitations/{c['admin'].user_id}")
        .status_code
        == 204
    )
    assert c["admin"].post(f"/company-invitations/{cid}/accept").status_code == 404


def test_roles_ownership_transfer_and_leave_protect_company_control(team):
    _, c = team
    cid = company(c)
    join(c, cid, "admin")
    join(c, cid, "member")
    aid, mid, oid = (c[n].user_id for n in ("admin", "member", "owner"))
    assert (
        c["owner"]
        .put(f"/companies/{cid}/members/{aid}", json={"role": "admin"})
        .status_code
        == 200
    )
    assert (
        c["admin"]
        .put(f"/companies/{cid}/members/{mid}", json={"role": "admin"})
        .status_code
        == 403
    )
    assert c["admin"].delete(f"/companies/{cid}/members/{oid}").status_code == 409
    assert c["owner"].delete(f"/companies/{cid}/members/{oid}").status_code == 409
    assert (
        c["admin"]
        .post(f"/companies/{cid}/invitations", json={"username": "outsider"})
        .status_code
        == 201
    )
    assert c["outsider"].post(f"/company-invitations/{cid}/accept").status_code == 200
    assert (
        c["owner"]
        .put(f"/companies/{cid}/members/{mid}", json={"role": "admin"})
        .status_code
        == 200
    )
    assert c["admin"].delete(f"/companies/{cid}/members/{mid}").status_code == 403
    assert (
        c["admin"]
        .delete(f"/companies/{cid}/members/{c['outsider'].user_id}")
        .status_code
        == 204
    )
    assert c["admin"].post(f"/companies/{cid}/transfer/{mid}").status_code == 403
    assert c["owner"].post(f"/companies/{cid}/transfer/{mid}").status_code == 200
    assert c["member"].get(f"/companies/{cid}").json()["role"] == "owner"
    assert c["owner"].delete(f"/companies/{cid}/members/{oid}").status_code == 204
    assert c["owner"].get(f"/companies/{cid}").status_code == 404


def test_company_sources_reports_and_discussions_revoke_creator_access(team):
    _, c = team
    cid = company(c)
    join(c, cid, "member")
    join(c, cid, "admin")
    aid = c["admin"].user_id
    c["owner"].put(f"/companies/{cid}/members/{aid}", json={"role": "admin"})
    private = c["owner"].post("/projects", json={"name": "Private source"}).json()["id"]
    pid = (
        c["member"]
        .post("/projects", json={"name": "Shared source", "company_id": cid})
        .json()["id"]
    )
    analysis = source(c["member"], pid)
    finding = analysis["code_findings"][0]
    fid = finding["id"]
    sha = analysis["sha256"]
    scope = {"X-Company-ID": str(cid)}
    assert [p["id"] for p in c["owner"].get("/projects").json()] == [private]
    assert [p["id"] for p in c["owner"].get("/projects", headers=scope).json()] == [pid]
    assert c["member"].get(f"/projects/{private}").status_code == 404
    assert (
        c["owner"]
        .get("/workspace", headers=scope)
        .json()["projects"][0]["project"]["id"]
        == pid
    )
    assert len(c["owner"].get("/workspace/history", headers=scope).json()) == 1
    assert (
        c["member"]
        .put(f"/projects/{pid}", json={"name": "Renamed", "company_id": cid})
        .status_code
        == 403
    )
    assert c["member"].delete(f"/projects/{pid}").status_code == 403
    body = {"content": "Review this authentication helper.", "source_sha256": sha}
    comment = c["member"].post(f"/projects/{pid}/findings/{fid}/comments", json=body)
    assert comment.status_code == 201, comment.text
    comment_id = comment.json()["id"]
    route = f"/projects/{pid}/comments/{comment_id}"
    assert c["admin"].put(route, json=body).status_code == 403
    assert (
        c["member"].put(route, json={**body, "content": "Edited review."}).status_code
        == 200
    )
    thread = c["owner"].get(f"/projects/{pid}/findings/{fid}/discussion").json()
    assert thread["comments"][0]["author"] == "member"
    assert thread["comments"][0]["author_role"] == "member"
    assert thread["comments"][0]["edited_at"]
    assert len(thread["activity"]) == 2
    current = source(c["owner"], pid, "\n" + SOURCE)
    current_id = current["code_findings"][0]["id"]
    thread_url = f"/projects/{pid}/findings/{current_id}/discussion"
    assert c["owner"].get(thread_url).json()["comments"][0]["previous_version"] is True
    assert (
        c["member"]
        .post(f"/projects/{pid}/findings/{current_id}/comments", json=body)
        .status_code
        == 409
    )
    report = c["member"].post(
        "/workspace/reports", headers=scope, json={"title": "Company report"}
    )
    assert report.status_code == 201, report.text
    rid = report.json()["id"]
    assert c["owner"].get(f"/workspace/reports/{rid}").status_code == 200
    assert c["member"].get("/workspace/reports").json() == []
    assert c["member"].delete(f"/workspace/reports/{rid}").status_code == 403
    assert c["owner"].delete(f"/companies/{cid}").status_code == 409
    assert (
        c["admin"].delete(f"/companies/{cid}/members/{c['member'].user_id}").status_code
        == 204
    )
    protected = [
        f"/projects/{pid}",
        f"/projects/{pid}/source-analysis",
        thread_url,
        f"/projects/{pid}/inventory",
        f"/projects/{pid}/checks",
        f"/projects/{pid}/verifications",
        f"/workspace/reports/{rid}",
        f"/projects/{pid}/ai-context?finding_id={current_id}&source_sha256={current['sha256']}",
    ]
    for path in protected:
        assert c["member"].get(path).status_code == 404, path
        assert c["outsider"].get(path).status_code == 404, path
    assert (
        c["member"]
        .post(
            f"/projects/{pid}/findings/{current_id}/comments",
            json={**body, "source_sha256": current["sha256"]},
        )
        .status_code
        == 404
    )
    assert c["owner"].get(thread_url).json()["comments"][0]["author"] == "member"
    assert (
        c["owner"].get(thread_url).json()["comments"][0]["author_role"]
        == "former member"
    )
    assert c["admin"].delete(route).status_code == 204
    assert c["owner"].get(thread_url).json()["comments"] == []
    assert c["admin"].delete(f"/projects/{pid}").status_code == 204
    assert c["owner"].delete(f"/companies/{cid}").status_code == 204


def test_personal_project_can_be_shared_explicitly_but_not_reclaimed(team):
    _, c = team
    cid = company(c)
    pid = (
        c["owner"].post("/projects", json={"name": "Originally personal"}).json()["id"]
    )
    assert (
        c["outsider"]
        .put(f"/projects/{pid}", json={"name": "Stolen", "company_id": cid})
        .status_code
        == 404
    )
    assert (
        c["owner"]
        .put(f"/projects/{pid}", json={"name": "Shared", "company_id": cid})
        .status_code
        == 200
    )
    assert (
        c["owner"]
        .put(f"/projects/{pid}", json={"name": "Reclaimed", "company_id": None})
        .status_code
        == 409
    )
    assert c["owner"].get("/projects").json() == []


def test_existing_accounts_projects_and_reports_survive_company_migration(tmp_path):
    path = tmp_path / "previous-version.db"
    snapshot = {"projects": [], "generated_at": "2026-11-30T12:00:00+00:00"}
    with sqlite3.connect(path) as connection:
        connection.executescript("""
            CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL);
            CREATE TABLE api_projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, base_url TEXT NOT NULL, description TEXT, owner_id INTEGER);
            CREATE TABLE savedreport (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, title TEXT NOT NULL, created_at TEXT NOT NULL, content_json TEXT NOT NULL);
        """)
        connection.execute(
            "INSERT INTO users VALUES (1, ?, ?)",
            ("existing_user", password_hash("existing-password-123")),
        )
        connection.execute(
            "INSERT INTO api_projects VALUES (5, 'Existing project', '', NULL, 1)"
        )
        connection.execute(
            "INSERT INTO savedreport VALUES (9, 1, 'Existing report', ?, ?)",
            (snapshot["generated_at"], json.dumps(snapshot)),
        )
    url = f"sqlite:///{path}"
    with TestClient(create_app(url), headers=HEADERS) as client:
        assert (
            client.post(
                "/auth/login",
                json={"username": "existing_user", "password": "existing-password-123"},
            ).status_code
            == 200
        )
        assert client.get("/projects/5").json()["company_id"] is None
        assert client.get("/workspace/reports/9").json()["data"] == snapshot
        assert client.get("/companies").json() == []
        created = client.post("/companies", json={"name": "Persistent company"}).json()
    with TestClient(create_app(url), headers=HEADERS) as restarted:
        assert (
            restarted.post(
                "/auth/login",
                json={"username": "existing_user", "password": "existing-password-123"},
            ).status_code
            == 200
        )
        assert restarted.get("/companies").json() == [created]
        assert restarted.get("/projects/5").json()["name"] == "Existing project"
        assert restarted.get("/workspace/reports/9").json()["data"] == snapshot


def test_company_identifier_boundaries_and_mass_assignment_are_rejected(team):
    _, c = team
    cid = company(c)
    for value in (-1, 0, 2**63, 10**100, "invalid"):
        response = c["owner"].post(
            "/projects", json={"name": "Invalid scope", "company_id": value}
        )
        assert response.status_code == 422, (value, response.text)
        assert (
            c["owner"]
            .get("/workspace", headers={"X-Company-ID": str(value)})
            .status_code
            == 422
        )
    assert (
        c["owner"]
        .post(
            "/companies",
            json={"name": "Forged owner", "owner_id": c["outsider"].user_id},
        )
        .status_code
        == 422
    )
    assert (
        c["owner"]
        .post(
            f"/companies/{cid}/invitations",
            json={"username": "member", "role": "admin"},
        )
        .status_code
        == 422
    )
    join(c, cid, "member")
    assert (
        c["member"]
        .put(f"/companies/{cid}/members/{c['member'].user_id}", json={"role": "admin"})
        .status_code
        == 403
    )
    assert (
        c["owner"]
        .put(f"/companies/{cid}/members/{c['member'].user_id}", json={"role": "owner"})
        .status_code
        == 422
    )


def test_anonymous_access_and_missing_write_header_cannot_manage_company(team):
    _, c = team
    cid = company(c)
    client = c["owner"]
    for path in ("/companies", "/company-invitations", f"/companies/{cid}"):
        assert (
            client.get(path, headers={"Cookie": "guardian_session=invalid"}).status_code
            == 401
        )
    for method, path, body in (
        ("POST", "/companies", {"name": "CSRF company"}),
        ("POST", f"/companies/{cid}/invitations", {"username": "member"}),
        ("POST", f"/companies/{cid}/transfer/{c['member'].user_id}", None),
        ("DELETE", f"/companies/{cid}", None),
    ):
        assert (
            client.request(
                method, path, json=body, headers={"X-API-Guardian": ""}
            ).status_code
            == 403
        )
    assert len(client.get("/companies").json()) == 1
    assert c["member"].get("/company-invitations").json() == []


def test_decline_delete_and_concurrent_accept_do_not_leave_reusable_invitations(team):
    app, c = team
    cid = company(c)
    invitation = f"/companies/{cid}/invitations"
    assert c["owner"].post(invitation, json={"username": "member"}).status_code == 201
    assert c["member"].post(f"/company-invitations/{cid}/decline").status_code == 200
    assert c["member"].post(f"/company-invitations/{cid}/accept").status_code == 404
    assert c["owner"].post(invitation, json={"username": "member"}).status_code == 201
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda _: (
                    c["member"].post(f"/company-invitations/{cid}/accept").status_code
                ),
                range(2),
            )
        )
    assert sorted(results) == [200, 404]
    with Session(app.state.engine) as session:
        assert (
            len(
                session.exec(
                    select(Membership).where(
                        Membership.company_id == cid,
                        Membership.user_id == c["member"].user_id,
                    )
                ).all()
            )
            == 1
        )
    assert c["owner"].post(invitation, json={"username": "admin"}).status_code == 201
    assert c["owner"].delete(f"/companies/{cid}").status_code == 204
    assert c["admin"].post(f"/company-invitations/{cid}/accept").status_code == 404
    assert c["admin"].get("/company-invitations").json() == []
    next_cid = company(c)
    assert next_cid > cid


def test_concurrent_ownership_transfers_leave_exactly_one_owner(team):
    app, c = team
    cid = company(c)
    join(c, cid, "admin")
    join(c, cid, "member")
    ids = [c["admin"].user_id, c["member"].user_id]
    with ThreadPoolExecutor(max_workers=2) as executor:
        results = list(
            executor.map(
                lambda uid: (
                    c["owner"].post(f"/companies/{cid}/transfer/{uid}").status_code
                ),
                ids,
            )
        )
    assert sorted(results) == [200, 403]
    with Session(app.state.engine) as session:
        assert session.get(Company, cid).owner_id in ids
    roles = [
        c[name].get(f"/companies/{cid}").json()["role"]
        for name in ("owner", "admin", "member")
    ]
    assert roles.count("owner") == 1
    assert roles[0] == "admin"


def test_two_companies_and_personal_scope_do_not_mix_aggregates_or_reports(team):
    _, c = team
    a = company(c)
    b = c["outsider"].post("/companies", json={"name": "Other company"}).json()["id"]
    c["outsider"].post(f"/companies/{b}/invitations", json={"username": "owner"})
    c["owner"].post(f"/company-invitations/{b}/accept")
    pa = (
        c["owner"]
        .post("/projects", json={"name": "Company A private", "company_id": a})
        .json()["id"]
    )
    pb = (
        c["outsider"]
        .post("/projects", json={"name": "Company B private", "company_id": b})
        .json()["id"]
    )
    personal = (
        c["owner"].post("/projects", json={"name": "Personal secret"}).json()["id"]
    )
    source(c["owner"], pa)
    source(c["outsider"], pb)
    for scope, expected in ((a, pa), (b, pb), (None, personal)):
        headers = {"X-Company-ID": str(scope)} if scope else {}
        assert [
            p["id"] for p in c["owner"].get("/projects", headers=headers).json()
        ] == [expected]
        assert [
            p["project"]["id"]
            for p in c["owner"].get("/workspace", headers=headers).json()["projects"]
        ] == [expected]
        assert all(
            r["project_id"] == expected
            for r in c["owner"].get("/workspace/history", headers=headers).json()
        )
    ra = (
        c["owner"]
        .post(
            "/workspace/reports",
            headers={"X-Company-ID": str(a)},
            json={"title": "A only"},
        )
        .json()["id"]
    )
    assert c["owner"].get("/workspace/reports").json() == []
    assert (
        c["owner"].get("/workspace/reports", headers={"X-Company-ID": str(b)}).json()
        == []
    )
    assert c["outsider"].get(f"/workspace/reports/{ra}").status_code == 404
    for headers in ({}, {"X-Company-ID": str(b)}):
        assert (
            c["owner"]
            .post(
                "/workspace/reports",
                headers=headers,
                json={"title": "Do not copy", "project_id": pa},
            )
            .status_code
            == 409
        )


def test_removed_member_cannot_write_through_old_project_and_comment_links(team):
    _, c = team
    cid = company(c)
    join(c, cid, "member")
    pid = (
        c["member"]
        .post("/projects", json={"name": "Keep unchanged", "company_id": cid})
        .json()["id"]
    )
    analysis = source(c["member"], pid)
    fid = analysis["code_findings"][0]["id"]
    sha = analysis["sha256"]
    comment = (
        c["member"]
        .post(
            f"/projects/{pid}/findings/{fid}/comments",
            json={"source_sha256": sha, "content": "Original"},
        )
        .json()["id"]
    )
    context = (
        c["member"]
        .get(
            f"/projects/{pid}/ai-context",
            params={"finding_id": fid, "source_sha256": sha},
        )
        .json()
    )
    c["owner"].delete(f"/companies/{cid}/members/{c['member'].user_id}")
    attempts = [
        ("PUT", f"/projects/{pid}", {"name": "Hijacked", "company_id": cid}),
        ("DELETE", f"/projects/{pid}", None),
        (
            "POST",
            f"/projects/{pid}/github-import",
            {"repository": "https://github.com/example/example"},
        ),
        (
            "POST",
            f"/projects/{pid}/dependency-scan",
            {"source_sha256": sha, "allow_package_lookup": True},
        ),
        (
            "POST",
            f"/projects/{pid}/findings/{fid}/comments",
            {"source_sha256": sha, "content": "Injected"},
        ),
        (
            "PUT",
            f"/projects/{pid}/comments/{comment}",
            {"source_sha256": sha, "content": "Changed"},
        ),
        ("DELETE", f"/projects/{pid}/comments/{comment}", None),
        (
            "PUT",
            f"/workspace/projects/{pid}/findings/{fid}",
            {"source_sha256": sha, "status": "dismissed", "note": "Injected"},
        ),
        (
            "POST",
            f"/projects/{pid}/ai-review",
            {
                "source_sha256": sha,
                "finding_id": fid,
                "context_sha256": context["context_sha256"],
                "allow_source_review": True,
            },
        ),
    ]
    for method, path, body in attempts:
        assert c["member"].request(method, path, json=body).status_code == 404, path
    assert c["owner"].get(f"/projects/{pid}").json()["name"] == "Keep unchanged"
    assert (
        c["owner"]
        .get(f"/projects/{pid}/findings/{fid}/discussion")
        .json()["comments"][0]["content"]
        == "Original"
    )
    assert (
        c["member"]
        .get(
            f"/projects/{pid}/source-file",
            params={
                "file": analysis["code_findings"][0]["evidence"][0]["file"],
                "sha256": sha,
            },
        )
        .status_code
        == 404
    )


def test_revoked_during_ai_request_does_not_save_or_return_review(team, monkeypatch):
    import httpx2 as httpx
    from test_ai_reviews import Body, candidate, configure

    from app.ai_reviews import AIReview, AIReviewLimit

    app, c = team
    cid = company(c)
    join(c, cid, "member")
    pid = (
        c["owner"]
        .post("/projects", json={"name": "In-flight review", "company_id": cid})
        .json()["id"]
    )
    analysis = source(c["owner"], pid)
    fid = analysis["code_findings"][0]["id"]

    def handler(request):
        assert (
            c["owner"]
            .delete(f"/companies/{cid}/members/{c['member'].user_id}")
            .status_code
            == 204
        )
        return httpx.Response(200, stream=Body(candidate(json.loads(request.content))))

    configure(app, monkeypatch, handler)
    preview = (
        c["member"]
        .get(
            f"/projects/{pid}/ai-context",
            params={"source_sha256": analysis["sha256"], "finding_id": fid},
        )
        .json()
    )
    response = c["member"].post(
        f"/projects/{pid}/ai-review",
        json={
            "source_sha256": analysis["sha256"],
            "finding_id": fid,
            "context_sha256": preview["context_sha256"],
            "allow_source_review": True,
        },
    )
    assert response.status_code == 404
    with Session(app.state.engine) as session:
        assert session.exec(select(AIReview)).all() == []
        assert session.get(AIReviewLimit, c["member"].user_id).busy_until == 0


def test_simultaneous_case_variant_registration_creates_one_username(team):
    app, c = team

    def register_case(pair):
        name, client = pair
        return client.post(
            "/auth/register", json={"username": name, "password": "race-password-123"}
        ).status_code

    with ThreadPoolExecutor(max_workers=2) as executor:
        statuses = list(
            executor.map(
                register_case, [("Same_User", c["admin"]), ("same_user", c["member"])]
            )
        )
    assert sorted(statuses) == [201, 409]
    with Session(app.state.engine) as session:
        assert (
            len(session.exec(select(User).where(User.username == "same_user")).all())
            == 1
        )


def test_comment_moderation_identity_source_and_project_boundaries(team):
    _, c = team
    cid = company(c)
    join(c, cid, "member")
    join(c, cid, "admin")
    c["owner"].put(
        f"/companies/{cid}/members/{c['admin'].user_id}", json={"role": "admin"}
    )
    pid = (
        c["owner"]
        .post("/projects", json={"name": "Discussion", "company_id": cid})
        .json()["id"]
    )
    other = (
        c["owner"]
        .post("/projects", json={"name": "Other discussion", "company_id": cid})
        .json()["id"]
    )
    analysis = source(c["owner"], pid)
    fid, sha = analysis["code_findings"][0]["id"], analysis["sha256"]
    route = f"/projects/{pid}/findings/{fid}/comments"
    body = {"source_sha256": sha, "content": "Owner's original text"}
    assert (
        c["member"]
        .post(route, json={**body, "author_id": c["owner"].user_id})
        .status_code
        == 422
    )
    assert c["member"].post(route, json={**body, "content": "   "}).status_code == 422
    comment = c["owner"].post(route, json=body).json()["id"]
    edit = f"/projects/{pid}/comments/{comment}"
    assert c["member"].delete(edit).status_code == 403
    assert (
        c["admin"].put(edit, json={**body, "content": "Admin rewrite"}).status_code
        == 403
    )
    assert (
        c["owner"].put(edit, json={**body, "source_sha256": "0" * 64}).status_code
        == 409
    )
    assert c["owner"].delete(f"/projects/{other}/comments/{comment}").status_code == 404
    discussion = c["member"].get(f"/projects/{pid}/findings/{fid}/discussion").json()
    assert discussion["comments"][0]["content"] == body["content"]
    assert len(discussion["activity"]) == 1
    assert c["admin"].delete(edit).status_code == 204
    discussion = c["member"].get(f"/projects/{pid}/findings/{fid}/discussion").json()
    assert discussion["comments"] == []
    assert discussion["activity"][0]["actor"] == "admin"
