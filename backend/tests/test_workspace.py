import io
import zipfile

from fastapi.testclient import TestClient
from sqlmodel import Session, select

from app.main import create_app
from app.workspace_store import AnalysisHistory, FindingReview

HEADERS = {"X-API-Guardian": "1"}


def register(client, name):
    assert (
        client.post(
            "/auth/register",
            json={"username": name, "password": "workspace-password-123"},
        ).status_code
        == 201
    )


def upload(client, project_id, extra=""):
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w") as archive:
        archive.writestr(
            "api/app.py",
            'from fastapi import FastAPI, Depends\nfrom fastapi.security import HTTPBearer\napp = FastAPI()\n@app.get("/public")\ndef public():\n    return {}\n@app.get("/private", dependencies=[Depends(HTTPBearer())])\ndef private():\n    return {}\n'
            + extra,
        )
        archive.writestr("requirements.txt", "flask==2.0.0\n")
    response = client.put(
        f"/projects/{project_id}/source-analysis",
        content=data.getvalue(),
        headers={"Content-Type": "application/zip"},
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_workspace_ownership_triage_history_and_saved_reports(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'workspace.db'}")
    with (
        TestClient(app, headers=HEADERS) as alice,
        TestClient(app, headers=HEADERS) as bob,
    ):
        register(alice, "workspace_alice")
        register(bob, "workspace_bob")
        project = alice.post("/projects", json={"name": "API"}).json()
        pid = project["id"]
        first = upload(alice, pid)
        data = alice.get("/workspace").json()
        assert len(data["projects"]) == 1
        item = data["projects"][0]
        assert len(item["analysis"]["endpoints"]) == 2
        # A recognized HTTPBearer route must not appear as a missing-auth signal.
        assert len(item["findings"]) == 1
        finding = item["findings"][0]
        path = f"/workspace/projects/{pid}/findings/{finding['id']}"
        review = {
            "source_sha256": first["sha256"],
            "status": "reviewed",
            "note": "Intentional public route",
        }
        assert bob.get("/workspace").json()["projects"] == []
        assert bob.put(path, json=review).status_code == 404
        assert alice.put(path, json=review).status_code == 200
        assert (
            alice.get("/workspace").json()["projects"][0]["findings"][0]["review"][
                "note"
            ]
            == review["note"]
        )
        assert alice.put(path, json={**review, "status": "fixed"}).status_code == 422
        report = alice.post(
            "/workspace/reports", json={"title": "Before release"}
        ).json()
        rid = report["id"]
        assert bob.get(f"/workspace/reports/{rid}").status_code == 404
        assert bob.delete(f"/workspace/reports/{rid}").status_code == 404
        assert (
            bob.post(
                "/workspace/reports", json={"title": "Other", "project_id": pid}
            ).status_code
            == 404
        )
        assert bob.get("/workspace/reports").json() == []
        assert bob.get("/workspace/history").json() == []
        second = upload(alice, pid, '\n@app.post("/new")\ndef new():\n    return {}\n')
        assert second["sha256"] != first["sha256"]
        assert alice.put(path, json=review).status_code == 409
        assert all(
            f["review"]["status"] == "open"
            for f in alice.get("/workspace").json()["projects"][0]["findings"]
        )
        history = alice.get("/workspace/history").json()
        assert len(history) == 2
        assert history[0]["changes"]["entry_points_added"] == ["POST /new"]
        assert history[0]["changes"]["findings_added"] == 1
        assert history[0]["changes"]["findings_no_longer_detected"] == 0
        frozen = alice.get(f"/workspace/reports/{rid}").json()
        assert len(frozen["data"]["projects"][0]["analysis"]["endpoints"]) == 2
        assert (
            frozen["data"]["projects"][0]["findings"][0]["review"]["status"]
            == "reviewed"
        )
        assert alice.delete(f"/projects/{pid}").status_code == 204
        assert alice.get("/workspace/history").json() == []
        with Session(app.state.engine) as session:
            assert session.exec(select(AnalysisHistory)).all() == []
            assert session.exec(select(FindingReview)).all() == []
        # Explicitly saved snapshots survive source/project removal until deleted.
        assert alice.get(f"/workspace/reports/{rid}").status_code == 200
        assert alice.delete(f"/workspace/reports/{rid}").status_code == 204
        assert alice.get(f"/workspace/reports/{rid}").status_code == 404


def test_workspace_preferences_persist_per_user_and_require_verified_writes(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'preferences.db'}")
    with (
        TestClient(app, headers=HEADERS) as alice,
        TestClient(app, headers=HEADERS) as bob,
    ):
        register(alice, "preferences_alice")
        register(bob, "preferences_bob")
        prefs = {
            "display_name": "Alice",
            "default_page": "overview",
            "finding_severity": "high",
        }
        assert alice.put("/workspace/preferences", json=prefs).status_code == 200
        assert alice.get("/workspace/preferences").json() == prefs
        assert bob.get("/workspace/preferences").json()["display_name"] == ""
        assert (
            alice.put(
                "/workspace/preferences", json={**prefs, "default_page": "invalid"}
            ).status_code
            == 422
        )
        alice.headers.pop("X-API-Guardian")
        assert alice.put("/workspace/preferences", json=prefs).status_code == 403
        assert alice.post("/workspace/reports", json={"title": "x"}).status_code == 403
    with TestClient(app) as client:
        assert client.get("/workspace").status_code == 401
        assert client.get("/workspace/preferences").status_code == 401
        assert client.get("/workspace/history").status_code == 401
        assert client.get("/workspace/reports").status_code == 401


def test_empty_reports_rejected_and_legacy_analysis_gets_an_honest_baseline(tmp_path):
    app = create_app(f"sqlite:///{tmp_path / 'baseline.db'}")
    with TestClient(app, headers=HEADERS) as client:
        register(client, "baseline_user")
        assert (
            client.post("/workspace/reports", json={"title": "Empty"}).status_code
            == 409
        )
        assert (
            client.post("/workspace/reports", json={"title": "   "}).status_code == 422
        )
        pid = client.post("/projects", json={"name": "Legacy"}).json()["id"]
        upload(client, pid)
        with Session(app.state.engine) as session:
            for row in session.exec(select(AnalysisHistory)).all():
                session.delete(row)
            session.commit()
        baseline = client.get("/workspace/history").json()
        assert baseline[0]["kind"] == "baseline"
        assert baseline[0]["changes"] is None
        upload(client, pid, '\n@app.get("/second")\ndef second():\n    return {}\n')
        history = client.get("/workspace/history").json()
        assert len(history) == 2
        assert history[0]["changes"]["entry_points_added"] == ["GET /second"]
