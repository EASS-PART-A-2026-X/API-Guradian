import io
import zipfile

import pytest
from fastapi.testclient import TestClient
from sqlmodel import Session

from app.main import create_app
from app.source_analysis import ProjectSource, SourceAnalysis, analyze_zip


def archive(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as bundle:
        for name, content in files.items():
            bundle.writestr(name, content)
    return output.getvalue()


def inspect(files):
    return analyze_zip(archive(files), "project.zip")


def test_fastapi_dependencies_imports_mount_prefixes_and_annotations():
    report = inspect(
        {
            "repo/main.py": """from fastapi import FastAPI, Depends
from routes import router
from fastapi.security import HTTPBearer
app = FastAPI()
scheme = HTTPBearer(auto_error=False)
app.include_router(router, prefix='/api', dependencies=[Depends(scheme)])
@app.get('/public')
def public(): return {'ok': True}
""",
            "repo/routes.py": """from fastapi import APIRouter
router = APIRouter(prefix='/v1')
@router.post('/users')
def users(): return []
""",
        }
    )
    by_path = {entry.path: entry for entry in report.endpoints}
    assert by_path["/public"].status == "no_auth_detected"
    private = by_path["/api/v1/users"]
    assert private.status == "auth_signals"
    assert private.method == "POST"
    assert any(e.file == "repo/main.py" and e.line == 5 for e in private.evidence)
    assert private.file == "repo/routes.py"
    assert private.assessment.checks[1].outcome == "not_found"
    assert private.assessment.checks[2].outcome == "found"
    # A credential extractor with auto_error=False is still only a signal.
    assert "prove security" in report.notices[0]


def test_fastapi_global_router_and_nested_dependency_aliases():
    report = inspect(
        {
            "app.py": """from fastapi import FastAPI as API, APIRouter, Depends as D
from fastapi.security import HTTPBasic
from typing import Annotated
basic = HTTPBasic()
def identity(credentials=D(basic)): return credentials
User = Annotated[str, D(identity)]
app = API()
router = APIRouter(dependencies=[D(identity)])
app.include_router(router)
@router.get('/router')
def a(): return 'ok'
@app.get('/annotated')
def b(user: User): return user
"""
        }
    )
    assert len(report.endpoints) == 2
    assert all(e.status == "auth_signals" for e in report.endpoints)
    global_report = inspect(
        {
            "app.py": """from fastapi import FastAPI, Depends
from fastapi.security import HTTPBearer
bearer = HTTPBearer()
app = FastAPI(dependencies=[Depends(bearer)])
@app.get('/global')
def endpoint(): return 'ok'
"""
        }
    )
    assert global_report.endpoints[0].status == "auth_signals"


def test_unknown_guards_and_csrf_are_review_not_authentication():
    report = inspect(
        {
            "app.py": """from fastapi import FastAPI, Depends, HTTPException
def csrf():
    raise HTTPException(403)
app = FastAPI(dependencies=[Depends(csrf)])
@app.get('/users')
def users(): return []
"""
        }
    )
    assert report.endpoints[0].status == "manual_review"
    assert not any(e.authentication_signal for e in report.endpoints[0].evidence)
    assert report.endpoints[0].assessment.checks[2].outcome == "unresolved"
    assert any(
        e.kind == "reference" and e.file == "app.py" and e.line == 2
        for e in report.endpoints[0].evidence
    )


def test_authentication_trace_links_dependency_definitions_in_other_files():
    report = inspect(
        {
            "project/routes.py": "from fastapi import FastAPI, Depends\nfrom .guards import identity\napp = FastAPI()\n@app.delete('/users/{id}')\ndef remove(id: int, user=Depends(identity)): return {}\n",
            "project/guards.py": "from fastapi import Depends\nfrom fastapi.security import HTTPBearer\nbearer = HTTPBearer(auto_error=False)\ndef identity(credentials=Depends(bearer)): return credentials\n",
        }
    )
    route = report.endpoints[0]
    assert route.route_line == 4 and route.end_line == 5
    assert route.assessment.title == "Authentication evidence detected"
    assert "change application state" in route.assessment.impact
    assert any(
        e.kind == "reference" and e.file == "project/guards.py" and e.line == 4
        for e in route.evidence
    )
    assert any(
        e.authentication_signal and e.file == "project/guards.py" and e.line == 3
        for e in route.evidence
    )


def test_decorator_above_route_does_not_protect_registered_handler():
    report = inspect(
        {
            "app.py": """from flask import Flask
from flask_login import login_required
app = Flask(__name__)
@login_required
@app.get('/wrong-order')
def wrong(): return 'ok'
"""
        }
    )
    assert report.endpoints[0].status == "manual_review"
    assert not any(e.authentication_signal for e in report.endpoints[0].evidence)
    assert any("do not wrap" in e.message for e in report.endpoints[0].evidence)


def test_dynamic_prefix_is_not_silently_replaced_with_empty_prefix():
    report = inspect(
        {
            "app.py": """from fastapi import FastAPI, APIRouter
app = FastAPI()
router = APIRouter(prefix=runtime_prefix)
app.include_router(router)
@router.get('/users')
def users(): return []
"""
        }
    )
    assert not report.endpoints
    assert any("dynamic prefix" in notice for notice in report.notices)


def test_flask_blueprints_aliases_and_decorator_order():
    report = inspect(
        {
            "repo/app.py": """from flask import Flask
from views import bp
app = Flask(__name__)
app.register_blueprint(bp, url_prefix='/api')
""",
            "repo/views.py": """from flask import Blueprint
from flask_login import login_required as require_user
from flask_jwt_extended import jwt_required
bp = Blueprint('views', __name__, url_prefix='/original')
@bp.route('/public', methods=['GET', 'POST'])
def public(): return 'ok'
@bp.get('/private')
@require_user
def private(): return 'ok'
@bp.get('/jwt')
@jwt_required()
def token(): return 'ok'
""",
        }
    )
    assert len(report.endpoints) == 4
    assert {e.path for e in report.endpoints} == {
        "/api/public",
        "/api/private",
        "/api/jwt",
    }
    assert all(
        e.status == "auth_signals" for e in report.endpoints if e.path != "/api/public"
    )
    assert all(
        e.status == "no_auth_detected"
        for e in report.endpoints
        if e.path == "/api/public"
    )


def test_request_hooks_and_dynamic_routes_have_explicit_coverage_limits():
    report = inspect(
        {
            "app.py": """from flask import Flask
app = Flask(__name__)
@app.before_request
def check_user(): pass
@app.get('/guarded')
def guarded(): return 'ok'
@app.route(runtime_path)
def dynamic(): return 'ok'
app.add_url_rule('/class-view', view_func=runtime_view)
"""
        }
    )
    assert len(report.endpoints) == 1
    assert report.endpoints[0].status == "manual_review"
    assert any("dynamic path" in notice for notice in report.notices)
    assert any("dynamic route registration" in notice for notice in report.notices)


def test_sources_are_not_executed_and_secrets_are_not_saved(tmp_path):
    marker = tmp_path / "must-not-exist"
    report = inspect(
        {
            "app.py": f"""from flask import Flask
open({str(marker)!r}, 'w').write('executed')
SECRET = 'synthetic-credential-value'
app = Flask(__name__)
@app.get('/hello')
def hello(): return SECRET
""",
            "broken.py": "def broken(:",
            ".venv/ignored.py": "not python",
        }
    )
    assert not marker.exists()
    assert "synthetic-credential-value" not in report.model_dump_json()
    assert report.python_files == 2
    assert any("Could not parse broken.py" in notice for notice in report.notices)


@pytest.mark.parametrize(
    "name", ["../app.py", "/app.py", "C:/app.py", "folder\\app.py"]
)
def test_unsafe_archives_rejected(name):
    bundle = archive({name.replace("\\", "/"): "print('never run')"})
    if "\\" in name:
        bundle = bundle.replace(name.replace("\\", "/").encode(), name.encode())
    with pytest.raises(ValueError, match="unsafe"):
        analyze_zip(bundle, "unsafe.zip")


def test_archive_limits_and_no_supported_routes():
    with pytest.raises(ValueError, match="512 KB"):
        inspect({"big.py": "#" * (513 * 1024)})
    with pytest.raises(ValueError, match="No Python"):
        inspect({"README.md": "empty"})
    report = inspect({"main.py": "print('not executed')"})
    assert not report.endpoints
    assert any("does not mean" in notice for notice in report.notices)


def test_upload_persistence_isolation_failed_replacement_and_cleanup(tmp_path):
    database_url = f"sqlite:///{(tmp_path / 'test.db').as_posix()}"
    bundle = archive(
        {
            "app.py": "from flask import Flask\napp = Flask(__name__)\n@app.get('/users')\ndef users(): return []\n"
        }
    )
    with TestClient(create_app(database_url)) as client:
        client.headers["X-API-Guardian"] = "1"
        client.post(
            "/auth/register",
            json={"username": "source_owner", "password": "test-password-123"},
        )
        project = client.post("/projects", json={"name": "Uploaded source"})
        assert project.status_code == 201
        assert project.json()["base_url"] is None
        project_id = project.json()["id"]
        path = f"/projects/{project_id}/source-analysis"
        assert client.get(path).json() is None
        response = client.put(
            path, content=bundle, headers={"Content-Type": "application/zip"}
        )
        assert response.status_code == 200, response.text
        saved = response.json()
        source_path = f"/projects/{project_id}/source-file"
        source_params = {"file": "app.py", "sha256": saved["sha256"]}
        source = client.get(source_path, params=source_params)
        assert source.status_code == 200
        assert "def users()" in source.json()["content"]
        assert source.json()["file"] == "app.py"
        assert saved["source_available"] is True
        assert (
            saved["endpoints"][0]["assessment"]["title"]
            == "Potential authentication gap"
        )
        assert (
            client.get(
                source_path, params={**source_params, "file": "../app.py"}
            ).status_code
            == 404
        )
        assert (
            client.get(
                source_path, params={**source_params, "sha256": "0" * 64}
            ).status_code
            == 409
        )
        assert saved["endpoints"][0]["status"] == "no_auth_detected"
        assert client.put(path, content=b"not a zip").status_code == 422
        assert client.get(path).json() == saved
        assert client.get(source_path, params=source_params).json() == source.json()
        client.post("/auth/logout")
        assert client.get(path).status_code == 401
        assert client.get(source_path, params=source_params).status_code == 401
        client.post(
            "/auth/register",
            json={"username": "other_owner", "password": "test-password-123"},
        )
        assert client.get(path).status_code == 404
        assert client.get(source_path, params=source_params).status_code == 404
        assert client.put(path, content=bundle).status_code == 404
        assert client.get(f"/projects/{2**70}/source-analysis").status_code == 422
    with TestClient(create_app(database_url)) as client:
        client.headers["X-API-Guardian"] = "1"
        client.post(
            "/auth/login",
            json={"username": "source_owner", "password": "test-password-123"},
        )
        assert client.get(path).json() == saved
        assert client.get(source_path, params=source_params).json() == source.json()
        replacement = archive(
            {
                "new.py": "from flask import Flask\napp = Flask(__name__)\n@app.get('/new')\ndef new(): return 'ok'\n"
            }
        )
        updated = client.put(path, content=replacement)
        assert updated.status_code == 200
        assert updated.json()["sha256"] != saved["sha256"]
        assert client.get(source_path, params=source_params).status_code == 409
        assert (
            client.get(
                source_path,
                params={"file": "app.py", "sha256": updated.json()["sha256"]},
            ).status_code
            == 404
        )
        assert client.delete(f"/projects/{project_id}").status_code == 204
        with Session(client.app.state.engine) as session:
            assert session.get(SourceAnalysis, project_id) is None
            assert session.get(ProjectSource, project_id) is None
