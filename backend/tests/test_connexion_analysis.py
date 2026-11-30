import io
import json
import zipfile

import pytest

from app.source_analysis import analyze_upload


def scan(files):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w") as archive:
        for name, text in files.items():
            archive.writestr(name, text)
    return analyze_upload(output.getvalue(), "source.zip")


def project(handler=None, security=None):
    spec = {
        "openapi": "3.0.0",
        "info": {"title": "Fixture", "version": "1"},
        "paths": {
            "/items/{item_id}": {
                "get": {
                    "operationId": "api.items.read",
                    "responses": {"200": {"description": "OK"}},
                }
            }
        },
    }
    if security is not None:
        spec.update(
            security=security,
            components={
                "securitySchemes": {
                    "Bearer": {
                        "type": "http",
                        "scheme": "bearer",
                        "x-bearerInfoFunc": "api.items.validate",
                    }
                }
            },
        )
    return {
        "repo/config.py": "import connexion as cx\napp = cx.FlaskApp(__name__, specification_dir='specs')\n",
        "repo/server.py": "from config import app as application\napplication.add_api('openapi.json', base_path='/v1')\n",
        "repo/specs/openapi.json": json.dumps(spec, indent=2),
        "repo/api/items.py": handler
        or "from flask import request\nimport os\ndef read(item_id):\n    return os.system(request.args['command'])\n",
    }


def test_connexion_registration_handler_and_dangerous_code_have_original_locations():
    analysis, files = scan(project())
    assert analysis.frameworks == ["Connexion"]
    assert len(analysis.endpoints) == 1
    endpoint = analysis.endpoints[0]
    assert (endpoint.method, endpoint.path, endpoint.file, endpoint.line) == (
        "GET",
        "/v1/items/{item_id}",
        "repo/api/items.py",
        3,
    )
    assert {e.file for e in endpoint.evidence} >= {
        "repo/server.py",
        "repo/specs/openapi.json",
        "repo/api/items.py",
    }
    assert "repo/specs/openapi.json" in files
    assert "code.shell-input" in {f.rule for f in analysis.code_findings}
    for evidence in [
        *endpoint.evidence,
        *(e for f in analysis.code_findings for e in f.evidence),
    ]:
        assert 1 <= evidence.line <= len(files[evidence.file].splitlines())


def test_required_security_declaration_is_not_claimed_as_verified_authentication():
    source = "import jwt\ndef read(item_id):\n    return {}\ndef validate(token):\n    return jwt.decode(token, options={'verify_signature': False})\n"
    analysis, _ = scan(project(source, [{"Bearer": []}]))
    assert analysis.endpoints[0].status == "manual_review"
    assert "auth.jwt-verify_signature-disabled" in {
        f.rule for f in analysis.code_findings
    }
    assert any(
        e.line == 4 and e.kind == "reference" for e in analysis.endpoints[0].evidence
    )


def test_parameterized_sql_and_real_guard_do_not_create_false_positive_code_findings():
    source = "from flask_login import login_required\nfrom config import db\nfrom sqlalchemy import text\n@login_required\ndef read(item_id):\n    return db.session.execute(text('select * from items where id=:id'), {'id': item_id})\n"
    files = project(source)
    files["repo/config.py"] += (
        "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy(app.app)\n"
    )
    analysis, _ = scan(files)
    assert analysis.endpoints[0].status == "auth_signals"
    assert "code.sql-input" not in {f.rule for f in analysis.code_findings}


def test_flask_sqlalchemy_global_engine_tracks_interpolated_sql_input():
    source = "from config import db\nfrom sqlalchemy import text\ndef read(item_id):\n    return db.session.execute(text('select * from items where id=' + item_id))\n"
    files = project(source)
    files["repo/config.py"] += (
        "from flask_sqlalchemy import SQLAlchemy\ndb = SQLAlchemy(app.app)\n"
    )
    analysis, _ = scan(files)
    assert "code.sql-input" in {f.rule for f in analysis.code_findings}


@pytest.mark.parametrize(
    "variation",
    [
        "missing",
        "ambiguous",
        "dynamic",
        "dynamic_base",
        "resolver",
        "alias",
        "external",
        "traversal",
    ],
)
def test_unsupported_or_unsafe_bindings_are_reported_without_execution(variation):
    files = project()
    if variation == "missing":
        del files["repo/api/items.py"]
    elif variation == "ambiguous":
        files["other/api/items.py"] = files["repo/api/items.py"]
    elif variation == "dynamic":
        files["repo/server.py"] = "from config import app\napp.add_api(dynamic())\n"
    elif variation == "dynamic_base":
        files["repo/server.py"] = (
            "from config import app\napp.add_api('openapi.json', base_path=prefix())\n"
        )
    elif variation == "resolver":
        files["repo/server.py"] = (
            "from config import app\napp.add_api('openapi.json', resolver=custom())\n"
        )
    elif variation == "alias":
        files["repo/specs/openapi.json"] = (
            "openapi: 3.0.0\ninfo: &x {title: Fixture, version: '1'}\npaths: *x\n"
        )
    elif variation == "external":
        files["repo/specs/openapi.json"] = json.dumps(
            {
                "openapi": "3.0.0",
                "info": {"title": "Fixture", "version": "1"},
                "paths": {"/remote": {"$ref": "https://invalid.test/unsafe.yml"}},
            }
        )
    else:
        files["repo/server.py"] = (
            "from config import app\napp.add_api('../../etc/passwd')\n"
        )
    analysis, _ = scan(files)
    assert analysis.endpoints == []
    assert any(
        "Connexion" in notice or "operationId" in notice for notice in analysis.notices
    )
