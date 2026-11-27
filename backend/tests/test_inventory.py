import json

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlmodel import Session

from app.inventory import ProjectSpecification, SpecificationInput, parse_specification
from app.main import create_app


def document():
    return {
        "openapi": "3.0.3",
        "info": {"title": "Workspace test API", "version": "1.0.0"},
        "components": {
            "securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}},
            "parameters": {
                "id": {
                    "name": "id",
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
            },
            "schemas": {
                "User": {"type": "object", "properties": {"name": {"type": "string"}}}
            },
        },
        "security": [{"bearerAuth": []}],
        "paths": {
            "/users/{id}": {
                "parameters": [{"$ref": "#/components/parameters/id"}],
                "get": {
                    "summary": "Read a user",
                    "responses": {"200": {"description": "User"}},
                },
                "delete": {
                    "deprecated": True,
                    "responses": {"204": {"description": "Deleted"}},
                },
            },
            "/status": {
                "get": {
                    "security": [],
                    "responses": {"200": {"description": "Public health"}},
                }
            },
        },
    }


def parse(value):
    return parse_specification(
        SpecificationInput(filename="api.json", content=json.dumps(value))
    )


def test_auth_inheritance_parameters_schemas_and_evidence():
    inventory = parse(document())
    assert len(inventory.endpoints) == 3
    read, delete, public = inventory.endpoints
    assert read.security == [{"bearerAuth": []}]
    assert not read.allows_anonymous
    assert read.parameters[0].name == "id"
    assert read.parameters[0].required
    assert read.parameters[0].schema_definition == {"type": "string"}
    assert read.findings == []
    assert delete.findings[0].rule == "deprecated-operation"
    assert public.allows_anonymous
    assert "paths['/status'].get.security = []" == public.findings[0].evidence
    assert inventory.schemas["User"]["type"] == "object"


@pytest.mark.parametrize(
    "security,anonymous",
    [
        ([], True),
        ([{}], True),
        ([{}, {"bearerAuth": []}], True),
        ([{"bearerAuth": []}], False),
    ],
)
def test_operation_security_overrides_root(security, anonymous):
    source = document()
    source["paths"]["/status"]["get"]["security"] = security
    assert parse(source).endpoints[-1].allows_anonymous == anonymous


def test_null_security_and_undefined_schemes_are_rejected():
    source = document()
    source["paths"]["/status"]["get"]["security"] = None
    with pytest.raises(ValidationError):
        parse(source)
    source["paths"]["/status"]["get"]["security"] = [{"missing": []}]
    with pytest.raises(ValueError):
        parse(source)


def test_yaml_swagger_response_codes_dates_and_duplicate_keys():
    source = """swagger: '2.0'
info:
  title: Legacy API
  version: '1.0'
paths:
  /status:
    get:
      responses:
        200:
          description: Healthy
          examples:
            date: 2026-11-25
"""
    result = parse_specification(
        SpecificationInput(filename="api.yaml", content=source)
    )
    assert result.endpoints[0].responses["200"]["examples"]["date"] == "2026-11-25"
    with pytest.raises(ValueError):
        parse_specification(
            SpecificationInput(filename="bad.yaml", content=source + "paths: {}\n")
        )


@pytest.mark.parametrize(
    "reference", ["https://example.com/api.json", "#/missing", "#/paths/~1loop"]
)
def test_external_missing_and_circular_references(reference):
    source = document()
    source["paths"]["/loop"] = {"$ref": reference}
    with pytest.raises((ValueError, KeyError)):
        parse(source)


def test_yaml_aliases_and_depth_are_rejected():
    with pytest.raises(TypeError):
        parse_specification(
            SpecificationInput(filename="alias.yaml", content="a: &a []\nb: *a")
        )
    with pytest.raises(ValueError):
        parse_specification(
            SpecificationInput(filename="deep.json", content="[" * 81 + "]" * 81)
        )


def test_import_is_owned_atomic_persistent_and_deleted_with_project(tmp_path):
    url = f"sqlite:///{tmp_path / 'workspace.db'}"
    headers = {"X-API-Guardian": "1"}
    with TestClient(create_app(url), headers=headers) as owner:
        assert (
            owner.post(
                "/auth/register",
                json={"username": "owner", "password": "workspace-test-password"},
            ).status_code
            == 201
        )
        project = owner.post(
            "/projects", json={"name": "API", "base_url": "http://127.0.0.1:5000"}
        ).json()
        path = f"/projects/{project['id']}"
        assert owner.get(path + "/inventory").json() is None
        result = owner.put(
            path + "/specification",
            json={"filename": "api.json", "content": json.dumps(document())},
        )
        assert result.status_code == 200, result.text
        assert len(result.json()["endpoints"]) == 3
        assert (
            owner.put(
                path + "/specification", json={"filename": "bad", "content": "invalid"}
            ).status_code
            == 422
        )
        assert owner.get(path + "/inventory").json() == result.json()
        cookies = owner.cookies
    with TestClient(create_app(url), headers=headers) as restarted:
        restarted.cookies.update(cookies)
        assert restarted.get(path + "/inventory").json() == result.json()
        # Use a separate client so the owner's session remains independent.
        with TestClient(create_app(url), headers=headers) as stranger:
            stranger.post(
                "/auth/register",
                json={"username": "stranger", "password": "workspace-test-password"},
            )
            assert stranger.get(path + "/inventory").status_code == 404
            assert (
                stranger.put(
                    path + "/specification",
                    json={"filename": "api.json", "content": json.dumps(document())},
                ).status_code
                == 404
            )
        assert restarted.delete(path).status_code == 204
        with Session(restarted.app.state.engine) as session:
            assert session.get(ProjectSpecification, project["id"]) is None
