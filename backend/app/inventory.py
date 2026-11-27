import hashlib
import json
from datetime import UTC, datetime
from typing import Annotated, Any

import yaml
from fastapi import APIRouter, HTTPException, Path
from pydantic import BaseModel, ConfigDict, Field, ValidationError
from sqlalchemy.dialects.sqlite import insert
from sqlmodel import Field as Column
from sqlmodel import SQLModel

from app.auth import CurrentUser, DatabaseSession
from app.projects import ApiProject

MAX_CONTENT = 2_000_000
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
ProjectId = Annotated[int, Path(ge=1, le=2**63 - 1)]


class ContractLoader(yaml.SafeLoader):
    pass


ContractLoader.yaml_implicit_resolvers = {
    key: [
        (tag, pattern)
        for tag, pattern in resolvers
        if tag != "tag:yaml.org,2002:timestamp"
    ]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def unique_mapping(loader: ContractLoader, node: yaml.MappingNode) -> dict:
    result = {}
    for key, value in loader.construct_pairs(node):
        if not isinstance(key, (str, int)):
            raise TypeError("Specification keys must be strings or response codes")
        key = str(key)
        if key in result:
            raise ValueError("Duplicate specification keys are ambiguous")
        result[key] = value
    return result


ContractLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, unique_mapping
)


class SpecificationInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: str = Field(min_length=1, max_length=255)
    content: str = Field(min_length=1, max_length=MAX_CONTENT)


class Parameter(BaseModel):
    name: str
    location: str = Field(alias="in")
    required: bool = False
    description: str = ""
    schema_definition: dict[str, Any] = Field(default_factory=dict, alias="schema")
    type: str = ""


class Operation(BaseModel):
    summary: str = ""
    description: str = ""
    operationId: str = ""
    tags: list[str] = Field(default_factory=list)
    deprecated: bool = False
    security: list[dict[str, list[str]]] = Field(default_factory=list)
    parameters: list[dict[str, Any]] = Field(default_factory=list)
    requestBody: dict[str, Any] | None = None
    responses: dict[str, dict[str, Any]]


class Document(BaseModel):
    openapi: str = ""
    swagger: str = ""
    info: dict[str, Any]
    paths: dict[str, dict[str, Any]]
    security: list[dict[str, list[str]]] = Field(default_factory=list)


class Finding(BaseModel):
    rule: str
    title: str
    evidence: str
    explanation: str
    recommendation: str


class Endpoint(BaseModel):
    method: str
    path: str
    summary: str
    description: str
    operation_id: str
    tags: list[str]
    deprecated: bool
    security: list[dict[str, list[str]]]
    allows_anonymous: bool
    parameters: list[Parameter]
    request_body: dict[str, Any] | None
    responses: dict[str, dict[str, Any]]
    findings: list[Finding]


class Inventory(BaseModel):
    filename: str
    title: str
    version: str
    imported_at: str
    source_sha256: str
    endpoints: list[Endpoint]
    security_schemes: dict[str, dict[str, Any]]
    schemas: dict[str, Any] = Field(default_factory=dict)


class ProjectSpecification(SQLModel, table=True):
    __tablename__ = "project_specifications"
    project_id: int = Column(primary_key=True, foreign_key="api_projects.id")
    inventory_json: str


def resolve(document: dict, value: dict) -> dict:
    """Resolve a local object reference without expanding recursive schemas."""
    visited = set()
    while "$ref" in value:
        reference = value["$ref"]
        if not isinstance(reference, str) or not reference.startswith("#/"):
            raise ValueError(
                "Bundle external object references into one file before importing"
            )
        if reference in visited or len(visited) >= 20:
            raise ValueError("Circular or excessively deep object reference")
        visited.add(reference)
        target = document
        for segment in reference[2:].split("/"):
            target = target[segment.replace("~1", "/").replace("~0", "~")]
        if not isinstance(target, dict):
            raise TypeError("Object references must resolve to an object")
        value = {
            **target,
            **{key: item for key, item in value.items() if key != "$ref"},
        }
    return value


def parse_specification(body: SpecificationInput) -> Inventory:
    if len(body.content.encode("utf-8")) > MAX_CONTENT:
        raise ValueError("Specification must be at most 2 MB")
    # Reject aliases and deep nesting before constructing the YAML object graph.
    depth = 0
    for event in yaml.parse(body.content):
        if isinstance(event, yaml.AliasEvent):
            raise TypeError(
                "YAML aliases are unsupported. Export a bundled JSON document instead"
            )
        if isinstance(event, (yaml.MappingStartEvent, yaml.SequenceStartEvent)):
            depth += 1
            if depth > 80:
                raise ValueError("Specification nesting exceeds 80 levels")
        if isinstance(event, (yaml.MappingEndEvent, yaml.SequenceEndEvent)):
            depth -= 1
    raw = yaml.load(body.content, Loader=ContractLoader)
    # YAML permits integer response keys. OpenAPI treats all response codes as strings.
    raw = json.loads(json.dumps(raw, allow_nan=False))
    document = Document.model_validate(raw)
    version = document.openapi or document.swagger
    if not (version.startswith(("3.0.", "3.1.", "3.2.")) or document.swagger == "2.0"):
        raise ValueError("Use an OpenAPI 3.x or Swagger 2.0 document")
    if (
        not isinstance(document.info.get("title"), str)
        or not document.info["title"].strip()
    ):
        raise ValueError("The specification needs an info.title")
    schemes = (
        raw.get("securityDefinitions", {})
        if document.swagger
        else raw.get("components", {}).get("securitySchemes", {})
    )
    if not isinstance(schemes, dict):
        raise TypeError("Security schemes must be an object")
    endpoints = []
    for path, path_item in document.paths.items():
        if path.startswith("x-"):
            continue
        if not path.startswith("/"):
            raise ValueError("Every endpoint path must start with /")
        path_item = resolve(raw, path_item)
        shared = path_item.get("parameters", [])
        if not isinstance(shared, list):
            raise TypeError("Path parameters must be a list")
        for method, value in path_item.items():
            if method not in METHODS:
                continue
            operation = Operation.model_validate(value)
            parameters = {}
            for parameter in [*shared, *operation.parameters]:
                parsed = Parameter.model_validate(resolve(raw, parameter))
                if parsed.schema_definition:
                    parsed.schema_definition = resolve(raw, parsed.schema_definition)
                parameters[(parsed.location, parsed.name)] = parsed
            security = (
                operation.security
                if "security" in operation.model_fields_set
                else document.security
            )
            for requirement in security:
                if any(name not in schemes for name in requirement):
                    raise ValueError(
                        "An operation references an undefined security scheme"
                    )
            anonymous = not security or {} in security
            evidence = f"paths[{path!r}].{method}.security"
            if "security" not in operation.model_fields_set:
                evidence += " inherits root security"
            findings = []
            if anonymous:
                findings.append(
                    Finding(
                        rule="anonymous-contract",
                        title="Anonymous access declared",
                        evidence=f"{evidence} = {json.dumps(security)}",
                        explanation="The contract permits calling this operation without authentication. Public operations may intentionally allow this.",
                        recommendation="Confirm whether this endpoint should be public. If authentication is required, document its security requirement and verify runtime enforcement in an authorized test.",
                    )
                )
            if operation.deprecated:
                findings.append(
                    Finding(
                        rule="deprecated-operation",
                        title="Deprecated entry point",
                        evidence=f"paths[{path!r}].{method}.deprecated = true",
                        explanation="The contract marks this operation as deprecated. It may still be deployed.",
                        recommendation="Confirm its retirement plan and check whether clients still depend on it.",
                    )
                )
            request_body = (
                resolve(raw, operation.requestBody) if operation.requestBody else None
            )
            responses = {
                code: resolve(raw, response)
                for code, response in operation.responses.items()
            }
            endpoints.append(
                Endpoint(
                    method=method.upper(),
                    path=path,
                    summary=operation.summary,
                    description=operation.description,
                    operation_id=operation.operationId,
                    tags=operation.tags,
                    deprecated=operation.deprecated,
                    security=security,
                    allows_anonymous=anonymous,
                    parameters=list(parameters.values()),
                    request_body=request_body,
                    responses=responses,
                    findings=findings,
                )
            )
            if len(endpoints) > 2000:
                raise ValueError("Import at most 2,000 operations per specification")
    return Inventory(
        filename=body.filename,
        title=document.info["title"],
        version=version,
        imported_at=datetime.now(UTC).isoformat(),
        source_sha256=hashlib.sha256(body.content.encode()).hexdigest(),
        endpoints=endpoints,
        security_schemes=schemes,
        schemas=raw.get("definitions", {})
        if document.swagger
        else raw.get("components", {}).get("schemas", {}),
    )


router = APIRouter(prefix="/projects", tags=["API workspace"])


@router.get("/{project_id}/inventory")
def get_inventory(
    project_id: ProjectId, session: DatabaseSession, user: CurrentUser
) -> Inventory | None:
    project = session.get(ApiProject, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(404, "API project not found")
    saved = session.get(ProjectSpecification, project_id)
    return Inventory.model_validate_json(saved.inventory_json) if saved else None


@router.put("/{project_id}/specification")
def import_specification(
    project_id: ProjectId,
    body: SpecificationInput,
    session: DatabaseSession,
    user: CurrentUser,
) -> Inventory:
    project = session.get(ApiProject, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(404, "API project not found")
    try:
        inventory = parse_specification(body)
    except ValidationError as error:
        first = error.errors()[0]
        raise HTTPException(
            422,
            f"Invalid OpenAPI field {'.'.join(map(str, first['loc']))}: {first['msg']}",
        ) from None
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        RecursionError,
        yaml.YAMLError,
    ):
        raise HTTPException(
            422,
            "Cannot import this specification. Use a valid bundled OpenAPI 3.x or Swagger 2.0 JSON/YAML file without external object references or YAML aliases.",
        ) from None
    # Serialize writes against deletion so an import cannot create an orphan.
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    session.expire_all()
    project = session.get(ApiProject, project_id)
    if project is None or project.owner_id != user.id:
        raise HTTPException(404, "API project not found")
    statement = insert(ProjectSpecification).values(
        project_id=project_id, inventory_json=inventory.model_dump_json(by_alias=True)
    )
    statement = statement.on_conflict_do_update(
        index_elements=["project_id"],
        set_={"inventory_json": statement.excluded.inventory_json},
    )
    session.exec(statement)
    session.commit()
    return inventory
