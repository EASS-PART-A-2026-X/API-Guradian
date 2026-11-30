"""Bounded, non-executing Python source inspection. Findings are signals, not proofs."""

import ast
import hashlib
import io
import json
import stat
import tokenize
import zipfile
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException, Path, Query, Request
from pydantic import BaseModel
from sqlmodel import Field, SQLModel
from starlette.concurrency import run_in_threadpool

from app.auth import CurrentUser, DatabaseSession
from app.dependency_inventory import (
    DependencyInventory,
    DependencyScan,
    inventory,
    is_manifest,
)
from app.workspace_store import record_analysis, seed_previous

router = APIRouter()
SourceProjectId = Annotated[int, Path(ge=1, le=2**63 - 1)]
MAX_UPLOAD = 10 * 1024 * 1024
MAX_EXPANDED = 25 * 1024 * 1024
IGNORED = {".git", ".venv", "venv", "node_modules", "__pycache__", "site-packages"}
METHODS = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
SECURITY_TOOLS = {
    "fastapi.security.HTTPBearer",
    "fastapi.security.HTTPBasic",
    "fastapi.security.OAuth2PasswordBearer",
    "fastapi.security.OAuth2AuthorizationCodeBearer",
    "fastapi.security.APIKeyHeader",
    "fastapi.security.APIKeyCookie",
    "fastapi.security.APIKeyQuery",
}
FLASK_GUARDS = {
    "flask_login.login_required",
    "flask_login.fresh_login_required",
    "flask_jwt_extended.jwt_required",
}


class Evidence(BaseModel):
    file: str
    line: int
    message: str
    authentication_signal: bool = False
    kind: str = "review"


class InspectionStep(BaseModel):
    title: str
    outcome: Literal["found", "not_found", "unresolved"]
    detail: str


class Assessment(BaseModel):
    title: str
    summary: str
    impact: str
    checks: list[InspectionStep]


class CodeFinding(BaseModel):
    id: str
    rule: str
    level: Literal[2, 3, 4]
    title: str
    severity: Literal["high", "medium", "low"]
    confidence: Literal["high", "medium"]
    summary: str
    impact: str
    evidence: list[Evidence]
    limitations: list[str]
    trace_paths: list[list[Evidence]] = []
    remediation: dict | None = None


class CodeCheck(BaseModel):
    level: Literal[2, 3, 4]
    outcome: Literal["findings", "no_findings", "manual_review"]
    detail: str


class SourceEndpoint(BaseModel):
    id: str
    method: str
    path: str
    framework: str
    function: str
    file: str
    line: int
    status: str
    evidence: list[Evidence]
    route_line: int | None = None
    end_line: int | None = None
    assessment: Assessment | None = None
    path_kind: Literal["path", "regex"] = "path"
    finding_ids: list[str] = []
    code_checks: list[CodeCheck] = []


class Analysis(BaseModel):
    filename: str
    sha256: str
    analyzed_at: str
    python_files: int
    endpoints: list[SourceEndpoint]
    notices: list[str]
    source_available: bool = False
    github: "GitHubOrigin | None" = None
    frameworks: list[str] = []
    code_findings: list[CodeFinding] = []
    code_analysis_version: int = 0
    dependencies: DependencyInventory | None = None
    dependency_scan: DependencyScan | None = None


class GitHubOrigin(BaseModel):
    repository: str
    ref: str
    commit: str


class SourceAnalysis(SQLModel, table=True):
    __tablename__ = "source_analyses"
    project_id: int = Field(primary_key=True, foreign_key="api_projects.id")
    report_json: str


class ProjectSource(SQLModel, table=True):
    __tablename__ = "project_sources"
    project_id: int = Field(primary_key=True, foreign_key="api_projects.id")
    sha256: str
    files_json: str


class SourceFile(BaseModel):
    file: str
    sha256: str
    content: str


def assessment_for(method, status, local, inherited, handler_unknown, scope_unknown):
    if status == "no_auth_detected":
        title = "Potential authentication gap"
        summary = "No recognized authentication guard was resolved on this handler or its supported application/router configuration. This is a potential gap, not a confirmed vulnerability."
    elif status == "auth_signals":
        title = "Authentication evidence detected"
        summary = "The source contains a recognized authentication tool or decorator connected to this route. Its configuration, credential validation, and authorization still need review."
    else:
        title = "Authentication needs manual review"
        summary = "Custom dependencies, decorators, conditional code, or request hooks prevent the analyzer from establishing how this handler enforces authentication. Review the highlighted source and trace."
    impact = (
        "This operation can change application state. If it is intended to be private and no effective guard exists, an unauthenticated caller could reach its handler. The analyzer has not executed or confirmed those effects."
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
        else "If this operation returns private information and no effective guard exists, an unauthenticated caller could reach that information. Its response data and runtime behavior have not been verified."
    )
    checks = [
        InspectionStep(
            title="Route and handler",
            outcome="found",
            detail="Resolved a supported route decorator and its Python handler.",
        )
    ]
    for check_title, evidence, unknown in [
        ("Handler authentication declarations", local, handler_unknown),
        ("Application and router scope", inherited, scope_unknown),
    ]:
        signal = any(e.authentication_signal for e in evidence)
        checks.append(
            InspectionStep(
                title=check_title,
                outcome="found" if signal else "unresolved" if unknown else "not_found",
                detail="Recognized authentication evidence is linked below; this does not verify enforcement."
                if signal
                else "Custom or conditional behavior requires manual inspection of the source."
                if unknown
                else "No recognized authentication signal was resolved in the supported declarations.",
            )
        )
    checks.append(
        InspectionStep(
            title="Runtime enforcement and access to specific records",
            outcome="unresolved",
            detail="Static inspection does not test token validity, middleware execution, roles, record ownership, or deployment controls.",
        )
    )
    return Assessment(title=title, summary=summary, impact=impact, checks=checks)


def literal(node, default=None):
    try:
        return ast.literal_eval(node)
    except (ValueError, TypeError, SyntaxError, RecursionError):
        return default


def keyword(node, name):
    return next((k.value for k in node.keywords if k.arg == name), None)


class PythonProject:
    def __init__(self, files):
        self.trees = {}
        self.aliases = {}
        self.definitions = {}
        self.objects = {}
        self.notices = []
        self.parents = {}
        self.hooks = {}
        self.flask_global_hooks = []
        self.modules = {}
        self.auth_steps = 0
        self.context_steps = 0
        node_count = 0
        for filename, content in files.items():
            try:
                tree = ast.parse(content, filename=filename)
            except (SyntaxError, ValueError, RecursionError):
                self.notices.append(
                    f"Could not parse {filename}; its routes were not analyzed."
                )
                continue
            self.trees[filename] = tree
            node_count += sum(1 for _ in ast.walk(tree))
            if node_count > 150000:
                raise ValueError(
                    "Python source exceeds the analysis complexity limit. Upload a smaller project."
                )
            parts = PurePosixPath(filename).with_suffix("").parts
            if parts[-1] == "__init__":
                parts = parts[:-1]
            for index in range(len(parts)):
                self.modules.setdefault(".".join(parts[index:]), set()).add(filename)
            aliases = self.aliases[filename] = {}
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for item in node.names:
                        aliases[item.asname or item.name.split(".")[0]] = (
                            item.name if item.asname else item.name.split(".")[0]
                        )
                if isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if node.level:
                        parent = list(
                            parts
                            if PurePosixPath(filename).stem == "__init__"
                            else parts[:-1]
                        )
                        parent = parent[: len(parent) - node.level + 1]
                        module = ".".join([*parent, module]).strip(".")
                    for item in node.names:
                        aliases[item.asname or item.name] = (
                            f"{module}.{item.name}".strip(".")
                        )
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.definitions[(filename, node.name)] = node
                if (
                    isinstance(node, (ast.Assign, ast.AnnAssign))
                    and node.value is not None
                ):
                    for target in (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    ):
                        if isinstance(target, ast.Name):
                            self.definitions[(filename, target.id)] = node.value
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    targets = (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    )
                    for target in targets:
                        if isinstance(target, ast.Name):
                            self.definitions[(filename, target.id)] = node.value
        for filename, tree in self.trees.items():
            for node in ast.walk(tree):
                if isinstance(node, (ast.Assign, ast.AnnAssign)):
                    value = node.value
                    if not isinstance(value, ast.Call):
                        continue
                    constructor = self.qualified(filename, value.func)
                    if constructor not in {
                        "fastapi.FastAPI",
                        "fastapi.APIRouter",
                        "flask.Flask",
                        "flask.Blueprint",
                    }:
                        continue
                    for target in (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    ):
                        if isinstance(target, ast.Name):
                            self.objects[(filename, target.id)] = (constructor, value)
        for filename, tree in self.trees.items():
            for node in ast.walk(tree):
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                    owner = self.resolve(filename, node.func.value)
                    if (
                        node.func.attr
                        in {"add_middleware", "before_request", "before_app_request"}
                        and owner in self.objects
                    ):
                        self.hooks.setdefault(owner, []).append(node)
                        if node.func.attr == "before_app_request":
                            self.flask_global_hooks.append((filename, node))
                    if (
                        node.func.attr in {"include_router", "register_blueprint"}
                        and node.args
                    ):
                        child = self.resolve(filename, node.args[0])
                        if owner in self.objects and child in self.objects:
                            prefix = keyword(
                                node,
                                "prefix"
                                if node.func.attr == "include_router"
                                else "url_prefix",
                            )
                            self.parents.setdefault(child, []).append(
                                (
                                    owner,
                                    "" if prefix is None else literal(prefix),
                                    keyword(node, "dependencies"),
                                    node,
                                )
                            )
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for decorator in node.decorator_list:
                        value = (
                            decorator.func
                            if isinstance(decorator, ast.Call)
                            else decorator
                        )
                        if isinstance(value, ast.Attribute) and value.attr in {
                            "before_request",
                            "before_app_request",
                            "middleware",
                        }:
                            self.hooks.setdefault(
                                self.resolve(filename, value.value), []
                            ).append(node)
                            if value.attr == "before_app_request":
                                self.flask_global_hooks.append((filename, node))

    def qualified(self, filename, node):
        if isinstance(node, ast.Name):
            return self.aliases.get(filename, {}).get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{self.qualified(filename, node.value)}.{node.attr}"
        return ""

    def resolve(self, filename, node):
        name = self.qualified(filename, node)
        if "." in name:
            module, symbol = name.rsplit(".", 1)
            matches = self.modules.get(module, set())
            if len(matches) == 1:
                return (next(iter(matches)), symbol)
        return (filename, name)

    def auth(self, filename, node, seen=None):
        """Follow dependency references, recording recognized tools without claiming enforcement."""
        if node is None:
            return [], False
        seen = set() if seen is None else seen
        if len(seen) > 80:
            return [], True
        evidence = []
        unknown = False
        for item in ast.walk(node):
            self.auth_steps += 1
            if self.auth_steps > 500000:
                raise ValueError(
                    "Dependency analysis exceeds the complexity limit. Upload a smaller project."
                )
            if isinstance(item, ast.Call):
                name = self.qualified(filename, item.func)
                if name in SECURITY_TOOLS | FLASK_GUARDS:
                    evidence.append(
                        Evidence(
                            file=filename,
                            line=item.lineno,
                            message=f"Authentication signal: {name}. Configuration and enforcement need review.",
                            authentication_signal=True,
                            kind="authentication",
                        )
                    )
                if name in {"fastapi.Depends", "fastapi.Security"}:
                    unknown = True
                    evidence.append(
                        Evidence(
                            file=filename,
                            line=item.lineno,
                            message="Dependency declaration. Follow its resolved function and authentication signals below; a dependency alone does not imply authentication.",
                            kind="dependency",
                        )
                    )
                    dependency = (
                        item.args[0] if item.args else keyword(item, "dependency")
                    )
                    if dependency is not None:
                        extra, _ = self.auth(filename, dependency, seen)
                        evidence.extend(extra)
            if isinstance(item, (ast.Name, ast.Attribute)):
                name = self.qualified(filename, item)
                if name in FLASK_GUARDS:
                    evidence.append(
                        Evidence(
                            file=filename,
                            line=item.lineno,
                            message=f"Authentication decorator: {name}. Enforcement has not been verified.",
                            authentication_signal=True,
                            kind="authentication",
                        )
                    )
                key = self.resolve(filename, item)
                if (
                    key not in seen
                    and key not in self.objects
                    and key in self.definitions
                ):
                    seen.add(key)
                    definition = self.definitions[key]
                    if definition is not None:
                        evidence.append(
                            Evidence(
                                file=key[0],
                                line=definition.lineno,
                                message=f"Resolved source definition: {key[1]}. Inspect how this code participates in the dependency or decorator.",
                                kind="reference",
                            )
                        )
                    extra, uncertain = self.auth(key[0], self.definitions[key], seen)
                    evidence.extend(extra)
                    unknown |= uncertain
        unique = {(e.file, e.line, e.message): e for e in evidence}
        return list(unique.values()), unknown

    def contexts(self, owner, visited=None):
        self.context_steps += 1
        if self.context_steps > 10000:
            raise ValueError("Router registration exceeds the complexity limit.")
        visited = set() if visited is None else visited
        if owner in visited or len(visited) > 20:
            return [("", [], True)]
        visited = visited | {owner}
        kind, constructor = self.objects[owner]
        prefix_node = keyword(
            constructor, "prefix" if kind.startswith("fastapi") else "url_prefix"
        )
        prefix = "" if prefix_node is None else literal(prefix_node)
        if not isinstance(prefix, str):
            return [(None, [], True)]
        evidence, unknown = self.auth(owner[0], keyword(constructor, "dependencies"))
        evidence.insert(
            0,
            Evidence(
                file=owner[0],
                line=constructor.lineno,
                message=f"Inspected {kind} configuration for inherited dependencies and request hooks.",
                kind="scope",
            ),
        )
        if kind.startswith("flask") and self.flask_global_hooks:
            unknown = True
            for filename, hook in self.flask_global_hooks:
                evidence.append(
                    Evidence(
                        file=filename,
                        line=hook.lineno,
                        message="Application-wide Flask request hook detected; applicability and enforcement need manual review.",
                        kind="request_hook",
                    )
                )
        for hook in self.hooks.get(owner, []):
            unknown = True
            evidence.append(
                Evidence(
                    file=owner[0],
                    line=hook.lineno,
                    message="Request hook or middleware detected; its conditional behavior needs manual review.",
                    kind="request_hook",
                )
            )
        if owner not in self.parents:
            return [
                (prefix, evidence, unknown or kind.endswith(("APIRouter", "Blueprint")))
            ]
        contexts = []
        for parent, mount_prefix, dependencies, registration in self.parents[owner]:
            extra, uncertain = self.auth(parent[0], dependencies)
            extra.insert(
                0,
                Evidence(
                    file=parent[0],
                    line=registration.lineno,
                    message="Resolved router or blueprint registration; inherited scope is inspected above.",
                    kind="scope",
                ),
            )
            for parent_prefix, parent_evidence, parent_unknown in self.contexts(
                parent, visited
            ):
                if not isinstance(mount_prefix, str) or not isinstance(
                    parent_prefix, str
                ):
                    contexts.append((None, [], True))
                    continue
                # Flask registration url_prefix overrides the blueprint prefix.
                child_prefix = (
                    mount_prefix
                    if kind == "flask.Blueprint" and mount_prefix
                    else mount_prefix + prefix
                )
                contexts.append(
                    (
                        parent_prefix + child_prefix,
                        parent_evidence + evidence + extra,
                        unknown or uncertain or parent_unknown,
                    )
                )
                if len(contexts) > 2000:
                    raise ValueError("Too many router registrations.")
        return contexts

    def analyze(self):
        endpoints = []
        for filename, tree in self.trees.items():
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in {"add_url_rule", "add_api_route", "mount"}
                ):
                    self.notices.append(
                        f"{filename}:{node.lineno}: dynamic route registration requires manual review."
                    )
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                for decorator in node.decorator_list:
                    if not isinstance(decorator, ast.Call) or not isinstance(
                        decorator.func, ast.Attribute
                    ):
                        continue
                    method = decorator.func.attr
                    if method not in METHODS | {"route", "api_route"}:
                        continue
                    owner = self.resolve(filename, decorator.func.value)
                    if owner not in self.objects:
                        self.notices.append(
                            f"{filename}:{decorator.lineno}: unresolved route owner; route omitted."
                        )
                        continue
                    path = literal(
                        decorator.args[0]
                        if decorator.args
                        else keyword(decorator, "path") or keyword(decorator, "rule")
                    )
                    methods = (
                        [method.upper()]
                        if method in METHODS
                        else ["GET"]
                        if keyword(decorator, "methods") is None
                        else literal(keyword(decorator, "methods"))
                    )
                    if (
                        not isinstance(path, str)
                        or not isinstance(methods, (list, tuple, set))
                        or any(
                            not isinstance(m, str) or m.lower() not in METHODS
                            for m in methods
                        )
                    ):
                        self.notices.append(
                            f"{filename}:{decorator.lineno}: dynamic path or methods; route omitted."
                        )
                        continue
                    kind = self.objects[owner][0]
                    # Inspect only dependency declarations and decorators, not arbitrary route code.
                    route_index = node.decorator_list.index(decorator)
                    auth_nodes = [
                        decorator,
                        *node.decorator_list[route_index + 1 :],
                        *node.args.defaults,
                        *[d for d in node.args.kw_defaults if d],
                        *[
                            a.annotation
                            for a in [
                                *node.args.posonlyargs,
                                *node.args.args,
                                *node.args.kwonlyargs,
                            ]
                            if a.annotation
                        ],
                    ]
                    local, unknown = [], False
                    for auth_node in auth_nodes:
                        extra, uncertain = self.auth(filename, auth_node)
                        local.extend(extra)
                        unknown |= uncertain
                    for other in node.decorator_list[route_index + 1 :]:
                        local.append(
                            Evidence(
                                file=filename,
                                line=other.lineno,
                                message="Additional handler decorator. Review its definition and whether it enforces authentication.",
                                kind="decorator",
                            )
                        )
                    conditional = next(
                        (
                            n
                            for statement in node.body
                            for n in ast.walk(statement)
                            if isinstance(n, (ast.If, ast.Raise, ast.Try))
                        ),
                        None,
                    )
                    if conditional is not None:
                        local.append(
                            Evidence(
                                file=filename,
                                line=conditional.lineno,
                                message="Conditional or exception-handling code occurs in the handler. It may be validation, business logic, or an access check; its purpose is not inferred.",
                                kind="review",
                            )
                        )
                    # Unknown decorators or inline guards must never produce an absence claim.
                    unknown |= len(node.decorator_list) > 1 or any(
                        isinstance(n, (ast.If, ast.Raise, ast.Try))
                        for statement in node.body
                        for n in ast.walk(statement)
                    )
                    for prefix, inherited, uncertain in self.contexts(owner):
                        if not isinstance(prefix, str):
                            self.notices.append(
                                f"{filename}:{decorator.lineno}: dynamic prefix; route omitted."
                            )
                            continue
                        evidence = inherited + local
                        if route_index:
                            evidence.append(
                                Evidence(
                                    file=filename,
                                    line=decorator.lineno,
                                    message="Decorators above this route registration do not wrap its registered handler; their authentication signals are excluded.",
                                )
                            )
                        signals = any(
                            e.message.startswith("Authentication") for e in evidence
                        )
                        evidence.insert(
                            0,
                            Evidence(
                                file=filename,
                                line=decorator.lineno,
                                message="Route registration found in source.",
                                kind="route",
                            ),
                        )
                        if not signals:
                            evidence.append(
                                Evidence(
                                    file=filename,
                                    line=node.lineno,
                                    message="No supported authentication signal was resolved. Public routes can be intentional; custom guards, proxies and authorization are outside this check.",
                                )
                            )
                        for verb in sorted(set(methods)):
                            route_path = prefix.rstrip("/") + "/" + path.lstrip("/")
                            identity = (
                                f"{filename}:{decorator.lineno}:{verb}:{route_path}"
                            )
                            finding_status = (
                                "auth_signals"
                                if any(e.authentication_signal for e in evidence)
                                else "manual_review"
                                if unknown or uncertain
                                else "no_auth_detected"
                            )
                            endpoints.append(
                                SourceEndpoint(
                                    id=hashlib.sha256(identity.encode()).hexdigest()[
                                        :20
                                    ],
                                    method=verb.upper(),
                                    path=route_path,
                                    framework="FastAPI"
                                    if kind.startswith("fastapi")
                                    else "Flask",
                                    function=node.name,
                                    file=filename,
                                    line=node.lineno,
                                    status=finding_status,
                                    evidence=list(
                                        {
                                            (e.file, e.line, e.message): e
                                            for e in evidence
                                        }.values()
                                    ),
                                    route_line=decorator.lineno,
                                    end_line=node.end_lineno,
                                    assessment=assessment_for(
                                        verb,
                                        finding_status,
                                        local,
                                        inherited,
                                        unknown,
                                        uncertain,
                                    ),
                                )
                            )
                            if len(endpoints) > 2000:
                                raise ValueError(
                                    "Archive exceeds 2,000 supported entry points."
                                )
        return sorted(endpoints, key=lambda e: (e.file, e.line, e.path, e.method))


def analyze_upload(data: bytes, filename: str) -> tuple[Analysis, dict[str, str]]:
    if len(data) > MAX_UPLOAD:
        raise ValueError("ZIP upload must be at most 10 MB.")
    files = {}
    documents = {}
    manifests = {}
    manifest_notices = []
    total = 0
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) > 3000:
                raise ValueError("Archive exceeds 3,000 entries.")
            for entry in entries:
                path = PurePosixPath(entry.filename)
                if (
                    path.is_absolute()
                    or ".." in path.parts
                    or "\\" in entry.orig_filename
                    or ":" in entry.filename
                    or stat.S_ISLNK(entry.external_attr >> 16)
                ):
                    raise ValueError("Archive contains unsafe paths or symbolic links.")
                total += entry.file_size
                if total > MAX_EXPANDED:
                    raise ValueError("Archive exceeds 25 MB expanded.")
                if entry.is_dir() or set(path.parts) & IGNORED:
                    continue
                if path.suffix != ".py":
                    if path.suffix.lower() in {".yaml", ".yml", ".json"}:
                        if entry.filename in documents:
                            raise ValueError(
                                "Archive contains duplicate document paths."
                            )
                        if entry.file_size <= 1024 * 1024 and len(documents) < 100:
                            try:
                                documents[entry.filename] = archive.read(entry).decode(
                                    "utf-8-sig"
                                )
                            except UnicodeError:
                                pass
                    if is_manifest(entry.filename):
                        if entry.filename in manifests:
                            raise ValueError(
                                "Archive contains duplicate manifest paths."
                            )
                        if (
                            entry.file_size > 1024 * 1024
                            or len(manifests) >= 50
                            or sum(len(c) for c in manifests.values()) + entry.file_size
                            > 5 * 1024 * 1024
                        ):
                            manifest_notices.append(
                                f"Manifest skipped by size/count limits: {entry.filename}."
                            )
                        else:
                            try:
                                manifests[entry.filename] = archive.read(entry).decode(
                                    "utf-8-sig"
                                )
                            except UnicodeError:
                                manifest_notices.append(
                                    f"Manifest is not UTF-8: {entry.filename}."
                                )
                    continue
                if entry.file_size > 512 * 1024 or len(files) >= 400:
                    raise ValueError("Use at most 400 Python files, each under 512 KB.")
                if entry.filename in files:
                    raise ValueError("Archive contains duplicate Python paths.")
                raw = archive.read(entry)
                encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
                files[entry.filename] = raw.decode(encoding)
    except (
        zipfile.BadZipFile,
        RuntimeError,
        UnicodeError,
        LookupError,
        SyntaxError,
        NotImplementedError,
    ) as exc:
        raise ValueError(
            "Upload a readable, unencrypted ZIP containing Python source files."
        ) from exc
    if not files:
        raise ValueError("No Python source files were found in this ZIP.")
    project = PythonProject(files)
    endpoints = project.analyze()
    from app.django_analysis import DjangoAnalyzer

    django = DjangoAnalyzer(project)
    endpoints.extend(django.analyze())
    from app.connexion_analysis import ConnexionAnalyzer

    connexion = ConnexionAnalyzer(project, documents)
    endpoints.extend(connexion.analyze())
    if len(endpoints) > 2000:
        raise ValueError("Archive exceeds 2,000 supported entry points.")
    frameworks = sorted(
        {e.framework for e in endpoints} | django.frameworks | connexion.frameworks
    )
    from app.code_security import CodeSecurityAnalyzer

    security = CodeSecurityAnalyzer(project, endpoints)
    code_findings = security.analyze()
    dependencies = inventory(manifests)
    dependencies.notices.extend(manifest_notices)
    notices = [
        "Static analysis only: authentication signals do not prove security or authorization. Uploaded code is never executed.",
        "Supports FastAPI and Flask decorator routes, bundled Connexion OpenAPI operationIds, Django URL configurations, and supported Django REST Framework views and routers. Dynamic registration, external views, custom resolvers/guards and runtime configuration can require manual review.",
        *project.notices,
        *django.notices,
        *connexion.notices,
        *security.notices,
    ]
    if not endpoints:
        notices.append(
            "No supported routes were resolved. This does not mean the project has no entry points."
        )
    return Analysis(
        filename=filename,
        sha256=hashlib.sha256(data).hexdigest(),
        analyzed_at=datetime.now(UTC).isoformat(),
        python_files=len(files),
        endpoints=endpoints,
        notices=list(dict.fromkeys(notices)),
        source_available=True,
        frameworks=frameworks,
        code_findings=code_findings,
        code_analysis_version=4,
        dependencies=dependencies,
    ), {
        **files,
        **manifests,
        **{name: documents[name] for name in connexion.used_documents},
    }


def analyze_zip(data: bytes, filename: str) -> Analysis:
    return analyze_upload(data, filename)[0]


def owned(project_id, session, user):
    from app.project_access import access_project

    return access_project(project_id, session, user)


def save_analysis(project_id, session, user, result, files):
    session.rollback()
    session.connection().exec_driver_sql("BEGIN IMMEDIATE")
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id) or SourceAnalysis(
        project_id=project_id, report_json=""
    )
    seed_previous(session, project_id, saved if saved.report_json else None)
    record_analysis(session, project_id, result.model_dump(mode="json"))
    saved.report_json = result.model_dump_json()
    session.add(saved)
    source = session.get(ProjectSource, project_id) or ProjectSource(
        project_id=project_id, sha256="", files_json=""
    )
    source.sha256 = result.sha256
    source.files_json = json.dumps(files)
    session.add(source)
    session.commit()
    return result


@router.get("/projects/{project_id}/source-analysis")
def read_analysis(
    project_id: SourceProjectId, session: DatabaseSession, user: CurrentUser
) -> Analysis | None:
    owned(project_id, session, user)
    saved = session.get(SourceAnalysis, project_id)
    return Analysis.model_validate_json(saved.report_json) if saved else None


@router.get("/projects/{project_id}/source-file")
def read_source_file(
    project_id: SourceProjectId,
    file: Annotated[str, Query(min_length=1, max_length=65535)],
    sha256: Annotated[str, Query(pattern="^[a-f0-9]{64}$")],
    session: DatabaseSession,
    user: CurrentUser,
) -> SourceFile:
    owned(project_id, session, user)
    saved = session.get(ProjectSource, project_id)
    if saved is None:
        raise HTTPException(
            404, "Source is unavailable for this report. Upload the project ZIP again."
        )
    if saved.sha256 != sha256:
        raise HTTPException(
            409, "Source has changed. Reload analysis to inspect the current version."
        )
    files = json.loads(saved.files_json)
    if file not in files:
        raise HTTPException(
            404, "This file is not part of the uploaded project source."
        )
    return SourceFile(file=file, sha256=saved.sha256, content=files[file])


@router.put("/projects/{project_id}/source-analysis")
async def upload_source(
    project_id: SourceProjectId,
    request: Request,
    session: DatabaseSession,
    user: CurrentUser,
) -> Analysis:
    owned(project_id, session, user)
    data = bytearray()
    async for chunk in request.stream():
        data.extend(chunk)
        if len(data) > MAX_UPLOAD:
            raise HTTPException(422, "ZIP upload must be at most 10 MB.")
    try:
        result, files = await run_in_threadpool(
            analyze_upload, bytes(data), "source.zip"
        )
    except (ValueError, RecursionError) as exc:
        raise HTTPException(
            422,
            str(exc)
            if isinstance(exc, ValueError)
            else "Python source is too deeply nested.",
        ) from exc
    return save_analysis(project_id, session, user, result, files)
