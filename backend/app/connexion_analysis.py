"""Bounded Connexion registration-to-handler resolution; never imports user code."""

import ast
import hashlib
import posixpath
from pathlib import PurePosixPath
from urllib.parse import urlsplit

import yaml

from app.inventory import (
    ContractLoader,
    SpecificationInput,
    parse_specification,
    resolve,
)
from app.source_analysis import (
    METHODS,
    Evidence,
    SourceEndpoint,
    assessment_for,
    keyword,
    literal,
)

CONSTRUCTORS = {"connexion.App", "connexion.FlaskApp", "connexion.AsyncApp"}


def node_value(node, key):
    if isinstance(node, yaml.MappingNode):
        return next((v for k, v in node.value if k.value == key), None)
    return None


class ConnexionAnalyzer:
    def __init__(self, project, documents):
        self.project = project
        self.documents = documents
        self.notices = []
        self.used_documents = set()
        self.frameworks = set()

    def handler(self, reference):
        if not isinstance(reference, str) or "." not in reference:
            return None
        module, name = reference.rsplit(".", 1)
        matches = self.project.modules.get(module, set())
        if len(matches) != 1:
            return None
        file = next(iter(matches))
        for _ in range(8):
            found = [
                n
                for n in self.project.trees[file].body
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                and n.name == name
            ]
            if len(found) == 1:
                return file, found[0]
            target = self.project.resolve(file, ast.Name(id=name))
            if target == (file, name) or target[0] not in self.project.trees:
                return None
            file, name = target
        return None

    def analyze(self):
        apps = {}
        for file, tree in self.project.trees.items():
            for node in ast.walk(tree):
                if (
                    isinstance(node, (ast.Assign, ast.AnnAssign))
                    and isinstance(node.value, ast.Call)
                    and self.project.qualified(file, node.value.func) in CONSTRUCTORS
                ):
                    self.frameworks.add("Connexion")
                    for target in (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    ):
                        if isinstance(target, ast.Name):
                            apps[(file, target.id)] = node.value
        endpoints = []
        for file, tree in self.project.trees.items():
            for node in ast.walk(tree):
                if (
                    not isinstance(node, ast.Call)
                    or not isinstance(node.func, ast.Attribute)
                    or node.func.attr != "add_api"
                ):
                    continue
                owner = self.project.resolve(file, node.func.value)
                if owner not in apps:
                    continue
                specification = literal(
                    node.args[0] if node.args else keyword(node, "specification")
                )
                directory = literal(keyword(apps[owner], "specification_dir"), ".")
                if not isinstance(specification, str) or not isinstance(directory, str):
                    self.notices.append(
                        f"{file}:{node.lineno}: dynamic Connexion specification path needs manual review."
                    )
                    continue
                spec = posixpath.normpath(
                    str(PurePosixPath(owner[0]).parent / directory / specification)
                )
                # Only literal paths present in the upload are read. No host files,
                # HTTP references, imports or custom resolvers are executed.
                if spec not in self.documents:
                    self.notices.append(
                        f"{file}:{node.lineno}: Connexion specification {spec} is unavailable in the upload."
                    )
                    continue
                self.used_documents.add(spec)
                try:
                    content = self.documents[spec]
                    parse_specification(
                        SpecificationInput(filename=spec, content=content)
                    )
                    document = yaml.load(content, Loader=ContractLoader)
                    marks = yaml.compose(content, Loader=ContractLoader)
                    endpoints.extend(self.operations(file, node, spec, document, marks))
                except (
                    ValueError,
                    TypeError,
                    KeyError,
                    AttributeError,
                    RecursionError,
                    yaml.YAMLError,
                ):
                    self.notices.append(
                        f"{spec}: invalid, ambiguous or unsupported Connexion document; its operations need manual review."
                    )
                if len(endpoints) > 2000:
                    raise ValueError("Archive exceeds 2,000 supported entry points.")
        return endpoints

    def operations(self, registration_file, registration, spec, document, marks):
        base_node = keyword(registration, "base_path")
        base = literal(base_node)
        if base_node is None:
            base = document.get("basePath", "")
            servers = document.get("servers", [])
            if servers:
                base = urlsplit(servers[0]["url"]).path
        if (
            not isinstance(base, str)
            or "{" in base
            or keyword(registration, "resolver") is not None
        ):
            self.notices.append(
                f"{registration_file}:{registration.lineno}: custom Connexion resolver or dynamic base path needs manual review."
            )
            return []
        result = []
        for path, raw in document["paths"].items():
            if path.startswith("x-"):
                continue
            item = resolve(document, raw)
            path_mark = node_value(node_value(marks, "paths"), path)
            for method, operation in item.items():
                if method not in METHODS:
                    continue
                operation = resolve(document, operation)
                reference = operation.get("operationId", "")
                controller = operation.get(
                    "x-openapi-router-controller",
                    operation.get(
                        "x-swagger-router-controller",
                        item.get(
                            "x-openapi-router-controller",
                            document.get("x-openapi-router-controller", ""),
                        ),
                    ),
                )
                if isinstance(reference, str) and "." not in reference and controller:
                    reference = f"{controller}.{reference}"
                found = self.handler(reference)
                if not found:
                    self.notices.append(
                        f"{spec}: {method.upper()} {path}: operationId {reference!r} has no unambiguous uploaded handler."
                    )
                    continue
                file, function = found
                mark = node_value(path_mark, method) or path_mark or marks
                evidence = [
                    Evidence(
                        file=registration_file,
                        line=registration.lineno,
                        message="Connexion add_api registers this bundled OpenAPI document.",
                        kind="route",
                    ),
                    Evidence(
                        file=spec,
                        line=mark.start_mark.line + 1,
                        message=f"Declared {method.upper()} {path} maps operationId {reference} to uploaded Python source.",
                        kind="route",
                    ),
                    Evidence(
                        file=file,
                        line=function.lineno,
                        message="Resolved Connexion operation handler.",
                        kind="reference",
                    ),
                ]
                local = []
                unknown = False
                for decorator in function.decorator_list:
                    extra, uncertain = self.project.auth(file, decorator)
                    local.extend(extra)
                    unknown |= uncertain or not any(
                        e.authentication_signal for e in extra
                    )
                security = operation.get("security", document.get("security", []))
                if security:
                    # A declaration alone is not proof that custom validation works.
                    unknown = True
                    schemes = (
                        document.get("securityDefinitions", {})
                        if document.get("swagger")
                        else document.get("components", {}).get("securitySchemes", {})
                    )
                    for name in sorted(
                        {name for alternative in security for name in alternative}
                    ):
                        scheme = resolve(document, schemes.get(name, {}))
                        validator = next(
                            (
                                scheme[k]
                                for k in (
                                    "x-bearerInfoFunc",
                                    "x-basicInfoFunc",
                                    "x-apikeyInfoFunc",
                                    "x-tokenInfoFunc",
                                )
                                if k in scheme
                            ),
                            None,
                        )
                        target = self.handler(validator)
                        if target:
                            local.append(
                                Evidence(
                                    file=target[0],
                                    line=target[1].lineno,
                                    message=f"Uploaded credential validator for declared scheme {name}; enforcement and returned identity require review.",
                                    kind="reference",
                                )
                            )
                    evidence.append(
                        Evidence(
                            file=spec,
                            line=mark.start_mark.line + 1,
                            message="OpenAPI declares credential requirements. Declarations and local validator code are reviewed separately; runtime enforcement is unverified.",
                            kind="review",
                        )
                    )
                unknown |= any(
                    isinstance(n, (ast.If, ast.Try, ast.Raise))
                    for statement in function.body
                    for n in ast.walk(statement)
                )
                status = (
                    "auth_signals"
                    if any(e.authentication_signal for e in local)
                    else "manual_review"
                    if unknown
                    else "no_auth_detected"
                )
                evidence.extend(local)
                route = base.rstrip("/") + "/" + path.lstrip("/")
                identity = f"connexion:{registration_file}:{registration.lineno}:{spec}:{method}:{route}:{file}:{function.lineno}"
                result.append(
                    SourceEndpoint(
                        id=hashlib.sha256(identity.encode()).hexdigest()[:20],
                        method=method.upper(),
                        path=route,
                        framework="Connexion",
                        function=function.name,
                        file=file,
                        line=function.lineno,
                        route_line=function.lineno,
                        end_line=function.end_lineno,
                        status=status,
                        evidence=evidence,
                        assessment=assessment_for(
                            method, status, local, [], unknown, False
                        ),
                    )
                )
        return result
