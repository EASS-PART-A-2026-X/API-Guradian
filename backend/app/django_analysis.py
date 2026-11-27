"""Static Django/DRF URL and access-policy inspection; never imports uploaded code."""

import ast
import hashlib

from app.source_analysis import (
    Evidence,
    SourceEndpoint,
    assessment_for,
    keyword,
    literal,
)

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
HTTP = {"get", "post", "put", "patch", "delete", "head", "options", "trace"}
GATES = {
    "rest_framework.permissions.IsAuthenticated",
    "rest_framework.permissions.IsAdminUser",
}
LOGIN = {
    "django.contrib.auth.decorators.login_required",
    "django.contrib.admin.views.decorators.staff_member_required",
}
URL_CALLS = {"django.urls.path", "django.urls.re_path", "django.conf.urls.url"}
ROUTERS = {
    "rest_framework.routers.SimpleRouter",
    "rest_framework.routers.DefaultRouter",
}
GENERIC_METHODS = {
    "CreateAPIView": ["post"],
    "ListAPIView": ["get"],
    "RetrieveAPIView": ["get"],
    "DestroyAPIView": ["delete"],
    "UpdateAPIView": ["put", "patch"],
    "ListCreateAPIView": ["get", "post"],
    "RetrieveUpdateAPIView": ["get", "put", "patch"],
    "RetrieveDestroyAPIView": ["get", "delete"],
    "RetrieveUpdateDestroyAPIView": ["get", "put", "patch", "delete"],
}


class DjangoAnalyzer:
    def __init__(self, project):
        self.p = project
        self.defs = {}
        self.values = {}
        self.routers = {}
        self.notices = []
        self.frameworks = set()
        self.steps = 0
        self.endpoints = []
        self.settings = []
        for file, tree in project.trees.items():
            for node in tree.body:
                if isinstance(node, (*FUNCTIONS, ast.ClassDef)):
                    self.defs[(file, node.name)] = node
                if (
                    isinstance(node, (ast.Assign, ast.AnnAssign))
                    and node.value is not None
                ):
                    for target in (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    ):
                        if isinstance(target, ast.Name):
                            self.values[(file, target.id)] = node.value
                            if target.id == "REST_FRAMEWORK":
                                self.settings.append((file, node.value))
                            if (
                                isinstance(node.value, ast.Call)
                                and self.q(file, node.value.func) in ROUTERS
                            ):
                                self.routers[(file, target.id)] = node.value
                if (
                    isinstance(node, ast.AugAssign)
                    and isinstance(node.target, ast.Name)
                    and node.target.id == "urlpatterns"
                    and isinstance(node.op, ast.Add)
                ):
                    previous = self.values.get((file, "urlpatterns"))
                    if previous is not None:
                        self.values[(file, "urlpatterns")] = ast.copy_location(
                            ast.BinOp(left=previous, op=ast.Add(), right=node.value),
                            node,
                        )
            if any(
                name.startswith(
                    ("django.", "rest_framework.", "rest_framework_simplejwt.")
                )
                for name in project.aliases[file].values()
            ):
                self.frameworks.add("Django")
            if any(
                name.startswith(("rest_framework.", "rest_framework_simplejwt."))
                for name in project.aliases[file].values()
            ):
                self.frameworks.add("Django REST Framework")

    def tick(self):
        self.steps += 1
        if self.steps > 50000:
            raise ValueError("Django analysis exceeds the complexity limit.")

    def q(self, file, node):
        return self.p.qualified(file, node)

    def note(self, file, node, message):
        self.notices.append(f"{file}:{getattr(node, 'lineno', 1)}: {message}")

    def evidence(self, file, node, message, kind="review", signal=False):
        return Evidence(
            file=file,
            line=getattr(node, "lineno", 1),
            message=message,
            kind=kind,
            authentication_signal=signal,
        )

    def module(self, name):
        matches = self.p.modules.get(name, set())
        return next(iter(matches)) if len(matches) == 1 else None

    def value(self, file, node, seen=None):
        self.tick()
        seen = set() if seen is None else seen
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = self.p.resolve(file, node)
            if key not in seen and key in self.values:
                if len(seen) > 20:
                    return file, None
                return self.value(key[0], self.values[key], seen | {key})
        return file, node

    def static(self, file, node, default=None):
        _, resolved = self.value(file, node)
        return literal(resolved, default)

    def members(self, file, cls, seen=None):
        """Resolve local inheritance without guessing custom mixin behavior."""
        seen = set() if seen is None else seen
        if cls in seen or len(seen) > 15:
            return {}, [], True
        members, bases, unknown = {}, [], False
        for base in cls.bases:
            self.tick()
            key = self.p.resolve(file, base)
            definition = self.defs.get(key)
            if isinstance(definition, ast.ClassDef):
                inherited, inherited_bases, uncertain = self.members(
                    key[0], definition, seen | {cls}
                )
                for name, value in inherited.items():
                    members.setdefault(name, value)
                bases.extend(inherited_bases)
                unknown |= uncertain
            else:
                name = self.q(file, base)
                bases.append(name)
                if not name.startswith(
                    ("django.", "rest_framework.", "rest_framework_simplejwt.")
                ):
                    unknown = True
        for node in cls.body:
            if isinstance(node, FUNCTIONS):
                members[node.name] = (file, node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                for target in (
                    node.targets if isinstance(node, ast.Assign) else [node.target]
                ):
                    if isinstance(target, ast.Name):
                        members[target.id] = (file, node.value)
        return members, bases, unknown

    def permission(self, file, node, method, admin_only=False):
        """True requires authentication; False permits anonymous; None is unresolved."""
        file, node = self.value(file, node)
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            name = node.value
        elif isinstance(node, (ast.Name, ast.Attribute)):
            if isinstance(node, ast.Name) and (file, node.id) in self.defs:
                return None
            name = self.q(file, node)
        elif isinstance(node, ast.BinOp) and isinstance(
            node.op, (ast.BitOr, ast.BitAnd)
        ):
            left, right = (
                self.permission(file, node.left, method, admin_only),
                self.permission(file, node.right, method, admin_only),
            )
            if isinstance(node.op, ast.BitOr):
                return (
                    False
                    if False in (left, right)
                    else True
                    if left is True and right is True
                    else None
                )
            return (
                True
                if True in (left, right)
                else False
                if left is False and right is False
                else None
            )
        else:
            return None
        if name in GATES:
            return (
                name == "rest_framework.permissions.IsAdminUser" if admin_only else True
            )
        if name == "rest_framework.permissions.AllowAny":
            return False
        if name == "rest_framework.permissions.IsAuthenticatedOrReadOnly":
            if admin_only:
                return False
            return (
                method not in {"GET", "HEAD", "OPTIONS", "UNKNOWN"}
                if method != "UNKNOWN"
                else None
            )
        return None

    def policy(self, file, node, method, admin_only=False):
        file, node = self.value(file, node)
        if not isinstance(node, (ast.List, ast.Tuple)):
            return None
        results = [
            self.permission(file, item, method, admin_only) for item in node.elts
        ]
        return True if True in results else None if None in results else False

    def defaults(self, field):
        if not self.settings:
            return None, None, False
        if len(self.settings) != 1:
            return None, None, True
        file, dictionary = self.settings[0]
        file, dictionary = self.value(file, dictionary)
        if not isinstance(dictionary, ast.Dict):
            return None, None, True
        for key, value in zip(dictionary.keys, dictionary.values, strict=True):
            if literal(key) == field:
                return file, value, False
        return None, None, any(key is None for key in dictionary.keys)

    def access(self, file, view, members, bases, method, drf, overrides):
        local, inherited = [], []
        unknown = any(
            name in members
            for name in (
                "get_permissions",
                "get_authenticators",
                "dispatch",
                "initial",
                "check_permissions",
            )
        )
        for override in (
            "get_permissions",
            "get_authenticators",
            "dispatch",
            "initial",
            "check_permissions",
        ):
            if override in members:
                override_file, override_node = members[override]
                local.append(
                    self.evidence(
                        override_file,
                        override_node,
                        f"Custom {override} implementation can change effective access controls; inspect its control flow.",
                        "review",
                    )
                )
        permission_file, permission_node = None, None
        # as_view keyword attributes override class declarations.
        permission_file, permission_node = overrides.get(
            "permission_classes", members.get("permission_classes", (None, None))
        )
        auth_file, auth_node = overrides.get(
            "authentication_classes",
            members.get("authentication_classes", (None, None)),
        )
        decorators = list(getattr(view, "decorator_list", []))
        api_indices = [
            i
            for i, d in enumerate(decorators)
            if isinstance(d, ast.Call)
            and self.q(file, d.func) == "rest_framework.decorators.api_view"
        ]
        for index, decorator in enumerate(decorators):
            called = decorator.func if isinstance(decorator, ast.Call) else decorator
            name = self.q(file, called)
            if name in LOGIN:
                # Wrapping a function view is effective; wrapping a class with a function decorator is not supported.
                if isinstance(view, FUNCTIONS):
                    local.append(
                        self.evidence(
                            file,
                            decorator,
                            "Django login/staff guard wraps this view. Runtime enforcement still needs verification.",
                            "authentication",
                            True,
                        )
                    )
                    if (
                        name
                        == "django.contrib.admin.views.decorators.staff_member_required"
                    ):
                        local.append(
                            self.evidence(
                                file,
                                decorator,
                                "Declared Django staff-only view decorator; runtime enforcement remains unverified.",
                                "role",
                            )
                        )
                else:
                    unknown = True
            if isinstance(decorator, ast.Call) and name in {
                "rest_framework.decorators.permission_classes",
                "rest_framework.decorators.authentication_classes",
            }:
                if api_indices and index < api_indices[0]:
                    unknown = True
                    local.append(
                        self.evidence(
                            file,
                            decorator,
                            "This DRF policy decorator is above @api_view. It is applied after the wrapper is created, so its policy is not treated as an effective handler override.",
                            "review",
                        )
                    )
                    continue
                if decorator.args:
                    if name.endswith(".permission_classes"):
                        permission_file, permission_node = file, decorator.args[0]
                    else:
                        auth_file, auth_node = file, decorator.args[0]
            elif (
                name not in LOGIN
                and name != "rest_framework.decorators.api_view"
                and not name.startswith("django.views.decorators.http.")
            ):
                unknown = True
                local.append(
                    self.evidence(
                        file,
                        decorator,
                        "Additional view decorator requires inspection; its access-control effect is unresolved.",
                        "decorator",
                    )
                )
        if not drf:
            if any(
                name == "django.contrib.auth.mixins.LoginRequiredMixin"
                for name in bases
            ):
                local.append(
                    self.evidence(
                        file,
                        view,
                        "LoginRequiredMixin is inherited by this view; inspect dispatch and mixin order before relying on enforcement.",
                        "authentication",
                        True,
                    )
                )
            elif any("django.contrib.auth.mixins." in name for name in bases):
                unknown = True
            middleware = [
                value
                for (f, name), value in self.values.items()
                if name == "MIDDLEWARE"
            ]
            if any(
                isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and "LoginRequiredMiddleware" in n.value
                for value in middleware
                for n in ast.walk(value)
            ):
                unknown = True
                inherited.append(
                    self.evidence(
                        file,
                        view,
                        "Project declares login-required middleware. Runtime applicability and exemptions need review.",
                        "request_hook",
                    )
                )
            return local, inherited, unknown
        permission_scope = local
        if permission_node is None:
            permission_file, permission_node, uncertain = self.defaults(
                "DEFAULT_PERMISSION_CLASSES"
            )
            unknown |= uncertain
            permission_scope = inherited
        if permission_node is None:
            inherited.append(
                self.evidence(
                    file,
                    view,
                    "No explicit DRF permission override was resolved. DRF's default AllowAny does not require an authenticated user.",
                    "scope",
                )
            )
            result = False
        else:
            result = self.policy(permission_file, permission_node, method)
            permission_scope.append(
                self.evidence(
                    permission_file,
                    permission_node,
                    "Permission policy requires an authenticated user for this method. Object-level authorization and runtime enforcement are not verified."
                    if result is True
                    else "Permission policy permits anonymous access for this method. Public access may be intentional."
                    if result is False
                    else "Custom or dynamic permission policy could not be resolved; inspect its implementation.",
                    "authentication" if result is True else "permission",
                    result is True and not unknown,
                )
            )
            unknown |= result is None
            if (
                result is True
                and not unknown
                and self.policy(
                    permission_file, permission_node, method, admin_only=True
                )
                is True
            ):
                permission_scope.append(
                    self.evidence(
                        permission_file,
                        permission_node,
                        "Effective declared DRF permission policy requires staff status via IsAdminUser. Runtime enforcement still needs verification.",
                        "role",
                    )
                )
        if auth_node is None:
            auth_file, auth_node, uncertain = self.defaults(
                "DEFAULT_AUTHENTICATION_CLASSES"
            )
            unknown |= uncertain
        if auth_node is not None:
            inherited.append(
                self.evidence(
                    auth_file,
                    auth_node,
                    "Authentication classes identify credentials but do not by themselves require login. The permission policy determines whether anonymous access is rejected.",
                    "authentication_config",
                )
            )
        if unknown:
            # Dynamic access overrides mean even recognized policies cannot establish the effective guard.
            for evidence in [*local, *inherited]:
                evidence.authentication_signal = False
        return local, inherited, unknown

    def methods(self, file, view, members, bases, mapping=None):
        allowed = None
        if "http_method_names" in members:
            allowed = self.static(*members["http_method_names"])
            if not isinstance(allowed, (list, tuple)) or any(
                not isinstance(m, str) for m in allowed
            ):
                return [("UNKNOWN", (file, view))]
        if mapping:
            return [
                (method.upper(), members.get(action, (file, view)))
                for method, action in mapping.items()
                if method.lower() in HTTP
                and isinstance(action, str)
                and (allowed is None or method.lower() in allowed)
            ]
        if isinstance(view, FUNCTIONS):
            for decorator in view.decorator_list:
                if isinstance(decorator, ast.Call):
                    name = self.q(file, decorator.func)
                    if name in {
                        "rest_framework.decorators.api_view",
                        "django.views.decorators.http.require_http_methods",
                    }:
                        values = (
                            self.static(file, decorator.args[0])
                            if decorator.args
                            else ["GET"]
                        )
                        if isinstance(values, (list, tuple)) and all(
                            isinstance(m, str) and m.lower() in HTTP for m in values
                        ):
                            return [(m.upper(), (file, view)) for m in values]
                        return [("UNKNOWN", (file, view))]
                    if name in {
                        "django.views.decorators.http.require_GET",
                        "django.views.decorators.http.require_POST",
                        "django.views.decorators.http.require_safe",
                    }:
                        return [
                            (m, (file, view))
                            for m in (
                                ["GET", "HEAD"]
                                if name.endswith("require_safe")
                                else [name.rsplit("_", 1)[-1]]
                            )
                        ]
                elif self.q(file, decorator) in {
                    "django.views.decorators.http.require_GET",
                    "django.views.decorators.http.require_POST",
                    "django.views.decorators.http.require_safe",
                }:
                    name = self.q(file, decorator)
                    return [
                        (m, (file, view))
                        for m in (
                            ["GET", "HEAD"]
                            if name.endswith("require_safe")
                            else [name.rsplit("_", 1)[-1]]
                        )
                    ]
            # A plain function is callable for any method; avoid claiming all its branches implement HTTP operations.
            return [("ANY", (file, view))]
        result = {name: value for name, value in members.items() if name in HTTP}
        for base in bases:
            if base.startswith("rest_framework.generics."):
                for method in GENERIC_METHODS.get(base.rsplit(".", 1)[-1], []):
                    result.setdefault(method, (file, view))
        if allowed is not None:
            result = {m: v for m, v in result.items() if m in allowed}
        return [(method.upper(), handler) for method, handler in result.items()] or [
            ("UNKNOWN", (file, view))
        ]

    def standard_actions(self, bases):
        actions = set()
        for base in bases:
            if base == "rest_framework.viewsets.ModelViewSet":
                actions.update(
                    {
                        "list",
                        "create",
                        "retrieve",
                        "update",
                        "partial_update",
                        "destroy",
                    }
                )
            elif base == "rest_framework.viewsets.ReadOnlyModelViewSet":
                actions.update({"list", "retrieve"})
            for mixin, action in {
                "ListModelMixin": "list",
                "CreateModelMixin": "create",
                "RetrieveModelMixin": "retrieve",
                "UpdateModelMixin": "update",
                "DestroyModelMixin": "destroy",
            }.items():
                if base == f"rest_framework.mixins.{mixin}":
                    actions.add(action)
                    if action == "update":
                        actions.add("partial_update")
        return actions

    def emit(
        self,
        urls_file,
        registration,
        path,
        target,
        inherited,
        regex=False,
        mapping=None,
    ):
        self.tick()
        overrides = {}
        invalid_mapping = False
        callable_node = target
        if (
            isinstance(target, ast.Call)
            and isinstance(target.func, ast.Attribute)
            and target.func.attr == "as_view"
        ):
            callable_node = target.func.value
            for option in target.keywords:
                if option.arg in {"permission_classes", "authentication_classes"}:
                    overrides[option.arg] = (urls_file, option.value)
            if target.args and mapping is None:
                mapping = self.static(urls_file, target.args[0])
                invalid_mapping = mapping is None
        if mapping is not None and (
            not isinstance(mapping, dict)
            or any(
                not isinstance(k, str)
                or k.lower() not in HTTP
                or not isinstance(v, str)
                for k, v in mapping.items()
            )
        ):
            invalid_mapping = True
            mapping = None
        key = self.p.resolve(urls_file, callable_node)
        file, view = key[0], self.defs.get(key)
        if view is None:
            self.note(
                urls_file,
                registration,
                "External or unresolved view: method and access controls require manual review.",
            )
            file, view = urls_file, registration
        members, bases, uncertain = (
            self.members(file, view)
            if isinstance(view, ast.ClassDef)
            else ({}, [], False)
        )
        drf = any(
            name.startswith(("rest_framework.", "rest_framework_simplejwt."))
            for name in bases
        ) or any(
            isinstance(d, ast.Call)
            and self.q(file, d.func) == "rest_framework.decorators.api_view"
            for d in getattr(view, "decorator_list", [])
        )
        methods = (
            [("UNKNOWN", (file, view))]
            if invalid_mapping
            else self.methods(file, view, members, bases, mapping)
        )
        for method, (handler_file, handler) in methods:
            local, scope, unknown = self.access(
                file, view, members, bases, method, drf, overrides
            )
            unknown |= (
                uncertain
                or method == "UNKNOWN"
                or not isinstance(view, (*FUNCTIONS, ast.ClassDef))
            )
            if (
                mapping
                and method.lower() in mapping
                and mapping[method.lower()] not in members
                and mapping[method.lower()] not in self.standard_actions(bases)
            ):
                unknown = True
            if isinstance(handler, FUNCTIONS) and handler is not view:
                local.append(
                    self.evidence(
                        handler_file,
                        handler,
                        "Resolved class-based HTTP handler or ViewSet action.",
                        "reference",
                    )
                )
                if any(
                    isinstance(n, ast.Attribute)
                    and n.attr in {"permission_classes", "authentication_classes"}
                    and isinstance(n.ctx, ast.Store)
                    for n in ast.walk(handler)
                ):
                    unknown = True
            if isinstance(handler, FUNCTIONS) and any(
                isinstance(n, ast.Attribute)
                and n.attr in {"is_authenticated", "has_perm", "has_perms"}
                for n in ast.walk(handler)
            ):
                unknown = True
                local.append(
                    self.evidence(
                        handler_file,
                        handler,
                        "Handler contains inline user/permission checks. Their control flow and access-control effect require manual review.",
                        "review",
                    )
                )
            if unknown:
                for item in [*local, *scope]:
                    item.authentication_signal = False
            signal = any(e.authentication_signal for e in [*local, *scope])
            status = (
                "manual_review"
                if unknown
                else "auth_signals"
                if signal
                else "no_auth_detected"
            )
            route_evidence = self.evidence(
                urls_file,
                registration,
                "Resolved Django URL registration and followed its view reference.",
                "route",
            )
            evidence = [
                route_evidence,
                *inherited,
                self.evidence(
                    file,
                    view,
                    "Resolved view source. Review the handler together with its declared access policy.",
                    "reference",
                ),
                *scope,
                *local,
            ]
            if method == "ANY":
                evidence.append(
                    self.evidence(
                        file,
                        view,
                        "Plain Django function view has no recognized HTTP-method restriction. ANY describes routing availability, not verified behavior for every method.",
                        "review",
                    )
                )
            if method == "UNKNOWN":
                evidence.append(
                    self.evidence(
                        urls_file,
                        registration,
                        "HTTP methods could not be resolved. No method-specific protection is claimed.",
                        "review",
                    )
                )
            identity = f"django:{urls_file}:{registration.lineno}:{path}:{method}:{handler_file}:{handler.lineno}"
            self.endpoints.append(
                SourceEndpoint(
                    id=hashlib.sha256(identity.encode()).hexdigest()[:20],
                    method=method,
                    path=path,
                    framework="Django REST Framework" if drf else "Django",
                    function=f"{getattr(view, 'name', 'external_view')}.{getattr(handler, 'name', method.lower())}"
                    if isinstance(view, ast.ClassDef)
                    else getattr(view, "name", "external_view"),
                    file=handler_file,
                    line=handler.lineno,
                    route_line=handler.lineno,
                    end_line=getattr(handler, "end_lineno", handler.lineno),
                    status=status,
                    evidence=list(
                        {(e.file, e.line, e.message): e for e in evidence}.values()
                    ),
                    assessment=assessment_for(
                        method, status, local, [*inherited, *scope], unknown, unknown
                    ),
                    path_kind="regex" if regex else "path",
                )
            )
            self.endpoints[-1].assessment.checks[
                2
            ].title = "Project defaults and inherited policies"
            if len(self.endpoints) > 2000:
                raise ValueError("Archive exceeds 2,000 supported entry points.")

    def router_routes(self, file, node, prefix, inherited, seen):
        key = self.p.resolve(file, node.value)
        constructor = self.routers.get(key)
        if constructor is None:
            self.note(file, node, "Unresolved router URL list; routes omitted.")
            return
        trailing = self.static(key[0], keyword(constructor, "trailing_slash"), True)
        slash = "/" if trailing is True else "" if trailing is False else None
        if slash is None:
            self.note(file, node, "Dynamic router slash configuration; routes omitted.")
            return
        self.notices.append(
            "DRF router coverage includes standard list/detail actions. Custom @action routes, format suffixes, API-root and custom routers require separate review."
        )
        for call in ast.walk(self.p.trees[key[0]]):
            if (
                not isinstance(call, ast.Call)
                or not isinstance(call.func, ast.Attribute)
                or call.func.attr != "register"
                or self.p.resolve(key[0], call.func.value) != key
                or len(call.args) < 2
            ):
                continue
            route = self.static(key[0], call.args[0])
            view_key = self.p.resolve(key[0], call.args[1])
            cls = self.defs.get(view_key)
            if not isinstance(route, str) or not isinstance(cls, ast.ClassDef):
                self.note(
                    key[0],
                    call,
                    "Dynamic router registration or external ViewSet; routes omitted.",
                )
                continue
            members, bases, _ = self.members(view_key[0], cls)
            actions = set(members) | self.standard_actions(bases)
            for member_file, member in members.values():
                for decorator in getattr(member, "decorator_list", []):
                    if (
                        isinstance(decorator, ast.Call)
                        and self.q(member_file, decorator.func)
                        == "rest_framework.decorators.action"
                    ):
                        self.note(
                            member_file,
                            decorator,
                            "Custom DRF @action route is not modeled; review its routing and permissions separately.",
                        )
            for detail, methods in [
                (False, {"get": "list", "post": "create"}),
                (
                    True,
                    {
                        "get": "retrieve",
                        "put": "update",
                        "patch": "partial_update",
                        "delete": "destroy",
                    },
                ),
            ]:
                mapping = {
                    verb: action
                    for verb, action in methods.items()
                    if action in actions
                }
                if not mapping:
                    continue
                lookup = (
                    self.static(*members["lookup_url_kwarg"])
                    if "lookup_url_kwarg" in members
                    else self.static(*members["lookup_field"], "pk")
                    if "lookup_field" in members
                    else "pk"
                )
                if not isinstance(lookup, str):
                    self.note(
                        key[0],
                        call,
                        "Dynamic router lookup field; detail routes omitted.",
                    )
                    if detail:
                        continue
                    lookup = "pk"
                path = (
                    prefix
                    + route.strip("/")
                    + (f"/<{lookup}>" if detail else "")
                    + slash
                )
                self.emit(key[0], call, path, call.args[1], inherited, mapping=mapping)

    def walk(self, file, node, prefix="/", inherited=None, seen=None):
        self.tick()
        inherited = [] if inherited is None else inherited
        seen = set() if seen is None else seen
        if len(seen) > 25 or (file, id(node)) in seen:
            self.note(
                file, node, "Cyclic or deeply nested URL configuration; branch omitted."
            )
            return
        seen = seen | {(file, id(node))}
        if isinstance(node, (ast.Name, ast.Attribute)):
            if isinstance(node, ast.Attribute) and node.attr == "urls":
                self.router_routes(file, node, prefix, inherited, seen)
                return
            next_file, value = self.value(file, node)
            if value is not node and value is not None:
                self.walk(next_file, value, prefix, inherited, seen)
            else:
                self.note(
                    file,
                    node,
                    "Dynamic or unresolved urlpatterns expression; branch omitted.",
                )
        elif isinstance(node, (ast.List, ast.Tuple)):
            for child in node.elts:
                self.walk(file, child, prefix, inherited, seen)
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            self.walk(file, node.left, prefix, inherited, seen)
            self.walk(file, node.right, prefix, inherited, seen)
        elif (
            isinstance(node, ast.Call)
            and self.q(file, node.func) in URL_CALLS
            and len(node.args) >= 2
        ):
            route = self.static(file, node.args[0])
            if not isinstance(route, str):
                self.note(file, node, "Dynamic route path; route omitted.")
                return
            target = node.args[1]
            regex = not self.q(file, node.func).endswith(".path")
            if (
                isinstance(target, ast.Call)
                and self.q(file, target.func) == "django.urls.include"
            ):
                if not target.args or regex:
                    self.note(
                        file,
                        node,
                        "Dynamic or regex include requires manual review; branch omitted.",
                    )
                    return
                included = target.args[0]
                if isinstance(included, ast.Tuple) and included.elts:
                    included = included.elts[0]
                name = self.static(file, included)
                child = (
                    self.module(name)
                    if isinstance(name, str)
                    else self.module(self.q(file, included))
                )
                scope = inherited + [
                    self.evidence(
                        file,
                        node,
                        "Followed URLconf include and composed its route prefix.",
                        "scope",
                    )
                ]
                if child and (child, "urlpatterns") in self.values:
                    self.walk(
                        child,
                        self.values[(child, "urlpatterns")],
                        prefix + route,
                        scope,
                        seen,
                    )
                elif not isinstance(included, ast.Constant):
                    self.walk(file, included, prefix + route, scope, seen)
                else:
                    self.note(
                        file,
                        node,
                        "Included URLconf is external or unresolved; its routes were not analyzed.",
                    )
            else:
                if isinstance(target, ast.Attribute) and target.attr == "urls":
                    self.note(
                        file,
                        node,
                        "External or unresolved URL collection; its child routes were not analyzed.",
                    )
                else:
                    self.emit(file, node, prefix + route, target, inherited, regex)
        else:
            self.note(
                file, node, "Unsupported URL pattern construction; branch omitted."
            )

    def analyze(self):
        if "Django" not in self.frameworks:
            return []
        self.notices.append(
            "Django coverage: static path/re_path, include, local function/class views, standard DRF routers and inherited policies. Dynamic URL generation, custom router actions, runtime settings and external views can be incomplete. Authentication configuration alone does not require login."
        )
        roots = []
        for (file, name), value in self.values.items():
            if name == "ROOT_URLCONF":
                module = self.static(file, value)
                child = self.module(module) if isinstance(module, str) else None
                if child:
                    roots.append(child)
        if not roots:
            roots = [file for (file, name) in self.values if name == "urlpatterns"]
            self.notices.append(
                "No static ROOT_URLCONF was resolved; URL configuration fragments are inspected separately and may lack deployment prefixes."
            )
        for root in sorted(set(roots)):
            patterns = self.values.get((root, "urlpatterns"))
            if patterns is not None:
                self.walk(root, patterns)
        for (file, name), value in self.values.items():
            if name == "urlpatterns" and any(
                isinstance(node, ast.AugAssign) for node in self.p.trees[file].body
            ):
                self.note(
                    file,
                    value,
                    "Additional dynamic URL pattern assignments require manual review.",
                )
        unique = {(e.method, e.path, e.file, e.line): e for e in self.endpoints}
        return sorted(unique.values(), key=lambda e: (e.path, e.method, e.file))
