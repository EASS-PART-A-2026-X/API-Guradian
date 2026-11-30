"""Bounded static authentication and authorization rules; never executes source.

The small abstract interpreter follows local calls and straightforward assignments.
It deliberately reports uncertainty instead of treating an observed guard as proof.
"""

import ast
import hashlib
from dataclasses import dataclass, field, replace

from app.remediation import suggestion
from app.source_analysis import CodeCheck, CodeFinding, Evidence, keyword, literal

JWT_DECODE = {"jwt.decode", "jwt.decode_complete", "jose.jwt.decode"}
UNVERIFIED = {
    "jwt.get_unverified_header",
    "jose.jwt.get_unverified_header",
    "jose.jwt.get_unverified_claims",
}
OWNERS = {
    "owner",
    "owner_id",
    "user",
    "user_id",
    "author",
    "author_id",
    "created_by",
    "created_by_id",
    "account",
    "account_id",
}
PRIVILEGES = {"is_staff", "is_superuser", "is_admin", "role", "roles", "permissions"}
REQUEST_FIELDS = {
    "GET",
    "POST",
    "data",
    "query_params",
    "args",
    "form",
    "json",
    "values",
    "kwargs",
    "headers",
    "cookies",
}
UNKNOWN = object()


@dataclass(frozen=True)
class Fact:
    sources: tuple = ()
    password: bool = False
    unverified: bool = False
    principal: bool = False
    query: bool = False
    scoped: bool = False
    hashed: bool = False
    objects: tuple = ()
    constant: object = UNKNOWN
    database: bool = False
    path: bool = False
    confined: bool = False
    http: bool = False


def combine(*facts):
    return Fact(
        sources=tuple(
            {(e.file, e.line, e.message): e for f in facts for e in f.sources}.values()
        )[:8],
        password=any(f.password for f in facts),
        unverified=any(f.unverified for f in facts),
        principal=any(f.principal for f in facts),
        query=any(f.query for f in facts),
        scoped=any(f.scoped for f in facts),
        hashed=any(f.hashed for f in facts),
        objects=tuple({i for f in facts for i in f.objects}),
        database=any(f.database for f in facts),
        path=any(f.path for f in facts),
        http=any(f.http for f in facts),
    )


@dataclass
class Lookup:
    file: str
    node: ast.AST
    sources: tuple
    chain: tuple
    guarded: bool = False
    used: bool = False
    hook: bool = False


@dataclass
class Flow:
    env: dict = field(default_factory=dict)
    role: bool = False
    guards: frozenset = frozenset()
    chain: tuple = ()
    hooks: frozenset = frozenset()


class CodeSecurityAnalyzer:
    def __init__(self, project, endpoints):
        self.p = project
        self.endpoints = endpoints
        self.functions = {}
        self.named = {}
        self.globals = {}
        self.parents = {}
        self.nested = {}
        self.guard_keys = set()
        self.findings = {}
        self.notices = []
        self.steps = 0
        self.lookup_seq = 0
        self.lookups = {}
        self.current_ids = set()
        self.observed = set()
        self.stack = []
        self.endpoint = None
        for file, tree in project.trees.items():
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.add_function(file, node, None)
                if isinstance(node, ast.ClassDef):
                    for member in node.body:
                        if isinstance(member, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            self.add_function(file, member, node.name)
                if (
                    isinstance(node, (ast.Assign, ast.AnnAssign))
                    and node.value is not None
                ):
                    for target in (
                        node.targets if isinstance(node, ast.Assign) else [node.target]
                    ):
                        if isinstance(target, ast.Name):
                            self.globals[(file, target.id)] = node.value

    def add_function(self, file, node, cls):
        self.functions[(file, node.lineno)] = node
        self.named[(file, f"{cls}.{node.name}" if cls else node.name)] = node
        if cls:
            self.parents[(file, node.lineno)] = cls
        for inner in node.body:
            if isinstance(inner, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.functions[(file, inner.lineno)] = inner
                self.nested[(file, node.lineno, inner.name)] = inner

    def tick(self):
        self.steps += 1
        if self.steps > 400000:
            raise ValueError(
                "Code security analysis exceeds the complexity limit. Upload a smaller project."
            )

    def ev(self, file, node, message, kind="code"):
        return Evidence(file=file, line=node.lineno, message=message, kind=kind)

    def q(self, file, node):
        return self.p.qualified(file, node)

    def static(self, file, node, seen=None, flow=None):
        self.tick()
        seen = set() if seen is None else seen
        if (
            isinstance(node, ast.Name)
            and flow is not None
            and node.id in flow.env
            and flow.env[node.id].constant is not UNKNOWN
        ):
            return flow.env[node.id].constant
        if isinstance(node, (ast.List, ast.Tuple)):
            items = [self.static(file, item, seen, flow) for item in node.elts]
            return items if all(item is not UNKNOWN for item in items) else UNKNOWN
        if isinstance(node, ast.Dict):
            pairs = [
                (self.static(file, k, seen, flow), self.static(file, v, seen, flow))
                for k, v in zip(node.keys, node.values, strict=True)
            ]
            if all(
                isinstance(k, (str, int, bool)) and v is not UNKNOWN for k, v in pairs
            ):
                return dict(pairs)
            return UNKNOWN
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = self.p.resolve(file, node)
            if key in self.globals and key not in seen and len(seen) < 20:
                return self.static(key[0], self.globals[key], seen | {key}, flow)
        return literal(node, UNKNOWN)

    def nodes(self, node):
        """Do not attribute unused nested functions' bodies to a caller."""
        yield node
        for child in ast.iter_child_nodes(node):
            if not isinstance(
                child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)
            ):
                yield from self.nodes(child)

    def finding(
        self,
        rule,
        level,
        title,
        file,
        node,
        summary,
        impact,
        evidence=(),
        severity="high",
        confidence="medium",
    ):
        evidence = [*evidence, self.ev(file, node, summary, "operation")]
        evidence = list({(e.file, e.line, e.message): e for e in evidence}.values())[
            :16
        ]
        identity = f"{rule}:{file}:{node.lineno}"
        identifier = hashlib.sha256(identity.encode()).hexdigest()[:20]
        inputs = [e for e in evidence if e.kind == "input"]
        calls = [e for e in evidence if e.kind == "call"]
        operation = self.ev(file, node, summary, "operation")
        paths = (
            [[source, *calls, operation] for source in inputs]
            if inputs
            else [[*calls, operation]]
        )
        if identifier not in self.findings:
            if len(self.findings) >= 1000:
                raise ValueError(
                    "Code security findings exceed the 1,000-finding limit."
                )
            self.findings[identifier] = CodeFinding(
                id=identifier,
                rule=rule,
                level=level,
                title=title,
                severity=severity,
                confidence=confidence,
                summary=summary,
                impact=impact,
                evidence=evidence,
                trace_paths=paths[:6],
                remediation=suggestion(rule),
                limitations=[
                    "Static source evidence only; exploitability has not been demonstrated.",
                    "Custom guards, external services, database policies and dynamic control flow may change the result.",
                ],
            )
        else:
            finding = self.findings[identifier]
            for path in paths:
                if path not in finding.trace_paths and len(finding.trace_paths) < 6:
                    finding.trace_paths.append(path)
        self.current_ids.add(identifier)

    def source(self, file, node, field_name=None):
        return Fact(
            sources=(
                self.ev(
                    file,
                    node,
                    "Caller-controlled request value enters this code path.",
                    "input",
                ),
            ),
            password=field_name in ("password", "passwd", "pwd"),
        )

    def request_container(self, node):
        if isinstance(node, ast.Attribute) and node.attr in REQUEST_FIELDS:
            root = node.value
            return (
                isinstance(root, ast.Name)
                and root.id in {"request", "self"}
                or isinstance(root, ast.Attribute)
                and root.attr == "request"
            )
        return False

    def use(self, fact, flow):
        for key in fact.objects:
            lookup = self.lookups[key]
            if key in flow.hooks and not lookup.used:
                lookup.hook = True
            elif key not in flow.guards and not fact.scoped:
                lookup.used = True
            else:
                lookup.guarded = True

    def resolve_call(self, file, call, function):
        key = self.p.resolve(file, call.func)
        if isinstance(call.func, ast.Attribute):
            class_file, class_name = self.p.resolve(file, call.func.value)
            candidate = self.named.get((class_file, f"{class_name}.{call.func.attr}"))
            if candidate is not None and any(
                isinstance(d, ast.Name) and d.id in {"staticmethod", "classmethod"}
                for d in candidate.decorator_list
            ):
                return class_file, candidate
        if (
            isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in {"self", "cls"}
        ):
            cls = self.parents.get((file, function.lineno))
            key = (file, f"{cls}.{call.func.attr}")
        return key[0], self.named.get(key)

    def evaluate(self, file, node, flow, function):
        self.tick()
        if isinstance(node, ast.Constant):
            return Fact(constant=node.value)
        if node is None:
            return Fact()
        if isinstance(node, (ast.Name, ast.Attribute)):
            root = node
            while isinstance(root, ast.Attribute):
                root = root.value
            shadowed = isinstance(root, ast.Name) and root.id in flow.env
            declaration = self.globals.get(self.p.resolve(file, node))
            if (
                not shadowed
                and isinstance(declaration, ast.Call)
                and self.q(self.p.resolve(file, node)[0], declaration.func)
                in {
                    "flask_sqlalchemy.SQLAlchemy",
                    "sqlalchemy.create_engine",
                    "sqlmodel.create_engine",
                    "sqlite3.connect",
                }
            ):
                return Fact(database=True)
        if isinstance(node, ast.Name):
            if self.q(file, node) == "flask_login.current_user":
                return Fact(principal=True)
            return flow.env.get(node.id, Fact(constant=self.static(file, node)))
        if isinstance(node, ast.Attribute):
            if node.attr == "user" and (
                isinstance(node.value, ast.Name)
                and node.value.id == "request"
                or isinstance(node.value, ast.Attribute)
                and node.value.attr == "request"
            ):
                return Fact(principal=True)
            if self.request_container(node):
                return self.source(file, node)
            base = self.evaluate(file, node.value, flow, function)
            if node.attr in {"objects", "query"}:
                return replace(base, query=True)
            return replace(
                base,
                principal=base.principal
                and node.attr in {"id", "pk", "user_id", "sub"},
                password=base.password
                or bool(base.sources)
                and node.attr in {"password", "passwd", "pwd"},
            )
        if isinstance(node, ast.Subscript):
            base = self.evaluate(file, node.value, flow, function)
            name = self.static(file, node.slice)
            return replace(
                base,
                password=base.password or name in ("password", "passwd", "pwd"),
                principal=base.principal
                and name in ("id", "pk", "user_id", "sub", "uid"),
            )
        if isinstance(node, ast.Call):
            return self.call(file, node, flow, function)
        facts = [
            self.evaluate(file, child, flow, function)
            for child in ast.iter_child_nodes(node)
        ]
        if isinstance(node, ast.Compare) and any(
            f.password and not f.hashed for f in facts
        ):
            stored = any(
                isinstance(n, ast.Attribute) and n.attr in {"password", "passwd"}
                for n in self.nodes(node)
            )
            if stored and any(f.sources and f.password and not f.hashed for f in facts):
                self.finding(
                    "auth.raw-password-comparison",
                    2,
                    "Stored password compared directly with raw input",
                    file,
                    node,
                    "A password field is compared directly with caller-supplied password input rather than a resolved password-verification API.",
                    "Plain comparisons can indicate plaintext storage or incorrect validation of a stored password hash.",
                    [*combine(*facts).sources, *flow.chain],
                    severity="medium",
                )
        return replace(
            combine(*facts),
            principal=False,
            confined=False,
            constant=self.static(file, node, flow=flow),
        )

    def call(self, file, call, flow, function):
        name = self.q(file, call.func)
        base = (
            self.evaluate(file, call.func.value, flow, function)
            if isinstance(call.func, ast.Attribute)
            else Fact()
        )
        args = [self.evaluate(file, arg, flow, function) for arg in call.args]
        kwargs = {
            item.arg: self.evaluate(file, item.value, flow, function)
            for item in call.keywords
            if item.arg
        }
        values = combine(*args, *kwargs.values())
        from app.code_sinks import inspect_call

        sink_result = inspect_call(self, file, call, flow, function, base, args, kwargs)
        if sink_result is not None:
            return sink_result
        if (
            isinstance(call.func, ast.Attribute)
            and call.func.attr in {"get", "json", "get_json"}
            and self.request_container(call.func.value)
        ):
            field_name = self.static(file, call.args[0]) if call.args else None
            return self.source(file, call, field_name)
        if name in UNVERIFIED:
            self.observed.add(2)
            return replace(values, unverified=True)
        if name in JWT_DECODE:
            self.observed.add(2)
            options_node = keyword(call, "options")
            options = self.static(file, options_node, flow=flow)
            dynamic_options = options_node is not None and options is UNKNOWN
            options = options if isinstance(options, dict) else {}
            disabled = (
                options.get("verify_signature") is False
                or self.static(file, keyword(call, "verify"), flow=flow) is False
            )
            for key, title, message in [
                (
                    "verify_signature",
                    "JWT signature verification disabled",
                    "JWT decoding explicitly disables signature verification; decoded claims are not authenticated.",
                ),
                (
                    "verify_exp",
                    "JWT expiration verification disabled",
                    "JWT decoding explicitly disables expiration verification; expired tokens may remain acceptable.",
                ),
            ]:
                if options.get(key) is False or key == "verify_signature" and disabled:
                    self.finding(
                        f"auth.jwt-{key}-disabled",
                        2,
                        title,
                        file,
                        call,
                        message,
                        "If this decode result is trusted for authentication, a token-validation boundary may be bypassed.",
                        [*values.sources, *flow.chain],
                        confidence="high",
                    )
            algorithms = self.static(
                file,
                keyword(call, "algorithms")
                or (call.args[2] if len(call.args) > 2 else None),
                flow=flow,
            )
            if isinstance(algorithms, (list, tuple)) and "none" in algorithms:
                self.finding(
                    "auth.jwt-none-algorithm",
                    2,
                    "Unsigned JWT algorithm is allowed",
                    file,
                    call,
                    "The accepted algorithm list explicitly includes 'none'. Runtime acceptance depends on the JWT library and other validation settings.",
                    "Authentication may rely on unsigned claims if the decoder accepts this configuration.",
                    flow.chain,
                )
            if (
                kwargs.get("algorithms", Fact()).unverified
                or kwargs.get("algorithms", Fact()).sources
            ):
                self.finding(
                    "auth.jwt-input-algorithm",
                    2,
                    "JWT algorithms selected from untrusted input",
                    file,
                    call,
                    "The allowed algorithm argument is derived from request data or unverified JWT metadata.",
                    "An attacker may influence the validation algorithm instead of an application-defined allowlist.",
                    [*kwargs.get("algorithms", Fact()).sources, *flow.chain],
                )
            key_node = keyword(call, "key") or (
                call.args[1] if len(call.args) > 1 else None
            )
            key = self.static(file, key_node, flow=flow)
            if (
                isinstance(key, (str, bytes))
                and key
                and isinstance(algorithms, (list, tuple))
                and any(isinstance(a, str) and a.startswith("HS") for a in algorithms)
            ):
                self.finding(
                    "auth.hardcoded-jwt-key",
                    2,
                    "JWT signing secret embedded in source",
                    file,
                    key_node,
                    "A symmetric JWT verification key resolves to a non-empty source literal. Its value is omitted from this report.",
                    "Source disclosure can expose the key and allow token forgery; key strength and deployment overrides need review.",
                    flow.chain,
                    severity="medium",
                )
            return replace(
                values,
                sources=values.sources if disabled or dynamic_options else (),
                unverified=disabled,
                principal=not disabled and not dynamic_options,
            )
        if name in {"jwt.encode", "jose.jwt.encode"}:
            self.observed.add(2)
            key_node = keyword(call, "key") or (
                call.args[1] if len(call.args) > 1 else None
            )
            key = self.static(file, key_node, flow=flow)
            algorithm = self.static(
                file,
                keyword(call, "algorithm")
                or (call.args[2] if len(call.args) > 2 else None),
                flow=flow,
            )
            if (
                isinstance(key, (str, bytes))
                and key
                and (
                    algorithm is UNKNOWN
                    or isinstance(algorithm, str)
                    and algorithm.startswith("HS")
                )
            ):
                self.finding(
                    "auth.hardcoded-jwt-key",
                    2,
                    "JWT signing secret embedded in source",
                    file,
                    key_node,
                    "A symmetric JWT signing key resolves to a source literal. Its value is omitted from finding metadata.",
                    "If deployed, source disclosure can expose a key capable of signing identity tokens.",
                    flow.chain,
                    severity="medium",
                )
            return Fact()
        if (
            name in {"hashlib.md5", "hashlib.sha1"}
            and values.password
            and values.sources
        ):
            self.observed.add(2)
            self.finding(
                "auth.fast-password-hash",
                2,
                "Password input uses a fast legacy hash",
                file,
                call,
                "Password-like request input reaches MD5 or SHA-1 hashing. This rule does not flag unrelated file checksums.",
                "If used to store or verify passwords, fast hashes are unsuitable for resisting password guessing.",
                [*values.sources, *flow.chain],
                confidence="high",
            )
            return replace(values, hashed=True)
        if name in {
            "django.contrib.auth.hashers.make_password",
            "werkzeug.security.generate_password_hash",
            "bcrypt.hashpw",
            "hashlib.pbkdf2_hmac",
            "hashlib.scrypt",
        }:
            self.observed.add(2)
            return replace(values, hashed=True)
        if name in {
            "django.contrib.auth.hashers.check_password",
            "werkzeug.security.check_password_hash",
            "bcrypt.checkpw",
            "django.contrib.auth.authenticate",
        }:
            self.observed.add(2)
            return Fact()
        attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
        if (
            attr in {"json", "get_json"}
            and isinstance(call.func, ast.Attribute)
            and (
                isinstance(call.func.value, ast.Name)
                and call.func.value.id == "request"
                or isinstance(call.func.value, ast.Attribute)
                and call.func.value.attr == "request"
            )
        ):
            return self.source(file, call)
        if (
            attr == "get"
            and args
            and isinstance(call.func, ast.Attribute)
            and not base.query
            and not (
                isinstance(call.func.value, ast.Name)
                and call.func.value.id in self.session_parameters(file, function)
            )
        ):
            # Dictionary aliases retain the taint of their container.
            field_name = self.static(file, call.args[0])
            if base.sources:
                return replace(
                    base,
                    password=base.password
                    or field_name in ("password", "passwd", "pwd"),
                )
            if isinstance(base.constant, dict) and isinstance(
                field_name, (str, int, float, bool, type(None))
            ):
                return Fact(constant=base.constant.get(field_name, UNKNOWN))
        if (
            attr == "update"
            and isinstance(call.func.value, ast.Name)
            and isinstance(base.constant, dict)
            and not base.query
        ):
            patch = args[0].constant if args else {}
            if isinstance(patch, dict):
                patch = {**patch, **{k: v.constant for k, v in kwargs.items()}}
                flow.env[call.func.value.id] = replace(
                    base, constant={**base.constant, **patch}
                )
            return Fact()
        shortcut = name in {
            "django.shortcuts.get_object_or_404",
            "django.shortcuts.get_list_or_404",
        }
        session_get = (
            attr == "get"
            and isinstance(call.func, ast.Attribute)
            and isinstance(call.func.value, ast.Name)
            and call.func.value.id in self.session_parameters(file, function)
        )
        is_query = (
            base.query
            and attr
            in {
                "get",
                "filter",
                "filter_by",
                "exclude",
                "all",
                "first",
                "one",
                "one_or_none",
                "update",
                "delete",
                "create",
            }
            or shortcut
            or session_get
        )
        if is_query:
            self.observed.add(3)
            own_scope = base.scoped
            identifier_sources = []
            for key, fact in kwargs.items():
                owner_key = key.split("__", 1)[0]
                exact_owner = owner_key in OWNERS and (
                    "__" not in key
                    or key.split("__")[1:] in [["exact"], ["id"], ["id", "exact"]]
                )
                if (
                    exact_owner
                    and fact.principal
                    and not fact.sources
                    and attr != "exclude"
                ):
                    own_scope = True
                if fact.sources and (
                    key.split("__", 1)[0] in {"pk", "id", *OWNERS}
                    or key.endswith("_id")
                ):
                    identifier_sources.extend(fact.sources)
                if (
                    key in {"password", "passwd"}
                    and fact.password
                    and fact.sources
                    and not fact.hashed
                    and attr in {"get", "filter", "filter_by", "create"}
                ):
                    self.finding(
                        "auth.raw-password-query",
                        2,
                        "Raw password reaches a database field",
                        file,
                        call,
                        "Caller-supplied password input is passed directly to a database password field, bypassing a resolved password-hashing/verification API.",
                        "This can result in plaintext password storage or incorrect credential checks.",
                        [*fact.sources, *flow.chain],
                    )
                if key in PRIVILEGES and fact.sources and not flow.role:
                    self.privilege_finding(file, call, fact, flow)
            for arg, fact in zip(call.args, args, strict=True):
                if (
                    isinstance(arg, ast.Compare)
                    and len(arg.ops) == 1
                    and isinstance(arg.ops[0], ast.Eq)
                ):
                    sides = [arg.left, *arg.comparators]
                    for side, other in [(sides[0], sides[1]), (sides[1], sides[0])]:
                        other_fact = self.evaluate(file, other, flow, function)
                        if (
                            isinstance(side, ast.Attribute)
                            and side.attr in OWNERS
                            and other_fact.principal
                            and not other_fact.sources
                        ):
                            own_scope = True
                    if fact.sources:
                        identifier_sources.extend(fact.sources)
                elif attr == "get" and not shortcut or session_get:
                    identifier_sources.extend(fact.sources)
            if values.unverified:
                self.finding(
                    "auth.unverified-claims-identity",
                    2,
                    "Unverified token claims reach a database lookup",
                    file,
                    call,
                    "Claims obtained without token verification are used as database lookup inputs.",
                    "If the selected record becomes the authenticated identity, an attacker may impersonate another user.",
                    [*values.sources, *flow.chain],
                )
            if identifier_sources and not own_scope and not flow.role:
                self.lookup_seq += 1
                self.lookups[self.lookup_seq] = Lookup(
                    file, call, tuple(identifier_sources)[:6], flow.chain
                )
                return Fact(
                    sources=(),
                    query=True,
                    scoped=False,
                    objects=(*base.objects, self.lookup_seq),
                )
            if own_scope:
                self.observed.add("owner_scope")
                self.use(replace(base, scoped=True), flow)
            elif attr in {"update", "delete"}:
                self.use(base, flow)
            return Fact(query=True, scoped=own_scope, objects=base.objects)
        if attr == "check_object_permissions" and len(args) >= 2:
            self.observed.add("object_hook")
            flow.hooks |= frozenset(args[-1].objects)
            return Fact()
        target_file, target = self.resolve_call(file, call, function)
        if (
            target is not None
            and (target_file, target.lineno) not in self.stack
            and len(self.stack) < 6
        ):
            names = [
                a.arg
                for a in [*target.args.posonlyargs, *target.args.args]
                if a.arg not in {"self", "cls"}
            ]
            bound = dict(zip(names, args))
            bound.update(kwargs)
            chain = (
                *flow.chain,
                self.ev(
                    file,
                    call,
                    "Followed a local helper call with the current input values.",
                    "call",
                ),
            )[-6:]
            child_flow = Flow(
                env=bound,
                role=flow.role,
                guards=flow.guards,
                chain=chain,
                hooks=flow.hooks,
            )
            result = self.run(target_file, target, child_flow)
            early_returns = any(
                isinstance(n, ast.Return)
                for statement in target.body[:-1]
                for n in self.nodes(statement)
            )
            if not early_returns:
                flow.guards |= child_flow.guards
                flow.role |= child_flow.role
                flow.hooks |= child_flow.hooks
            return result
        self.use(combine(base, values), flow)
        return replace(combine(base, values), principal=False, scoped=False)

    def session_parameters(self, file, function):
        return {
            arg.arg
            for arg in [
                *function.args.posonlyargs,
                *function.args.args,
                *function.args.kwonlyargs,
            ]
            if arg.annotation is not None
            and any(
                self.q(file, n) in {"sqlmodel.Session", "sqlalchemy.orm.Session"}
                for n in ast.walk(arg.annotation)
                if isinstance(n, (ast.Name, ast.Attribute))
            )
        }

    def privilege_finding(self, file, node, fact, flow):
        self.finding(
            "access.client-privilege-assignment",
            3,
            "Caller-controlled privilege assignment",
            file,
            node,
            "Request-controlled data is assigned to a role, staff, superuser, or permission field without a resolved dominating staff guard.",
            "A caller may be able to change privileges if this operation is not restricted by another effective policy.",
            [*fact.sources, *flow.chain],
        )

    def denies(self, statements):
        if not statements:
            return False
        if any(
            isinstance(n, (ast.Return, ast.Yield))
            for statement in statements[:-1]
            for n in self.nodes(statement)
        ):
            return False
        last = statements[-1]
        if isinstance(last, ast.Raise):
            return True
        if isinstance(last, ast.Return) and isinstance(last.value, ast.Call):
            status = literal(
                keyword(last.value, "status") or keyword(last.value, "status_code")
            )
            return status in {401, 403, 404}
        return (
            isinstance(last, ast.Expr)
            and isinstance(last.value, ast.Call)
            and isinstance(last.value.func, ast.Name)
            and last.value.func.id == "abort"
            and bool(last.value.args)
            and literal(last.value.args[0]) in {401, 403, 404}
        )

    def guard(self, file, test, flow, function, truth):
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            return self.guard(file, test.operand, flow, function, not truth)
        if isinstance(test, ast.BoolOp) and (
            truth
            and isinstance(test.op, ast.And)
            or not truth
            and isinstance(test.op, ast.Or)
        ):
            results = [
                self.guard(file, value, flow, function, truth) for value in test.values
            ]
            return any(r[0] for r in results), frozenset(
                i for r in results for i in r[1]
            )
        if isinstance(test, ast.Attribute) and test.attr in {
            "is_staff",
            "is_superuser",
            "is_admin",
        }:
            return truth and self.evaluate(
                file, test.value, flow, function
            ).principal, frozenset()
        if (
            isinstance(test, ast.Compare)
            and len(test.ops) == 1
            and isinstance(test.ops[0], (ast.Eq, ast.NotEq))
        ):
            equal = truth == isinstance(test.ops[0], ast.Eq)
            if equal:
                left = self.evaluate(file, test.left, flow, function)
                right = self.evaluate(file, test.comparators[0], flow, function)
                owners = frozenset()
                if (
                    isinstance(test.left, ast.Attribute)
                    and test.left.attr in OWNERS
                    and right.principal
                    and not right.sources
                ):
                    owners |= frozenset(left.objects)
                if (
                    isinstance(test.comparators[0], ast.Attribute)
                    and test.comparators[0].attr in OWNERS
                    and left.principal
                    and not left.sources
                ):
                    owners |= frozenset(right.objects)
                return False, owners
        return False, frozenset()

    def block(self, file, statements, flow, function):
        returns = []
        for statement in statements:
            self.tick()
            if isinstance(statement, (ast.Assign, ast.AnnAssign)):
                value = self.evaluate(file, statement.value, flow, function)
                for target in (
                    statement.targets
                    if isinstance(statement, ast.Assign)
                    else [statement.target]
                ):
                    if isinstance(target, ast.Name):
                        flow.env[target.id] = value
                    elif isinstance(target, ast.Attribute):
                        if (
                            target.attr in PRIVILEGES
                            and value.sources
                            and not flow.role
                        ):
                            self.privilege_finding(file, statement, value, flow)
                        if (
                            target.attr == "password"
                            and value.password
                            and value.sources
                            and not value.hashed
                        ):
                            self.finding(
                                "auth.raw-password-assignment",
                                2,
                                "Raw password assigned to a model field",
                                file,
                                statement,
                                "Password-like request input is assigned directly to a password attribute without a resolved hashing API.",
                                "This can store plaintext credentials or bypass the framework's password handling.",
                                [*value.sources, *flow.chain],
                            )
                    elif isinstance(target, ast.Subscript) and isinstance(
                        target.value, ast.Name
                    ):
                        previous = flow.env.get(target.value.id, Fact())
                        key = self.static(file, target.slice, flow=flow)
                        if isinstance(previous.constant, dict) and isinstance(
                            key, (str, int)
                        ):
                            flow.env[target.value.id] = replace(
                                previous,
                                constant={**previous.constant, key: value.constant},
                            )
            elif isinstance(statement, ast.If):
                self.evaluate(file, statement.test, flow, function)
                yes_role, yes_objects = self.guard(
                    file, statement.test, flow, function, True
                )
                no_role, no_objects = self.guard(
                    file, statement.test, flow, function, False
                )
                returns.extend(
                    self.block(
                        file,
                        statement.body,
                        Flow(
                            dict(flow.env),
                            flow.role or yes_role,
                            flow.guards | yes_objects,
                            flow.chain,
                            flow.hooks,
                        ),
                        function,
                    )
                )
                returns.extend(
                    self.block(
                        file,
                        statement.orelse,
                        Flow(
                            dict(flow.env),
                            flow.role or no_role,
                            flow.guards | no_objects,
                            flow.chain,
                            flow.hooks,
                        ),
                        function,
                    )
                )
                if self.denies(statement.body):
                    flow.role |= no_role
                    flow.guards |= no_objects
                if self.denies(statement.orelse):
                    flow.role |= yes_role
                    flow.guards |= yes_objects
            elif isinstance(statement, ast.Return):
                nested = (
                    self.nested.get((file, function.lineno, statement.value.id))
                    if isinstance(statement.value, ast.Name)
                    else None
                )
                if nested is not None and (file, function.lineno) in self.guard_keys:
                    self.observed.add(2)
                    returns.append(
                        self.run(
                            file,
                            nested,
                            Flow(
                                dict(flow.env),
                                flow.role,
                                flow.guards,
                                (
                                    *flow.chain,
                                    self.ev(
                                        file,
                                        nested,
                                        "Inspected the nested wrapper returned by this applied source decorator.",
                                        "call",
                                    ),
                                ),
                                flow.hooks,
                            ),
                        )
                    )
                    break
                value = self.evaluate(file, statement.value, flow, function)
                self.use(value, flow)
                returns.append(value)
                break
            elif isinstance(statement, ast.Raise):
                self.evaluate(file, statement.exc, flow, function)
                break
            elif isinstance(statement, ast.Try):
                jwt_try = any(
                    isinstance(n, ast.Call) and self.q(file, n.func) in JWT_DECODE
                    for s in statement.body
                    for n in self.nodes(s)
                )
                if jwt_try:
                    for handler in statement.handlers:
                        success = [
                            n
                            for s in handler.body
                            for n in self.nodes(s)
                            if isinstance(n, ast.Return)
                            and n.value is not None
                            and literal(n.value, UNKNOWN) not in (None, False)
                            and not self.denies([n])
                        ]
                        if success:
                            self.finding(
                                "auth.jwt-exception-success",
                                2,
                                "JWT validation exception returns a success-like value",
                                file,
                                success[0],
                                "An exception handler around JWT decoding returns a value other than None/False instead of an explicit rejection. The caller's interpretation requires review.",
                                "Authentication could fail open if the caller treats this fallback as an authenticated identity.",
                                [
                                    self.ev(
                                        file,
                                        statement,
                                        "JWT validation is attempted in this try block.",
                                        "validation",
                                    ),
                                    *flow.chain,
                                ],
                            )
                for body in [
                    statement.body,
                    *[h.body for h in statement.handlers],
                    statement.orelse,
                    statement.finalbody,
                ]:
                    returns.extend(
                        self.block(
                            file,
                            body,
                            Flow(
                                dict(flow.env),
                                flow.role,
                                flow.guards,
                                flow.chain,
                                flow.hooks,
                            ),
                            function,
                        )
                    )
            elif isinstance(
                statement, (ast.For, ast.AsyncFor, ast.While, ast.With, ast.AsyncWith)
            ):
                self.observed.add("dynamic_flow")
                if isinstance(statement, (ast.With, ast.AsyncWith)):
                    for item in statement.items:
                        value = self.evaluate(file, item.context_expr, flow, function)
                        if isinstance(item.optional_vars, ast.Name):
                            flow.env[item.optional_vars.id] = value
                # Do not grant guard credit from conditional/iterative scopes.
                returns.extend(
                    self.block(
                        file,
                        statement.body,
                        Flow(
                            dict(flow.env),
                            flow.role,
                            flow.guards,
                            flow.chain,
                            flow.hooks,
                        ),
                        function,
                    )
                )
            elif isinstance(statement, ast.Expr):
                self.evaluate(file, statement.value, flow, function)
        return returns

    def run(self, file, function, flow):
        self.stack.append((file, function.lineno))
        try:
            return combine(*self.block(file, function.body, flow, function))
        finally:
            self.stack.pop()

    def endpoint_inputs(self, endpoint, function):
        result = {}
        args = [*function.args.posonlyargs, *function.args.args]
        defaults = (
            dict(
                zip(
                    [a.arg for a in args[-len(function.args.defaults) :]],
                    function.args.defaults,
                )
            )
            if function.args.defaults
            else {}
        )
        defaults.update(
            {
                arg.arg: value
                for arg, value in zip(
                    function.args.kwonlyargs, function.args.kw_defaults, strict=True
                )
                if value is not None
            }
        )
        for arg in [*args, *function.args.kwonlyargs]:
            if arg.arg in {"self", "cls", "request"}:
                continue
            declarations = [
                n for n in [arg.annotation, defaults.get(arg.arg)] if n is not None
            ]
            dependency = any(
                isinstance(n, ast.Call)
                and self.q(endpoint.file, n.func)
                in {"fastapi.Depends", "fastapi.Security"}
                for declaration in declarations
                for n in ast.walk(
                    (
                        self.p.definitions.get((endpoint.file, declaration.id))
                        or declaration
                    )
                    if isinstance(declaration, ast.Name)
                    else declaration
                )
            )
            result[arg.arg] = (
                Fact(principal=True)
                if dependency
                else self.source(endpoint.file, arg, arg.arg)
            )
            if arg.annotation is not None and any(
                self.q(endpoint.file, n)
                in {"sqlmodel.Session", "sqlalchemy.orm.Session", "sqlite3.Connection"}
                for n in ast.walk(arg.annotation)
                if isinstance(n, (ast.Name, ast.Attribute))
            ):
                result[arg.arg] = Fact(database=True)
        return result

    def global_auth(self):
        for (file, name), node in self.globals.items():
            if name == "SECRET_KEY" and file.endswith("settings.py"):
                value = self.static(file, node)
                if isinstance(value, str) and value:
                    self.finding(
                        "auth.django-hardcoded-signing-key",
                        2,
                        "Django signing key embedded in source",
                        file,
                        node,
                        "Django SECRET_KEY resolves to a non-empty literal in the uploaded source. The secret value is omitted from finding metadata.",
                        "If used in deployment, disclosure can undermine signed sessions or other signed values. Environment overrides and key rotation require review.",
                        severity="medium",
                        confidence="high",
                    )
            if name == "PASSWORD_HASHERS":
                value = self.static(file, node)
                if (
                    isinstance(value, (list, tuple))
                    and value
                    and isinstance(value[0], str)
                    and value[0]
                    in {
                        "django.contrib.auth.hashers.MD5PasswordHasher",
                        "django.contrib.auth.hashers.UnsaltedMD5PasswordHasher",
                        "django.contrib.auth.hashers.SHA1PasswordHasher",
                        "django.contrib.auth.hashers.UnsaltedSHA1PasswordHasher",
                    }
                ):
                    self.finding(
                        "auth.weak-django-password-hasher",
                        2,
                        "Weak preferred Django password hasher",
                        file,
                        node,
                        "The first configured Django password hasher is an MD5/SHA-1 variant, so newly stored passwords may use a fast legacy hash.",
                        "If this setting is deployed rather than confined to disposable tests, password guessing resistance may be weakened.",
                        confidence="high",
                    )

    def analyze(self):
        self.global_auth()
        global_ids = set(self.current_ids)
        for endpoint in self.endpoints:
            self.endpoint = endpoint
            self.current_ids = set(
                global_ids if endpoint.framework.startswith("Django") else ()
            )
            self.observed = set()
            self.lookups = {}
            self.lookup_seq = 0
            start = self.functions.get((endpoint.file, endpoint.line))
            linked = {(endpoint.file, endpoint.line)}
            for evidence in endpoint.evidence:
                if (
                    evidence.kind
                    in {"reference", "dependency", "request_hook", "review"}
                    and (evidence.file, evidence.line) in self.functions
                ):
                    linked.add((evidence.file, evidence.line))
            for file, line in sorted(linked):
                function = self.functions.get((file, line))
                if function is None:
                    continue
                if function is not start:
                    self.guard_keys.add((file, line))
                inputs = (
                    self.endpoint_inputs(endpoint, function)
                    if function is start
                    else {}
                )
                declared_role = endpoint.status == "auth_signals" and any(
                    e.kind == "role" for e in endpoint.evidence
                )
                self.run(file, function, Flow(env=inputs, role=declared_role))
            for lookup in self.lookups.values():
                if lookup.used or not lookup.guarded and not lookup.hook:
                    self.finding(
                        "access.unscoped-object-lookup",
                        3,
                        "Caller-controlled record lookup without resolved ownership scope",
                        lookup.file,
                        lookup.node,
                        "A caller-controlled identifier reaches a supported database lookup. No matching owner filter or dominating object-owner rejection was resolved before use.",
                        "If this record is private, another user's data or operation could be reachable. Public resources may intentionally allow this access.",
                        [*lookup.sources, *lookup.chain],
                        severity="high"
                        if endpoint.method in {"DELETE", "PUT", "PATCH", "POST"}
                        else "medium",
                    )
            endpoint.finding_ids = sorted(self.current_ids)[:100]
            if len(self.current_ids) > 100:
                self.notices.append(
                    "An endpoint exceeded 100 associated code findings. Remaining unique findings are available under additional project code findings."
                )
            endpoint.code_checks = []
            for level in (2, 3, 4):
                found = any(
                    self.findings[i].level == level for i in endpoint.finding_ids
                )
                endpoint.code_checks.append(
                    CodeCheck(
                        level=level,
                        outcome="findings" if found else "manual_review",
                        detail="Potential code weaknesses were found by the supported static rules. Inspect each input and operation location."
                        if found
                        else "No supported unsafe authentication pattern was found in the traced source. External/custom validators and token validity remain unverified."
                        if level == 2
                        else "No supported request-to-dangerous-operation pattern was found in the traced code. Custom libraries, validation and indirect flows need review."
                        if level == 4
                        else "No supported ownership/privilege weakness was resolved. Observed filters, hooks and roles require review; querysets, custom policies and database enforcement may be outside coverage.",
                    )
                )
        self.notices.append(
            "Levels 2–4 code rules follow supported local helpers to depth 6, straight-line assignments, request values, JWT/password operations, supported ORM lookups, dangerous operations and simple dominating deny guards. Loops, custom policies, dynamic queries, external validators and general path-sensitive control flow are incomplete. Static analysis does not execute or prove a bypass."
        )
        return list(self.findings.values())
