"""Level-4 sink semantics used by the bounded static interpreter."""

import ast
from dataclasses import replace

from app.source_analysis import keyword


def inspect_call(a, file, call, flow, function, base, args, kwargs):
    Fact = type(base)
    name = a.q(file, call.func)
    attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    empty = Fact()
    first = (
        args[0]
        if args
        else kwargs.get("sql", kwargs.get("statement", kwargs.get("query", empty)))
    )
    evidence = lambda fact: [*fact.sources, *flow.chain]

    def report(rule, title, fact, summary, impact, confidence="medium"):
        if fact.sources:
            a.observed.add(4)
            a.finding(
                rule,
                4,
                title,
                file,
                call,
                summary,
                impact,
                evidence(fact),
                confidence=confidence,
            )

    if name in {
        "sqlite3.connect",
        "psycopg.connect",
        "psycopg2.connect",
        "mysql.connector.connect",
        "sqlalchemy.create_engine",
        "sqlmodel.create_engine",
    }:
        return Fact(database=True)
    if (
        name == "django.db.connection.cursor"
        or attr in {"cursor", "connect", "begin"}
        and base.database
    ):
        return Fact(database=True)
    if attr in {"execute", "executemany", "executescript", "raw", "extra"} and (
        base.database
        or base.query
        or isinstance(call.func, ast.Attribute)
        and isinstance(call.func.value, ast.Name)
        and call.func.value.id in a.session_parameters(file, function)
    ):
        if attr == "extra":
            first = kwargs.get("where", kwargs.get("select", empty))
        report(
            "code.sql-input",
            "Caller input reaches raw SQL",
            first,
            "Caller-controlled data reaches the SQL statement or raw SQL fragment. Bound query parameters are checked separately and are not themselves flagged.",
            "If the database interprets this data as SQL syntax, an attacker could alter the query.",
        )
        return Fact(database=base.database, query=base.query)
    if name in {"sqlalchemy.text", "sqlmodel.text"}:
        return first

    if name in {"os.system", "os.popen"}:
        report(
            "code.shell-input",
            "Caller input reaches a shell command",
            first,
            "Request data reaches an API that interprets its command string through a shell.",
            "Shell syntax in the input could execute unintended commands.",
            "high",
        )
    if name in {
        "subprocess.run",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
    }:
        first = args[0] if args else kwargs.get("args", empty)
        shell = a.static(file, keyword(call, "shell"), flow=flow)
        if shell is True:
            report(
                "code.shell-input",
                "Caller input reaches a shell command",
                first,
                "Caller-controlled command data is passed to subprocess with shell=True.",
                "Shell interpretation may turn input into commands rather than literal arguments.",
                "high",
            )
        elif (
            call.args
            and isinstance(call.args[0], (ast.List, ast.Tuple))
            and call.args[0].elts
        ):
            executable = a.evaluate(file, call.args[0].elts[0], flow, function)
            report(
                "code.executable-input",
                "Caller selects the program to execute",
                executable,
                "The executable position in an argument vector comes from request data, even though a shell is not enabled.",
                "A caller could select an unintended executable if no effective allowlist applies.",
            )
        return Fact()

    if (
        name in {"eval", "exec", "builtins.eval", "builtins.exec"}
        and (file, name) not in a.named
    ):
        report(
            "code.eval-input",
            "Caller input reaches dynamic code execution",
            first,
            "Untrusted request data reaches eval/exec in the traced flow.",
            "If executed as Python syntax, the input can act with the application's privileges.",
            "high",
        )
    if name in {
        "pickle.load",
        "pickle.loads",
        "dill.load",
        "dill.loads",
        "marshal.load",
        "marshal.loads",
    }:
        report(
            "code.deserialize-input",
            "Untrusted data reaches unsafe deserialization",
            first,
            "Request-controlled data or a request-selected stream reaches a Python object deserializer.",
            "Untrusted marshal data is unsupported and may fail unpredictably; decoding a code object does not execute it by itself."
            if name.startswith("marshal.")
            else "Deserializing hostile object data can execute code or construct unsafe application objects.",
            "high",
        )
    if name == "yaml.load":
        loader = keyword(call, "Loader") or (
            call.args[1] if len(call.args) > 1 else None
        )
        safe = loader is not None and a.q(file, loader) in {
            "yaml.SafeLoader",
            "yaml.CSafeLoader",
        }
        unsafe = loader is None or a.q(file, loader) in {
            "yaml.Loader",
            "yaml.UnsafeLoader",
            "yaml.CLoader",
            "yaml.CUnsafeLoader",
        }
        if not safe and unsafe:
            report(
                "code.yaml-input",
                "Untrusted YAML uses an unsafe or unspecified loader",
                first,
                "Request data reaches yaml.load with an unsafe loader, or without an explicit safe loader. Behavior depends on the installed PyYAML version.",
                "Unsafe object construction may be possible if this loader accepts Python object tags.",
            )
        return Fact()
    if name in {"json.loads", "json.load", "yaml.safe_load"}:
        return first

    if name in {"pathlib.Path", "pathlib.PurePath", "os.path.join"}:
        fact = (
            a.evaluate(file, call.args[0], flow, function)
            if len(args) == 1
            else a.evaluate(
                file, ast.Tuple(elts=call.args, ctx=ast.Load()), flow, function
            )
        )
        return replace(fact, path=True, confined=False)
    if (
        name in {"werkzeug.security.safe_join", "django.utils._os.safe_join"}
        and args
        and not args[0].sources
    ):
        fact = args[-1] if len(args) > 1 else empty
        return replace(fact, path=True, confined=True)
    if attr in {"resolve", "absolute"} and base.path:
        return replace(base, confined=False)
    file_fact = None
    if name in {"open", "io.open", "flask.send_file", "pathlib.Path.read_text"}:
        file_fact = (
            args[0] if args else kwargs.get("file", kwargs.get("filename_or_fp", empty))
        )
    if base.path and attr in {
        "open",
        "read_text",
        "read_bytes",
        "write_text",
        "write_bytes",
        "unlink",
    }:
        file_fact = base
    if file_fact is not None:
        if not file_fact.confined:
            report(
                "code.file-path-input",
                "Caller controls a filesystem path",
                file_fact,
                "A caller-derived path reaches filesystem access without resolved confinement. Normalization by itself does not prove the path stays inside an allowed directory.",
                "The application may read or change files outside the intended area, depending on validation and OS permissions.",
            )
        return replace(file_fact, path=False, confined=False)

    if name in {
        "httpx.Client",
        "httpx.AsyncClient",
        "httpx2.Client",
        "httpx2.AsyncClient",
        "requests.Session",
    }:
        return Fact(http=True)
    http_call = (
        name.startswith(("requests.", "httpx.", "httpx2."))
        and attr in {"get", "post", "put", "patch", "delete", "head", "request"}
        or base.http
        and attr in {"get", "post", "put", "patch", "delete", "head", "request"}
        or name == "urllib.request.urlopen"
    )
    if http_call:
        url = (
            (args[1] if attr == "request" and len(args) > 1 else args[0])
            if args
            else kwargs.get("url", empty)
        )
        report(
            "code.outbound-url-input",
            "Caller input selects an outbound request URL",
            url,
            "A request-derived value reaches an outbound HTTP URL. No effective destination allowlist is established by this rule.",
            "The server could be directed to unintended services if redirects, DNS resolution and network policy do not restrict it.",
        )
        return Fact()
    return None
