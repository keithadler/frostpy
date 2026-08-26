"""Does untrusted input actually reach a dangerous sink?

Capability detection answers "can this code `exec`?". Taint answers the
question that decides whether it is a bug: "does a value from the request,
the command line or the environment *flow into* that `exec`?". That is the
difference between a capability and a vulnerability.

The analysis is deliberately bounded and conservative, because a false
positive costs more than a miss. Taint flows through assignment, f-strings,
concatenation, `.format()`, `%`, and taint-preserving calls (`str`, `.strip()`,
`json.loads`); it does not survive anything the analysis cannot see through,
and a call to an unknown function ends the chain rather than guessing.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass

from .extract import _dotted


@dataclass(frozen=True)
class Flow:
    """One untrusted value reaching one dangerous sink."""

    source: str
    sink: str
    file: str
    line: int
    column: int
    expression: str


#: `module.attr` reads that are untrusted input.
SOURCE_ATTRS: dict[tuple[str, str], str] = {
    ("sys", "argv"): "sys.argv",
    ("os", "environ"): "os.environ",
    ("os", "environb"): "os.environ",
}

#: Bare calls whose result is untrusted.
SOURCE_CALLS: dict[str, str] = {
    "input": "input()",
    "raw_input": "input()",
}

#: `x.method(...)` that reads untrusted bytes off a socket or stream.
SOURCE_METHODS: dict[str, str] = {
    "recv": "socket data",
    "recvfrom": "socket data",
}

#: Web request objects: any attribute read off one of these names is untrusted.
#: Flask/Django/FastAPI all funnel user input through an object called
#: `request`, so a read of `request.<anything>` is attacker-controlled.
REQUEST_NAMES: frozenset[str] = frozenset({"request", "req"})
REQUEST_ATTRS: frozenset[str] = frozenset(
    {
        "args",
        "form",
        "values",
        "json",
        "data",
        "files",
        "cookies",
        "headers",
        "query_params",
        "path_params",
        "GET",
        "POST",
        "body",
        "content",
        "text",
        "get_json",
        "stream",
        "url",
        "full_path",
        "query_string",
    }
)

#: Calls that preserve taint on their arguments. The decoders matter as much
#: as the string methods: a payload is usually base64 on the wire, and
#: decoding it does not make it trustworthy.
PRESERVING_CALLS: frozenset[str] = frozenset(
    {
        "str",
        "bytes",
        "repr",
        "format",
        "join",
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "replace",
        "split",
        "rsplit",
        "splitlines",
        "decode",
        "encode",
        "loads",
        "unquote",
        "unquote_plus",
        "get",
        "pop",
        "read",
        "readline",
        "readlines",
        "title",
        "capitalize",
        "strip_tags",
        "first",
        "json",
        "text",
        "b64decode",
        "b32decode",
        "b16decode",
        "a85decode",
        "b85decode",
        "unhexlify",
        "decompress",
        "decodebytes",
    }
)

#: Fetching from the network returns somebody else's bytes. Treating a response
#: body as untrusted is what catches download-and-execute, which is how several
#: PyPI typosquats staged their payload.
FETCH: dict[str, frozenset[str]] = {
    "requests": frozenset({"get", "post", "put", "patch", "request", "head"}),
    "httpx": frozenset({"get", "post", "put", "patch", "request", "stream"}),
    "urllib.request": frozenset({"urlopen"}),
}

#: Sinks: capability -> label. Reached by a bare name or a dotted call.
SINK_BUILTINS: dict[str, str] = {"eval": "eval", "exec": "exec", "compile": "compile"}

SINK_ATTRS: dict[tuple[str, str], str] = {
    ("os", "system"): "os.system",
    ("os", "popen"): "os.popen",
    ("os", "execv"): "os.execv",
    ("os", "execve"): "os.execve",
    ("pickle", "loads"): "pickle.loads",
    ("pickle", "load"): "pickle.load",
    ("dill", "loads"): "pickle.loads",
    ("cPickle", "loads"): "pickle.loads",
    ("marshal", "loads"): "marshal.loads",
    ("yaml", "load"): "yaml.load",
    ("yaml", "unsafe_load"): "yaml.load",
    ("importlib", "import_module"): "importlib.import_module",
}

#: subprocess functions: a sink only when the command is a string with shell=True,
#: or when the tainted value is the whole command. Handled specially below.
SUBPROCESS_FUNCS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
)

#: Web-framework sinks reached by a bare name (usually a from-import).
#: `mark_safe(user_input)` turns attacker text into trusted HTML: XSS.
#: `render_template_string(user_input)` is Jinja SSTI, which is RCE.
FRAMEWORK_SINKS: dict[str, str] = {
    "mark_safe": "django.mark_safe (XSS)",
    "format_html": "django.format_html (XSS)",
    "render_template_string": "flask.render_template_string (SSTI)",
    "Template": "jinja2.Template (SSTI)",
    "from_string": "jinja2.from_string (SSTI)",
    "send_file": "flask.send_file (path traversal)",
    "send_from_directory": "flask.send_from_directory (path traversal)",
}

#: Cursor methods that execute SQL. A tainted *query string* is injection;
#: a tainted parameter passed separately is the safe, parameterised form.
SQL_METHODS: frozenset[str] = frozenset({"execute", "executemany", "executescript", "raw"})

#: Path fragments that name a credential store. Reading one of these and
#: sending it is exfiltration whatever the file turns out to contain.
SECRET_PATHS: tuple[str, ...] = (
    "/.aws/",
    "/.ssh/",
    "id_rsa",
    "credentials",
    "/.netrc",
    ".docker/config",
    "kube/config",
    "/etc/passwd",
    "/etc/shadow",
    ".env",
)

#: Calls that send data off the machine. Used for exfiltration, which flows the
#: other way from injection: not untrusted input reaching code, but secrets
#: reaching the network.
EGRESS: dict[str, frozenset[str]] = {
    "requests": frozenset({"post", "put", "patch", "get", "request"}),
    "httpx": frozenset({"post", "put", "patch", "get", "request", "stream"}),
    "urllib.request": frozenset({"urlopen", "urlretrieve"}),
}
#: Socket and session methods that send. Matched on the method name, since the
#: receiver is usually a local socket or client object.
EGRESS_METHODS: frozenset[str] = frozenset({"send", "sendall", "sendto", "post", "put"})

#: Methods that hand the whole of a secret collection onward: os.environ.copy(),
#: .items(), str(...).encode(), json.dumps(...) and so on.
BULK_PRESERVING: frozenset[str] = frozenset(
    {"copy", "items", "keys", "values", "read", "dumps", "encode", "decode", "join"}
)

#: Async process spawners. `create_subprocess_shell` runs through a shell, so a
#: tainted command is injection with no keyword to check.
ASYNC_PROCESS_MODULES: frozenset[str] = frozenset({"asyncio", "anyio", "trio"})
ASYNC_PROCESS_FUNCS: frozenset[str] = frozenset(
    {"create_subprocess_shell", "create_subprocess_exec", "run_process", "open_process"}
)


class TaintAnalyzer(ast.NodeVisitor):
    """Track tainted names within a function scope and report sinks they reach."""

    def __init__(
        self,
        file: str,
        source: str,
        modules: dict[str, str],
        from_imports: dict[str, tuple[str, str]],
        sink_params: dict[str, dict[int, str]] | None = None,
        tainted_returns: dict[str, str] | None = None,
        self_sinks: dict[str, dict[int, str]] | None = None,
        self_returns: dict[str, str] | None = None,
        self_attrs: dict[str, str] | None = None,
        imported_sinks: dict[str, dict[int, str]] | None = None,
        imported_returns: dict[str, str] | None = None,
    ):
        self.file = file
        self.source = source
        self.modules = modules
        self.from_imports = from_imports
        self.flows: list[Flow] = []
        self.tainted: dict[str, str] = {}  # name -> source label
        self.bulk: dict[str, str] = {}  # name -> whole-secret label (for exfiltration)
        # One-hop interprocedural: which local helpers carry taint to a sink,
        # and which return an untrusted value.
        self.sink_params = sink_params or {}
        self.tainted_returns = tainted_returns or {}
        # The same three things for sibling methods of the enclosing class,
        # plus instance attributes that carry taint between methods.
        self.self_sinks = self_sinks or {}
        self.self_returns = self_returns or {}
        self.self_attrs = self_attrs or {}
        # Helpers imported from elsewhere in the same project, summarised by a
        # first pass over every file. `from .util import run` then `run(x)`.
        self.imported_sinks = imported_sinks or {}
        self.imported_returns = imported_returns or {}

    # -- helpers ---------------------------------------------------------
    def _expr(self, node: ast.AST) -> str:
        text = ast.get_source_segment(self.source, node) or type(node).__name__
        return " ".join(str(text).split())[:100]

    def _module(self, name: str) -> str | None:
        return self.modules.get(name)

    def _report(self, source: str, sink: str, node: ast.AST) -> None:
        self.flows.append(
            Flow(
                source=source,
                sink=sink,
                file=self.file,
                line=getattr(node, "lineno", 0),
                column=getattr(node, "col_offset", 0),
                expression=self._expr(node),
            )
        )

    # -- is this expression a bulk secret? ---------------------------------
    # Exfiltration is the other direction from injection, and it needs a
    # sharper rule to stay usable. Sending one named variable to a service is
    # ordinary: `headers={"Authorization": os.environ["TOKEN"]}` is how every
    # API client works. Sending the *whole* environment is not something a
    # legitimate library does, and it is what the real supply-chain attacks
    # did. So only bulk secrets count: os.environ itself, never one key of it.
    def bulk_secret(self, node: ast.AST | None) -> str | None:
        if node is None:
            return None
        # Python's AST has no parenthesised-expression node, so nothing to strip.
        if isinstance(node, ast.Name):
            return self.bulk.get(node.id)
        if isinstance(node, ast.Attribute):
            dotted = _dotted(node)
            if dotted:
                head, _, attr = dotted.rpartition(".")
                root = head.split(".")[0] if head else ""
                if attr in ("environ", "environb") and self._module(root) == "os":
                    return "the whole environment"
        if isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Name):
                if func.id == "open":
                    return self._secret_path(node.args[0] if node.args else None)
                if func.id in {"dict", "list", "tuple", "str", "repr", "bytes"}:
                    for arg in node.args:
                        if found := self.bulk_secret(arg):
                            return found
            if isinstance(func, ast.Attribute):
                if func.attr in BULK_PRESERVING:
                    if found := self.bulk_secret(func.value):
                        return found
                    for arg in node.args:
                        if found := self.bulk_secret(arg):
                            return found
        if isinstance(node, ast.JoinedStr):
            for value in node.values:
                if isinstance(value, ast.FormattedValue) and (found := self.bulk_secret(value.value)):
                    return found
        if isinstance(node, (ast.Dict,)):
            for value in node.values:
                if found := self.bulk_secret(value):
                    return found
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for element in node.elts:
                if found := self.bulk_secret(element):
                    return found
        if isinstance(node, ast.BinOp):
            return self.bulk_secret(node.left) or self.bulk_secret(node.right)
        return None

    def _fetch_label(self, func: ast.Attribute, attr: str) -> str | None:
        """ "server response" if `func` is a network fetch, else None."""
        dotted = _dotted(func)
        if not dotted:
            return None
        head, _, _ = dotted.rpartition(".")
        root = head.split(".")[0] if head else ""
        module = self._module(root)
        if not module:
            return None
        rest = head.partition(".")[2]
        full = f"{module}.{rest}" if rest else module
        return "server response" if attr in FETCH.get(full, frozenset()) else None

    @staticmethod
    def _secret_path(node: ast.AST | None) -> str | None:
        """A literal path that names a credential store."""
        if node is None:
            return None
        text = ""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                text += sub.value + " "
        lowered = text.lower()
        for marker in SECRET_PATHS:
            if marker in lowered:
                return f"a credential file ({marker})"
        return None

    # -- is this expression tainted? --------------------------------------
    def taint_of(self, node: ast.AST | None) -> str | None:
        """The untrusted source this expression carries, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, ast.Attribute):
            # self.cmd, where some method of this class assigned it untrusted input
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                if label := self.self_attrs.get(node.attr):
                    return label
            dotted = _dotted(node)
            if dotted:
                head, _, attr = dotted.rpartition(".")
                root = head.split(".")[0] if head else ""
                module = self._module(root)
                if module and (module, attr) in SOURCE_ATTRS:
                    return SOURCE_ATTRS[(module, attr)]
                # request.args / request.json / self.request.form
                if attr in REQUEST_ATTRS and head.split(".")[-1] in REQUEST_NAMES:
                    return f"request.{attr}"
                if head.split(".")[-1] in REQUEST_NAMES:
                    return f"request.{attr}"
            return self.taint_of(node.value)
        if isinstance(node, ast.Subscript):
            return self.taint_of(node.value)
        if isinstance(node, ast.BinOp):
            # concatenation and % formatting
            return self.taint_of(node.left) or self.taint_of(node.right)
        if isinstance(node, ast.JoinedStr):  # f-string
            for value in node.values:
                if isinstance(value, ast.FormattedValue):
                    if t := self.taint_of(value.value):
                        return t
            return None
        if isinstance(node, ast.IfExp):
            return self.taint_of(node.body) or self.taint_of(node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            for element in node.elts:
                if t := self.taint_of(element):
                    return t
            return None
        if isinstance(node, ast.Dict):
            # A dict holding a tainted value is tainted: taking it back out
            # with d["k"] is a Subscript, which already reads through.
            for value in node.values:
                if value is not None and (t := self.taint_of(value)):
                    return t
            return None
        if isinstance(node, ast.NamedExpr):  # walrus: (c := tainted)
            return self.taint_of(node.value)
        if isinstance(node, ast.Starred):
            return self.taint_of(node.value)
        if isinstance(node, ast.Await):
            return self.taint_of(node.value)
        if isinstance(node, ast.Call):
            return self._taint_of_call(node)
        return None

    def _taint_of_call(self, node: ast.Call) -> str | None:
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in SOURCE_CALLS and func.id not in self.tainted:
                return SOURCE_CALLS[func.id]
            # A local helper that returns untrusted input taints its caller.
            if func.id in self.tainted_returns:
                return self.tainted_returns[func.id]
            if func.id in self.imported_returns:
                return self.imported_returns[func.id]
            # open(tainted_path) yields a handle whose contents are untrusted:
            # the attacker chose the file, so what comes out of it is theirs.
            if func.id == "open":
                for arg in node.args:
                    if t := self.taint_of(arg):
                        return t
            if func.id in PRESERVING_CALLS:
                for arg in node.args:
                    if t := self.taint_of(arg):
                        return t
            return None
        if isinstance(func, ast.Attribute):
            attr = func.attr
            # self.read_input() where that method returns untrusted input
            if isinstance(func.value, ast.Name) and func.value.id == "self":
                if label := self.self_returns.get(attr):
                    return label
            if attr in SOURCE_METHODS:
                return SOURCE_METHODS[attr]
            # requests.get(...) / urlopen(...): the response is somebody else's.
            if label := self._fetch_label(func, attr):
                return label
            # os.environ.get("X") / request.args.get("q") / json.loads(tainted)
            if attr in PRESERVING_CALLS:
                if t := self.taint_of(func.value):
                    return t
                for arg in node.args:
                    if t := self.taint_of(arg):
                        return t
            return None
        return None

    # -- propagation ------------------------------------------------------
    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        source = self.taint_of(node.value)
        secret = self.bulk_secret(node.value)
        for target in node.targets:
            for sub in ast.walk(target):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    if source:
                        self.tainted[sub.id] = source
                    else:
                        self.tainted.pop(sub.id, None)
                    if secret:
                        self.bulk[sub.id] = secret
                    else:
                        self.bulk.pop(sub.id, None)

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        """`if (c := sys.argv[1]):` binds c, and it is tainted."""
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            if source := self.taint_of(node.value):
                self.tainted[node.target.id] = source
            if secret := self.bulk_secret(node.value):
                self.bulk[node.target.id] = secret

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            source = self.taint_of(node.value)
            if source:
                self.tainted[node.target.id] = source

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name) and (source := self.taint_of(node.value)):
            self.tainted[node.target.id] = source

    # -- branches merge, they do not overwrite ----------------------------
    # Straight-line reassignment clears taint, which is deliberate: `c = x;
    # c = "safe"` really is safe. But branches are not straight line. In
    # `try: c = argv[1] except: c = "ls"`, c is tainted on one path, so it is
    # tainted afterwards. Each branch runs from the entry state and the
    # results are unioned - a variable cleared on one path but tainted on
    # another stays tainted, which is what "may be tainted" means.
    def _branch(
        self, entry_tainted: dict[str, str], entry_bulk: dict[str, str], body: list[ast.stmt]
    ) -> tuple[dict[str, str], dict[str, str]]:
        self.tainted = dict(entry_tainted)
        self.bulk = dict(entry_bulk)
        for statement in body:
            self.visit(statement)
        return self.tainted, self.bulk

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        entry = (dict(self.tainted), dict(self.bulk))
        taken = self._branch(*entry, node.body)
        other = self._branch(*entry, node.orelse)
        self.tainted = {**other[0], **taken[0]}
        self.bulk = {**other[1], **taken[1]}

    def visit_Try(self, node: ast.Try) -> None:
        entry = (dict(self.tainted), dict(self.bulk))
        states = [self._branch(*entry, node.body)]
        for handler in node.handlers:
            self.visit_ExceptHandler_body(handler, entry)
            states.append((dict(self.tainted), dict(self.bulk)))
        if node.orelse:
            states.append(self._branch(*states[0], node.orelse))
        merged_tainted: dict[str, str] = {}
        merged_bulk: dict[str, str] = {}
        for tainted, bulk in states:
            merged_tainted.update(tainted)
            merged_bulk.update(bulk)
        self.tainted, self.bulk = merged_tainted, merged_bulk
        for statement in node.finalbody:
            self.visit(statement)

    # Python 3.11 `except*`
    visit_TryStar = visit_Try  # type: ignore[assignment]

    def visit_ExceptHandler_body(
        self, handler: ast.ExceptHandler, entry: tuple[dict[str, str], dict[str, str]]
    ) -> None:
        self._branch(*entry, handler.body)

    def visit_For(self, node: ast.For) -> None:
        # `for arg in sys.argv[1:]` taints the loop variable
        if source := self.taint_of(node.iter):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    self.tainted[sub.id] = source
        self.generic_visit(node)

    # -- sinks ------------------------------------------------------------
    def _check_egress(self, node: ast.Call) -> bool:
        """Is a bulk secret being sent off the machine? Returns True if reported."""
        func = node.func
        target: str | None = None
        if isinstance(func, ast.Attribute):
            dotted = _dotted(func)
            if dotted:
                head, _, attr = dotted.rpartition(".")
                root = head.split(".")[0] if head else ""
                module = self._module(root)
                rest = head.partition(".")[2]
                full = f"{module}.{rest}" if module and rest else module
                if full and attr in EGRESS.get(full, frozenset()):
                    target = f"{full}.{attr}"
                elif attr in EGRESS_METHODS:
                    target = attr
        elif isinstance(func, ast.Name) and func.id in self.from_imports:
            module, attr = self.from_imports[func.id]
            if attr in EGRESS.get(module, frozenset()):
                target = f"{module}.{attr}"
        if target is None:
            return False
        for argument in [*node.args, *[kw.value for kw in node.keywords]]:
            if secret := self.bulk_secret(argument):
                self._report(secret, f"{target} (exfiltration)", node)
                return True
        return False

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        if self._check_egress(node):
            return
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            if name in SINK_BUILTINS:
                if source := self.taint_of(node.args[0] if node.args else None):
                    self._report(source, SINK_BUILTINS[name], node)
            elif name in FRAMEWORK_SINKS and name in self.from_imports:
                if source := self.taint_of(node.args[0] if node.args else None):
                    self._report(source, FRAMEWORK_SINKS[name], node)
            elif name in self.imported_sinks:
                for index, argument in enumerate(node.args):
                    sink = self.imported_sinks[name].get(index)
                    if sink and (source := self.taint_of(argument)):
                        self._report(source, f"{sink} (via {name}())", node)
            elif name in self.sink_params:
                # run(tainted) where run() passes its parameter to a sink.
                for index, arg in enumerate(node.args):
                    sink = self.sink_params[name].get(index)
                    if sink and (source := self.taint_of(arg)):
                        self._report(source, f"{sink} (via {name}())", node)
            elif name in self.from_imports:
                module, attr = self.from_imports[name]
                self._check_dotted_sink(module, attr, node)
        elif isinstance(func, ast.Attribute):
            attr = func.attr
            # self.run(tainted) where run() passes that parameter to a sink.
            # Call argument i is parameter i+1, because parameter 0 is self.
            if isinstance(func.value, ast.Name) and func.value.id == "self" and attr in self.self_sinks:
                for index, argument in enumerate(node.args):
                    sink = self.self_sinks[attr].get(index + 1)
                    if sink and (source := self.taint_of(argument)):
                        self._report(source, f"{sink} (via self.{attr}())", node)
                return
            # cursor.execute(f"... {tainted} ..."): SQL injection. Only the query
            # itself counts; a tainted value in the params tuple is the safe,
            # parameterised form and must never be reported.
            if attr in SQL_METHODS and node.args and (source := self.taint_of(node.args[0])):
                self._report(source, f"sql {attr} (injection)", node)
                return
            dotted = _dotted(func)
            if not dotted:
                return
            head, _, attr = dotted.rpartition(".")
            root = head.split(".")[0] if head else ""
            module = self._module(root)
            if module:
                self._check_dotted_sink(module, attr, node)

    def _check_dotted_sink(self, module: str, attr: str, node: ast.Call) -> None:
        key = (module, attr)
        if key in SINK_ATTRS:
            if source := self.taint_of(node.args[0] if node.args else None):
                self._report(source, SINK_ATTRS[key], node)
            return
        if module == "subprocess" and attr in SUBPROCESS_FUNCS:
            self._check_subprocess(attr, node)
            return
        # asyncio.create_subprocess_shell(tainted) is command injection by
        # construction: the name says shell, so there is no shell= to check.
        if module in ASYNC_PROCESS_MODULES and attr in ASYNC_PROCESS_FUNCS:
            if source := self.taint_of(node.args[0] if node.args else None):
                shell = attr.endswith("_shell") or self._has_shell_true(node)
                label = f"{module}.{attr}" + (" (injection)" if shell else "")
                self._report(source, label, node)

    @staticmethod
    def _has_shell_true(node: ast.Call) -> bool:
        return any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )

    def _check_subprocess(self, attr: str, node: ast.Call) -> None:
        """A tainted command is a sink; with shell=True it is command injection."""
        shell = any(
            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
            for kw in node.keywords
        )
        if not node.args:
            return
        source = self.taint_of(node.args[0])
        if not source:
            return
        # A tainted element inside a list argv is still worth reporting, but a
        # shell string is the dangerous one; label them differently.
        label = f"subprocess.{attr}(shell=True)" if shell else f"subprocess.{attr}"
        self._report(source, label, node)


def _functions(tree: ast.AST) -> dict[str, ast.AST]:
    """Top-level and nested function definitions by name."""
    out: dict[str, ast.AST] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out.setdefault(node.name, node)
    return out


#: Every name that could possibly be a sink. Used only as a cheap filter: a
#: function that never mentions one cannot carry a parameter to a sink, so it
#: does not need the (much more expensive) probe below. This is what keeps the
#: interprocedural pass from costing a probe per parameter of every function in
#: the file.
_SINK_NAMES: frozenset[str] = (
    frozenset(SINK_BUILTINS)
    | {attr for _, attr in SINK_ATTRS}
    | SUBPROCESS_FUNCS
    | frozenset(FRAMEWORK_SINKS)
    | SQL_METHODS
    | ASYNC_PROCESS_FUNCS
    | EGRESS_METHODS
    | {method for methods in EGRESS.values() for method in methods}
)


def _mentions_a_sink(fn: ast.AST) -> bool:
    for node in ast.walk(fn):
        if isinstance(node, ast.Name) and node.id in _SINK_NAMES:
            return True
        if isinstance(node, ast.Attribute) and node.attr in _SINK_NAMES:
            return True
    return False


def _sink_params(
    fn: ast.AST, file: str, source: str, modules: dict[str, str], from_imports: dict[str, tuple[str, str]]
) -> dict[int, str]:
    """Which parameters of this function reach a sink, and which sink.

    Computed by pretending each parameter is tainted in turn and asking the
    ordinary analysis what happens. That reuses every sink rule rather than
    duplicating them, so a helper can never drift from a direct call.
    """
    args = getattr(fn, "args", None)
    if args is None or not _mentions_a_sink(fn):
        return {}
    names = [a.arg for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]]
    result: dict[int, str] = {}
    for index, name in enumerate(names):
        probe = TaintAnalyzer(file, source, modules, from_imports)
        probe.tainted[name] = "\0probe"
        for child in fn.body:  # type: ignore[attr-defined]
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            probe.visit(child)
        for flow in probe.flows:
            if flow.source == "\0probe":
                result[index] = flow.sink
                break
    return result


def _method_owner(tree: ast.AST) -> dict[ast.AST, ast.ClassDef]:
    """Method node -> the class that defines it."""
    out: dict[ast.AST, ast.ClassDef] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    out[item] = node
    return out


def _tainted_attributes(
    cls: ast.ClassDef,
    file: str,
    source: str,
    modules: dict[str, str],
    from_imports: dict[str, tuple[str, str]],
) -> dict[str, str]:
    """Instance attributes ever assigned an untrusted value, anywhere in the class.

    `self.cmd = sys.argv[1]` in `__init__` and `os.system(self.cmd)` in another
    method is one of the commonest shapes in real Python, and analysing methods
    in isolation misses all of it. This is a may-analysis across the whole
    class: assigned tainted anywhere means treated as tainted everywhere, which
    is the right default when the question is whether an attacker reaches a
    sink.
    """
    found: dict[str, str] = {}
    for method in cls.body:
        if not isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        probe = TaintAnalyzer(file, source, modules, from_imports)
        for statement in method.body:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            probe.visit(statement)
        for node in ast.walk(method):
            if not isinstance(node, ast.Assign):
                continue
            label = probe.taint_of(node.value)
            if not label:
                continue
            for target in node.targets:
                if (
                    isinstance(target, ast.Attribute)
                    and isinstance(target.value, ast.Name)
                    and target.value.id == "self"
                ):
                    found.setdefault(target.attr, label)
    return found


def _returns_taint(
    fn: ast.AST, file: str, source: str, modules: dict[str, str], from_imports: dict[str, tuple[str, str]]
) -> str | None:
    """Does this function return an untrusted value with no argument needed?"""
    if not any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(fn)):
        return None
    probe = TaintAnalyzer(file, source, modules, from_imports)
    for child in fn.body:  # type: ignore[attr-defined]
        if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        probe.visit(child)
    for node in ast.walk(fn):
        if isinstance(node, ast.Return) and node.value is not None:
            if source_label := probe.taint_of(node.value):
                return source_label
    return None


def taint(
    file: str,
    source: str,
    imported_sinks: dict[str, dict[int, str]] | None = None,
    imported_returns: dict[str, str] | None = None,
) -> list[Flow]:
    """Untrusted-input-to-sink flows in one file.

    `imported_sinks` and `imported_returns` carry summaries of helpers defined
    in other files of the same project, resolved by `frostpy.project`. Without
    them the analysis is per-file, which is the default for a single path.
    """
    tree = ast.parse(source, filename=file)
    # reuse the extractor's import resolution
    from .extract import Extractor

    ex = Extractor(file, source)
    ex.visit(tree)
    functions = _functions(tree)
    sink_params = {
        name: params
        for name, fn in functions.items()
        if (params := _sink_params(fn, file, source, ex.modules, ex.from_imports))
    }
    tainted_returns = {
        name: label
        for name, fn in functions.items()
        if (label := _returns_taint(fn, file, source, ex.modules, ex.from_imports))
    }
    # Per class: which sibling methods sink a parameter, which return untrusted
    # input, and which instance attributes carry taint between methods.
    owner = _method_owner(tree)
    class_info: dict[int, tuple[dict[str, dict[int, str]], dict[str, str], dict[str, str]]] = {}
    for cls in {id(c): c for c in owner.values()}.values():
        methods = [m for m in cls.body if isinstance(m, (ast.FunctionDef, ast.AsyncFunctionDef))]
        sinks = {
            m.name: params
            for m in methods
            if (params := _sink_params(m, file, source, ex.modules, ex.from_imports))
        }
        returns = {
            m.name: label
            for m in methods
            if (label := _returns_taint(m, file, source, ex.modules, ex.from_imports))
        }
        attrs = _tainted_attributes(cls, file, source, ex.modules, ex.from_imports)
        class_info[id(cls)] = (sinks, returns, attrs)

    flows: list[Flow] = []
    # Analyze each function separately (a fresh taint set), plus module level.
    scopes: list[ast.AST] = [tree]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append(node)
    for scope in scopes:
        cls = owner.get(scope)
        self_sinks, self_returns, self_attrs = class_info.get(id(cls), ({}, {}, {})) if cls else ({}, {}, {})
        analyzer = TaintAnalyzer(
            file,
            source,
            ex.modules,
            ex.from_imports,
            sink_params,
            tainted_returns,
            self_sinks,
            self_returns,
            self_attrs,
            imported_sinks,
            imported_returns,
        )
        for child in scope.body if hasattr(scope, "body") else []:  # type: ignore[attr-defined]
            # do not descend into nested functions here; they get their own scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            analyzer.visit(child)
        flows.extend(analyzer.flows)
    # stable order, no duplicates
    seen: set[tuple] = set()
    unique: list[Flow] = []
    for f in sorted(flows, key=lambda f: (f.line, f.column, f.sink)):
        key = (f.line, f.column, f.sink, f.source)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
