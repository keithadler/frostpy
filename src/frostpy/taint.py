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
        "args", "form", "values", "json", "data", "files", "cookies", "headers",
        "query_params", "path_params", "GET", "POST", "body", "content", "text",
        "get_json", "stream", "url", "full_path", "query_string",
    }
)

#: Calls that preserve taint on their arguments.
PRESERVING_CALLS: frozenset[str] = frozenset(
    {"str", "bytes", "repr", "format", "join", "strip", "lstrip", "rstrip",
     "lower", "upper", "replace", "split", "rsplit", "splitlines", "decode",
     "encode", "loads", "unquote", "unquote_plus", "get", "pop", "read",
     "readline", "readlines", "title", "capitalize", "strip_tags", "first"}
)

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
    ):
        self.file = file
        self.source = source
        self.modules = modules
        self.from_imports = from_imports
        self.flows: list[Flow] = []
        self.tainted: dict[str, str] = {}  # name -> source label
        # One-hop interprocedural: which local helpers carry taint to a sink,
        # and which return an untrusted value.
        self.sink_params = sink_params or {}
        self.tainted_returns = tainted_returns or {}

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

    # -- is this expression tainted? --------------------------------------
    def taint_of(self, node: ast.AST | None) -> str | None:
        """The untrusted source this expression carries, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.tainted.get(node.id)
        if isinstance(node, ast.Attribute):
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
            if attr in SOURCE_METHODS:
                return SOURCE_METHODS[attr]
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
        for target in node.targets:
            for sub in ast.walk(target):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    if source:
                        self.tainted[sub.id] = source
                    else:
                        self.tainted.pop(sub.id, None)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            source = self.taint_of(node.value)
            if source:
                self.tainted[node.target.id] = source

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if isinstance(node.target, ast.Name):
            if source := self.taint_of(node.value):
                self.tainted[node.target.id] = source

    def visit_For(self, node: ast.For) -> None:
        # `for arg in sys.argv[1:]` taints the loop variable
        if source := self.taint_of(node.iter):
            for sub in ast.walk(node.target):
                if isinstance(sub, ast.Name):
                    self.tainted[sub.id] = source
        self.generic_visit(node)

    # -- sinks ------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        func = node.func
        if isinstance(func, ast.Name):
            name = func.id
            if name in SINK_BUILTINS:
                if source := self.taint_of(node.args[0] if node.args else None):
                    self._report(source, SINK_BUILTINS[name], node)
            elif name in FRAMEWORK_SINKS and name in self.from_imports:
                if source := self.taint_of(node.args[0] if node.args else None):
                    self._report(source, FRAMEWORK_SINKS[name], node)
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
            # cursor.execute(f"... {tainted} ..."): SQL injection. Only the query
            # itself counts; a tainted value in the params tuple is the safe,
            # parameterised form and must never be reported.
            if attr in SQL_METHODS and node.args:
                if source := self.taint_of(node.args[0]):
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


def _sink_params(
    fn: ast.AST, file: str, source: str, modules: dict[str, str], from_imports: dict[str, tuple[str, str]]
) -> dict[int, str]:
    """Which parameters of this function reach a sink, and which sink.

    Computed by pretending each parameter is tainted in turn and asking the
    ordinary analysis what happens. That reuses every sink rule rather than
    duplicating them, so a helper can never drift from a direct call.
    """
    args = getattr(fn, "args", None)
    if args is None:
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


def _returns_taint(
    fn: ast.AST, file: str, source: str, modules: dict[str, str], from_imports: dict[str, tuple[str, str]]
) -> str | None:
    """Does this function return an untrusted value with no argument needed?"""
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


def taint(file: str, source: str) -> list[Flow]:
    """Untrusted-input-to-sink flows in one file."""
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
    flows: list[Flow] = []
    # Analyze each function separately (a fresh taint set), plus module level.
    scopes: list[ast.AST] = [tree]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            scopes.append(node)
    for scope in scopes:
        analyzer = TaintAnalyzer(file, source, ex.modules, ex.from_imports, sink_params, tainted_returns)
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
