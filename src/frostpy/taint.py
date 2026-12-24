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

It also stops where the code checks. After `if name not in ALLOWED: return`,
`name` is one of a fixed set of values somebody wrote down, which is the
recommended fix and must not be reported as the bug.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass

from .extract import is_true, keyword, loads_safely
from .names import Names, Paths, dotted, lineage, parameters
from .source import Module, load


@dataclass(frozen=True)
class Flow:
    """One untrusted value reaching one dangerous sink."""

    source: str
    sink: str
    file: str
    line: int
    column: int
    expression: str
    end_line: int = 0
    #: Set when `expression` was shortened: identifies all of it.
    digest: str = ""


# -- where untrusted values come from -----------------------------------------

#: Objects that are untrusted input by themselves.
SOURCE_PATHS: dict[str, str] = {
    "sys.argv": "sys.argv",
    "sys.stdin": "stdin",
    "os.environ": "os.environ",
    "os.environb": "os.environ",
}

#: Calls whose result is untrusted.
SOURCE_CALLS: dict[str, str] = {
    "builtins.input": "input()",
    "builtins.raw_input": "input()",
    "getpass.getpass": "input()",
    "os.getenv": "os.environ",
    "os.getenvb": "os.environ",
}

#: `x.method(...)` that reads untrusted bytes off a socket or stream.
SOURCE_METHODS: dict[str, str] = {
    "recv": "socket data",
    "recvfrom": "socket data",
}

#: Web request objects. Flask, Django and FastAPI all funnel user input through
#: an object called `request`, and these are the parts of it the client writes.
#: `request.user` and `request.session` are the server's, and are not here.
REQUEST_NAMES: frozenset[str] = frozenset({"request", "req"})
REQUEST_ATTRS: frozenset[str] = frozenset(
    [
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
        "FILES",
        "COOKIES",
        "META",
        "body",
        "content",
        "text",
        "get_json",
        "get_data",
        "stream",
        "url",
        "full_path",
        "query_string",
        "path",
        "path_info",
        "view_args",
        "query",
        "params",
        "match_info",
        "referrer",
        "user_agent",
    ]
)
#: If `request` was imported, only these packages make it a web request. It is
#: also what `from urllib import request` binds.
WEB_FRAMEWORKS = ("flask.", "django.", "starlette.", "fastapi.", "quart.", "bottle.", "sanic.", "aiohttp.web")
#: `req` is also what packaging code calls a requirement, and `req.url` is then
#: where to download it from. The short name counts only where the web is.
_WEB_IMPORTS = frozenset(
    [
        "flask",
        "django",
        "starlette",
        "fastapi",
        "quart",
        "bottle",
        "sanic",
        "aiohttp",
        "falcon",
        "werkzeug",
        "webob",
        "rest_framework",
        "azure",
        "tornado",
    ]
)

#: Fetching from the network returns somebody else's bytes. Treating a response
#: body as untrusted is what catches download-and-execute, which is how several
#: PyPI typosquats staged their payload.
_FETCH_METHODS = ["get", "post", "put", "patch", "request", "head", "options"]
FETCH: frozenset[str] = frozenset(
    [
        *(f"{client}.{m}" for client in ("requests", "httpx", "requests.Session()") for m in _FETCH_METHODS),
        *(f"{client}.{m}" for client in ("httpx.Client()", "httpx.AsyncClient()") for m in _FETCH_METHODS),
        *(f"aiohttp.ClientSession().{m}" for m in _FETCH_METHODS),
        "httpx.stream",
        "urllib.request.urlopen",
    ]
)

#: What a client, a socket or a server does with untrusted bytes says nothing
#: about these: they are numbers and flags.
_PLAIN_ATTRIBUTES = frozenset({"elapsed", "is_redirect", "ok", "status", "status_code"})
#: Asking for a value as one of these leaves nothing to inject.
_PLAIN_TYPES = frozenset(
    {"builtins.bool", "builtins.float", "builtins.int", "decimal.Decimal", "uuid.UUID", "datetime.date"}
)

# -- what taint survives -------------------------------------------------------

#: Methods whose result carries the taint of the object they are called on.
#: `TABLE.get(tainted)` is not one of them: it returns a value from the table,
#: and looking user input up in a fixed table is how you make it safe.
FROM_RECEIVER: frozenset[str] = frozenset(
    [
        "strip",
        "lstrip",
        "rstrip",
        "lower",
        "upper",
        "casefold",
        "swapcase",
        "title",
        "capitalize",
        "replace",
        "split",
        "rsplit",
        "splitlines",
        "partition",
        "rpartition",
        "removeprefix",
        "removesuffix",
        "expandtabs",
        "ljust",
        "rjust",
        "center",
        "zfill",
        "decode",
        "encode",
        "format",
        "format_map",
        "get",
        "pop",
        "popleft",
        "copy",
        "items",
        "keys",
        "values",
        "getlist",
        "to_dict",
        "dict",
        "read",
        "readline",
        "readlines",
        "read_text",
        "read_bytes",
        "open",
        "json",
        "text",
        "content",
        "first",
        "iter_content",
        "iter_lines",
    ]
)

#: Functions and methods whose result carries the taint of their arguments. The
#: decoders matter as much as the string functions: a payload is usually base64
#: on the wire, and decoding it does not make it trustworthy.
FROM_ARGUMENTS: frozenset[str] = frozenset(
    [
        "join",
        "format",
        "format_map",
        "replace",
        "loads",
        "unquote",
        "unquote_plus",
        "unquote_to_bytes",
        "strip_tags",
        "fromhex",
        "b64decode",
        "urlsafe_b64decode",
        "standard_b64decode",
        "b32decode",
        "b16decode",
        "a85decode",
        "b85decode",
        "unhexlify",
        "decompress",
        "decodebytes",
    ]
)
FROM_ARGUMENTS_PATHS: frozenset[str] = frozenset(
    {
        *(
            f"builtins.{n}"
            for n in ["str", "bytes", "bytearray", "repr", "format", "list", "tuple", "set", "dict", "sorted"]
        ),
        *(f"builtins.{n}" for n in ["reversed", "iter", "next", "unicode"]),
        *(f"os.path.{n}" for n in ["join", "expanduser", "expandvars", "abspath", "normpath", "realpath"]),
        "json.load",
        "os.fsdecode",
        "os.fsencode",
        "pathlib.Path",
        "shlex.split",
        "sqlalchemy.sql.text",
        "sqlalchemy.text",
        "textwrap.dedent",
        "tomllib.load",
        "yaml.safe_load",
    }
)

#: A handle on a file the attacker named: they chose it, so its contents are
#: theirs.
OPENS: frozenset[str] = frozenset({"builtins.open", "codecs.open"})

# -- where it must not go -------------------------------------------------------

#: path -> (label, the name of the dangerous parameter)
SINKS: dict[str, tuple[str, str]] = {
    "builtins.eval": ("eval", "source"),
    "builtins.exec": ("exec", "source"),
    "builtins.compile": ("compile", "source"),
    "os.system": ("os.system", "command"),
    "os.popen": ("os.popen", "cmd"),
    **{
        f"os.{name}": (f"os.{name}", "path" if name.startswith("exec") else "file")
        for name in ["execl", "execle", "execlp", "execlpe", "execv", "execve", "execvp", "execvpe"]
    },
    "pickle.loads": ("pickle.loads", "data"),
    "pickle.load": ("pickle.load", "file"),
    "dill.loads": ("pickle.loads", "str"),
    "dill.load": ("pickle.load", "file"),
    "cloudpickle.loads": ("pickle.loads", "data"),
    "marshal.loads": ("marshal.loads", "bytes"),
    "yaml.load": ("yaml.load", "stream"),
    "yaml.load_all": ("yaml.load", "stream"),
    "yaml.unsafe_load": ("yaml.load", "stream"),
    "importlib.import_module": ("importlib.import_module", "name"),
    "builtins.__import__": ("__import__", "name"),
    "runpy.run_path": ("runpy.run_path", "path_name"),
    # -- `mark_safe(user_input)` turns attacker text into trusted HTML: XSS.
    "django.utils.safestring.mark_safe": ("django.mark_safe (XSS)", "s"),
    "django.utils.html.mark_safe": ("django.mark_safe (XSS)", "s"),
    "django.utils.html.format_html": ("django.format_html (XSS)", "format_string"),
    "markupsafe.Markup": ("markupsafe.Markup (XSS)", "object"),
    "flask.Markup": ("markupsafe.Markup (XSS)", "object"),
    # -- a template from user input is Jinja SSTI, which is code execution.
    "flask.render_template_string": ("flask.render_template_string (SSTI)", "source"),
    "flask.templating.render_template_string": ("flask.render_template_string (SSTI)", "source"),
    "jinja2.Template": ("jinja2.Template (SSTI)", "source"),
    "jinja2.Environment().from_string": ("jinja2.from_string (SSTI)", "source"),
    "django.template.Template": ("django.Template (SSTI)", "template_string"),
    "flask.send_file": ("flask.send_file (path traversal)", "path_or_file"),
    "flask.send_from_directory": ("flask.send_from_directory (path traversal)", "directory"),
}

#: subprocess functions: with `shell=True` a tainted string is injection;
#: without, the tainted value still chooses what runs. Labeled differently.
SUBPROCESS: dict[str, str] = {
    **{f"subprocess.{n}": "args" for n in ["run", "Popen", "call", "check_call", "check_output"]},
    **{f"subprocess.{n}": "cmd" for n in ["getoutput", "getstatusoutput"]},
    "asyncio.create_subprocess_shell": "cmd",
    "asyncio.create_subprocess_exec": "program",
    **{f"{lib}.{n}": "command" for lib in ("anyio", "trio") for n in ("run_process", "open_process")},
}

#: Cursor methods that execute SQL. A tainted *query string* is injection;
#: a tainted parameter passed separately is the safe, parameterized form.
SQL_METHODS: frozenset[str] = frozenset({"execute", "executemany", "executescript"})
#: `execute` is also what GraphQL schemas, task runners and thread pools do. It
#: is a query if the object is called something like a cursor, if the file
#: imports a database, or if there is SQL in the text.
_CURSOR_NAMES = frozenset(
    [
        *("con", "conn", "connection", "cur", "curs", "cursor", "database", "db", "engine", "sess"),
        *("session", "sql", "trans", "transaction", "tx"),
    ]
)
_DATABASES = frozenset(
    [
        *("aiomysql", "aiopg", "aiosqlite", "asyncpg", "clickhouse_connect", "clickhouse_driver"),
        *("cx_Oracle", "databases", "django", "duckdb", "flask_sqlalchemy", "mariadb", "mysql", "MySQLdb"),
        *("oracledb", "peewee", "pg8000", "psycopg", "psycopg2", "pymssql", "pymysql", "pyodbc", "records"),
        *("snowflake", "sqlalchemy", "sqlite3", "sqlmodel", "trino"),
    ]
)
_SQL_TEXT = re.compile(
    r"\b(select|insert\s+into|update|delete\s+from|create|drop|alter|where)\b", re.IGNORECASE
)

# -- the other direction: secrets leaving ----------------------------------------

#: Path fragments that name a credential store. Reading one of these and
#: sending it is exfiltration whatever the file turns out to contain.
SECRET_PATHS: tuple[str, ...] = (
    "/.aws/",
    "/.ssh/",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "/.netrc",
    ".docker/config",
    "kube/config",
    "/etc/passwd",
    "/etc/shadow",
    ".env",
)
#: `.env` and `.env.local`, and not the `.env` in `soap.envelope.xml`.
_SECRET_PATH = re.compile("|".join(re.escape(p) + ("(?![a-z])" if p == ".env" else "") for p in SECRET_PATHS))

#: Calls that send data off the machine.
_SEND_METHODS = ["post", "put", "patch", "get", "request"]
_SEND_CLIENTS = (
    "requests",
    "requests.Session()",
    "httpx",
    "httpx.Client()",
    "httpx.AsyncClient()",
    "aiohttp.ClientSession()",
)
EGRESS: frozenset[str] = frozenset(
    [
        *(f"{client}.{method}" for client in _SEND_CLIENTS for method in _SEND_METHODS),
        *(f"socket.socket().{method}" for method in ("send", "sendall", "sendto")),
        "httpx.stream",
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "urllib.request.Request",
        "socket.gethostbyname",
        "socket.getaddrinfo",
    ]
)
#: Method names only a socket has, so the receiver does not need resolving.
#: `put` and `send` are not here: a queue and a pipe have those too.
EGRESS_METHODS: frozenset[str] = frozenset({"sendall", "sendto"})

#: Methods and functions that hand the whole of a secret collection onward.
BULK_METHODS: frozenset[str] = frozenset({"copy", "items", "values", "read", "readlines", "encode", "decode"})
BULK_FUNCTIONS: frozenset[str] = frozenset(
    [
        "dict",
        "list",
        "tuple",
        "str",
        "repr",
        "bytes",
        "sorted",
        "dumps",
        "join",
        "format",
        "encode",
        "b64encode",
        "urlsafe_b64encode",
        "encodebytes",
        "hexlify",
        "urlencode",
        "quote",
        "quote_plus",
        "compress",
    ]
)
_ENVIRONMENT = frozenset({"os.environ", "os.environb"})

#: Calls that do not come back.
_EXITS = frozenset(
    [
        *("sys.exit", "os._exit", "builtins.exit", "builtins.quit"),
        *("flask.abort", "werkzeug.exceptions.abort", "bottle.abort", "quart.abort"),
    ]
)
#: Calls that raise unless they were given what they are named after.
_CHECKS = _PLAIN_TYPES | {
    f"ipaddress.{name}" for name in ("ip_address", "ip_network", "IPv4Address", "IPv6Address", "IPv4Network")
}
#: String tests that leave nothing a shell or a query could misread.
_PLAIN_TEXT = frozenset({"isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier"})

_PROBE = "\0probe"

Function = ast.FunctionDef | ast.AsyncFunctionDef


@dataclass(frozen=True)
class Helper:
    """What one function does with its arguments, as its callers see it."""

    positional: tuple[str, ...]
    #: parameter -> the sink it reaches
    sinks: Mapping[str, str]
    #: the untrusted source it returns, if it does
    returns: str | None = None
    #: a method: the first parameter is supplied by the call itself
    bound: bool = False
    #: a classmethod: that is so even when it is called on the class
    on_class: bool = False


Helpers = Mapping[str, Helper]


def helper_for(path: str, helpers: Helpers) -> Helper | None:
    """The summary for a function, a method on an instance, or a class."""
    plain = path.replace("().", ".")
    return helpers.get(plain) or helpers.get(f"{plain}.__init__")


@dataclass
class State:
    """What is known at one point: which names are tainted, which are secrets.

    Keys are what `_key` makes of an expression: a name, an attribute
    (`self.cmd`) or an item (`argv[1]`). An empty label on the last two means
    that this one is known to be clean although the object it is part of is not.
    """

    tainted: dict[str, str]
    bulk: dict[str, str]

    def copy(self) -> State:
        return State(dict(self.tainted), dict(self.bulk))

    @staticmethod
    def merge(states: Iterable[State]) -> State:
        """A value tainted on any path is tainted afterwards."""
        states = list(states)
        out = State({}, {})
        for state in states:
            for key, label in state.tainted.items():
                if label or all(key in s.tainted for s in states):
                    out.tainted[key] = out.tainted.get(key) or label
            for key, label in state.bulk.items():
                out.bulk.setdefault(key, label)
        return out


class TaintAnalyzer(ast.NodeVisitor):
    """Track tainted names through one scope and report the sinks they reach."""

    def __init__(
        self,
        module: Module,
        helpers: Helpers | None = None,
        state: State | None = None,
        receiver: str | None = None,
        attributes: Mapping[str, str] | None = None,
    ) -> None:
        self.module = module
        self.names = module.names
        self.helpers: Helpers = helpers or {}
        self.state = state or State({}, {})
        #: `self`, and the attributes some method of its class leaves tainted.
        self.receiver = receiver
        self.attributes = attributes or {}
        self.flows: dict[tuple[int, int, str, str], Flow] = {}
        self.returns: str | None = None
        #: Predicates being looked into, so that two that call each other end.
        self.asking: set[str] = set()
        #: States at each `return`, which are as final as the last line.
        self.exits: list[State] = []
        #: States at each `break` and each `continue`, per enclosing loop.
        self.jumps: list[tuple[list[State], list[State]]] = []

    def run(self, body: Iterable[ast.stmt]) -> State:
        """Analyze a body and return what holds once it is done."""
        for statement in body:
            self.visit(statement)
        return State.merge([self.state, *self.exits])

    def _report(self, source: str, sink: str, node: ast.AST) -> None:
        line, column = getattr(node, "lineno", 0), self.module.column(node)
        self.flows.setdefault(
            (line, column, sink, source),
            Flow(
                source,
                sink,
                self.module.file,
                line,
                column,
                self.module.segment(node),
                getattr(node, "end_lineno", None) or line,
                self.module.digest(node),
            ),
        )

    def _is_ours(self, paths: Paths) -> bool:
        return any(p.startswith(":") for p in paths)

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
        if isinstance(node, (ast.Name, ast.Attribute)) and self.names.of(node) & _ENVIRONMENT:
            return "the whole environment"
        if isinstance(node, ast.Name):
            return self.state.bulk.get(node.id)
        if isinstance(node, ast.Call):
            return self._bulk_call(node)
        if isinstance(node, ast.JoinedStr):
            return self._first(self.bulk_secret, _interpolated(node))
        if isinstance(node, ast.Dict):
            # `{**os.environ}` has a None key and the mapping as its value.
            return self._first(self.bulk_secret, node.values)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._first(self.bulk_secret, node.elts)
        if isinstance(node, (ast.Starred, ast.Await)):
            return self.bulk_secret(node.value)
        if isinstance(node, ast.BinOp):
            return self.bulk_secret(node.left) or self.bulk_secret(node.right)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            # `{k: v for k, v in os.environ.items()}` is a copy. With a filter
            # it is a selection, and a prefix filter is ordinary configuration.
            if not any(g.ifs for g in node.generators):
                return self._first(self.bulk_secret, [g.iter for g in node.generators])
        return None

    def _bulk_call(self, node: ast.Call) -> str | None:
        func, paths = node.func, self.names.of(node.func)
        if paths & OPENS:
            return self._secret_path(node.args[0] if node.args else keyword(node, "file"))
        if isinstance(func, ast.Attribute):
            if func.attr in {"read_text", "read_bytes", "open"} and (found := self._secret_path(func.value)):
                return found
            if func.attr in BULK_METHODS and (found := self.bulk_secret(func.value)):
                return found
        name = func.attr if isinstance(func, ast.Attribute) else _last(paths)
        if name in BULK_FUNCTIONS and not self._is_ours(paths):
            return self._first(self.bulk_secret, _arguments(node))
        return None

    def _secret_path(self, node: ast.AST | None) -> str | None:
        """A path that names a credential store, written here or in a variable."""
        if node is None:
            return None
        text = ""
        for sub in ast.walk(node):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                text += sub.value + " "
            elif isinstance(sub, ast.Name) and (found := self.state.bulk.get(f"path:{sub.id}")):
                return found
        found_marker = _SECRET_PATH.search(text.lower())
        return f"a credential file ({found_marker[0]})" if found_marker else None

    # -- is this expression tainted? --------------------------------------
    @staticmethod
    def _first(check: Callable[[ast.AST | None], str | None], nodes: Iterable[ast.AST | None]) -> str | None:
        return next((found for node in nodes if (found := check(node))), None)

    def taint_of(self, node: ast.AST | None) -> str | None:
        """The untrusted source this expression carries, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Name):
            return self.state.tainted.get(node.id) or self._source(node)
        if isinstance(node, ast.Attribute):
            return self._taint_of_attribute(node)
        if isinstance(node, ast.Subscript):
            key = _key(node)
            return None if key and self.state.tainted.get(key) == "" else self.taint_of(node.value)
        if isinstance(node, (ast.NamedExpr, ast.Starred, ast.Await)):
            return self.taint_of(node.value)
        if isinstance(node, ast.BinOp):  # concatenation and % formatting
            return self.taint_of(node.left) or self.taint_of(node.right)
        if isinstance(node, ast.JoinedStr):  # f-string
            return self._first(self.taint_of, _interpolated(node))
        if isinstance(node, ast.BoolOp):
            if isinstance(node.op, ast.And):
                # The last one, or something falsy, and an empty string is harmless.
                proved = set().union(*(self._proves(value)[0] for value in node.values[:-1]))
                return self._without(proved, node.values[-1])
            return self._first(self.taint_of, node.values)
        if isinstance(node, ast.IfExp):
            if_true, if_false = self._proves(node.test)
            return self._without(if_true, node.body) or self._without(if_false, node.orelse)
        if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
            return self._first(self.taint_of, node.elts)
        if isinstance(node, ast.Dict):
            # A dict holding a tainted value is tainted: taking it back out
            # with d["k"] is a Subscript, which already reads through.
            return self._first(self.taint_of, node.values)
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            before = self.state.copy()
            self._bind_generators(node.generators)
            found = self.taint_of(node.value if isinstance(node, ast.DictComp) else node.elt)
            self.state = before
            return found
        if isinstance(node, ast.Call):
            return self._taint_of_call(node)
        return None

    def _without(self, names: set[str], node: ast.expr) -> str | None:
        """Taint of an expression where these names are known to be fine."""
        before = self.state
        self.state = self._cleared(names)
        found = self.taint_of(node)
        self.state = before
        return found

    def _source(self, node: ast.AST) -> str | None:
        return next((SOURCE_PATHS[p] for p in sorted(self.names.of(node)) if p in SOURCE_PATHS), None)

    def _taint_of_attribute(self, node: ast.Attribute) -> str | None:
        name = dotted(node)
        if name in self.state.tainted:
            return self.state.tainted[name] or None
        # self.cmd, where some method of this class left it untrusted
        if isinstance(node.value, ast.Name) and node.value.id == self.receiver:
            if label := self.attributes.get(node.attr):
                return label
        if label := self._source(node) or self._request(node):
            return label
        return None if node.attr in _PLAIN_ATTRIBUTES else self.taint_of(node.value)

    def _request(self, node: ast.Attribute) -> str | None:
        """`request.args`, `self.request.form`: what the client sent."""
        base = node.value
        name = base.id if isinstance(base, ast.Name) else getattr(base, "attr", None)
        if name not in REQUEST_NAMES or node.attr not in REQUEST_ATTRS:
            return None
        known = self.names.of(base)
        if known and not any(p.startswith(WEB_FRAMEWORKS) for p in known):
            return None
        if name == "req" and not known and not self._imports(_WEB_IMPORTS):
            return None
        return f"request.{node.attr}"

    def _imports(self, packages: frozenset[str]) -> bool:
        return any(name.partition(".")[0] in packages for name in self.names.imports)

    def _helper(self, path: str) -> Helper | None:
        return helper_for(path, self.helpers)

    def _taint_of_call(self, node: ast.Call) -> str | None:
        func, paths = node.func, self.names.of(node.func)
        key = _key(node)
        if key and self.state.tainted.get(key) == "":
            return None
        for path in sorted(paths):
            if path in SOURCE_CALLS:
                return SOURCE_CALLS[path]
            # A helper that returns untrusted input taints its caller.
            if (helper := self._helper(path)) and helper.returns:
                return helper.returns
            if path in FETCH:
                return "server response"
        if self._is_ours(paths):
            return None
        if paths & OPENS or paths & FROM_ARGUMENTS_PATHS:
            return self._first(self.taint_of, _arguments(node))
        if isinstance(func, ast.Attribute):
            if func.attr in SOURCE_METHODS:
                # A socket is told how much to read. A pipe between two
                # processes of one program has a `recv()` that is not.
                if node.args or self._imports(frozenset({"websocket", "websockets"})):
                    return SOURCE_METHODS[func.attr]
                return None
            kind = self.names.of(keyword(node, "type"))
            if kind and kind <= _PLAIN_TYPES:  # request.args.get("page", type=int)
                return None
            if label := self._request(func):  # request.get_json()
                return label
            if func.attr in FROM_RECEIVER and (label := self.taint_of(func.value)):
                return label
            if func.attr in FROM_ARGUMENTS:
                return self._first(self.taint_of, _arguments(node))
        elif _last(paths) in FROM_ARGUMENTS:
            return self._first(self.taint_of, _arguments(node))
        return None

    # -- what a test proves -------------------------------------------------
    def _proves(self, test: ast.expr) -> tuple[set[str], set[str]]:
        """Names known to be harmless when `test` is true, and when it is false.

        `if name in ALLOWED` pins `name` to values somebody chose. So does
        comparing it with a constant, `isdigit()`, or a fully anchored regex.
        """
        nothing: tuple[set[str], set[str]] = (set(), set())
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            if_true, if_false = self._proves(test.operand)
            return if_false, if_true
        if isinstance(test, ast.BoolOp):
            parts = [self._proves(value) for value in test.values]
            if isinstance(test.op, ast.And):
                return set().union(*(p[0] for p in parts)), set()
            return set(), set().union(*(p[1] for p in parts))
        if isinstance(test, ast.NamedExpr):  # if (m := SAFE.fullmatch(name)):
            return self._proves(test.value)
        if isinstance(test, ast.BinOp) and isinstance(test.op, ast.Sub):
            # `if set(tasks) - ALLOWED:` is true if there is one that is not.
            name = self._set_of(test.left)
            return (set(), {name}) if name and not self.taint_of(test.right) else nothing
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            other = test.comparators[0]
            if isinstance(other, ast.Constant) and other.value is None and isinstance(test.left, ast.Call):
                if_true, if_false = self._proves(test.left)
                if isinstance(test.ops[0], (ast.Is, ast.Eq)):
                    return set(), if_true
                return (if_true, set()) if isinstance(test.ops[0], (ast.IsNot, ast.NotEq)) else nothing
            if isinstance(test.ops[0], ast.LtE) and (name := self._set_of(test.left)):
                return nothing if self.taint_of(other) else ({name}, set())
            name = _key(test.left)
            if name is None or self.taint_of(other):
                return nothing
            if isinstance(test.ops[0], (ast.In, ast.Eq)):
                return {name}, set()
            if isinstance(test.ops[0], (ast.NotIn, ast.NotEq)):
                return set(), {name}
        if isinstance(test, ast.Call):
            return self._call_proves(test)
        return nothing

    def _set_of(self, node: ast.expr) -> str | None:
        """`set(tasks)` -> `tasks`"""
        if isinstance(node, ast.Call) and len(node.args) == 1 and "builtins.set" in self.names.of(node.func):
            return _key(node.args[0])
        return None

    def _call_proves(self, test: ast.Call) -> tuple[set[str], set[str]]:
        """What a call used as a test says about its arguments."""
        func, paths = test.func, self.names.of(test.func)
        proved: str | None = None
        if len(test.args) == 1 and paths & {"builtins.all", "builtins.any"}:
            # `all(t in ALLOWED for t in tasks)`, `any(t not in ALLOWED for ...)`
            each = test.args[0]
            if isinstance(each, (ast.GeneratorExp, ast.ListComp)) and len(each.generators) == 1:
                generator = each.generators[0]
                item, items = _key(generator.target), _key(generator.iter)
                every = "builtins.all" in paths
                if items and not generator.ifs and item in self._proves(each.elt)[0 if every else 1]:
                    return ({items}, set()) if every else (set(), {items})
        elif paths & {"re.fullmatch", "re.match"} and len(test.args) > 1:
            regex = test.args[0]
            text = regex.value if isinstance(regex, ast.Constant) else None
            if "re.fullmatch" in paths or _reaches_the_end(text):
                proved = None if self.taint_of(regex) else _key(test.args[1])
        elif isinstance(func, ast.Attribute):
            if func.attr in _PLAIN_TEXT:
                proved = _key(func.value)
            elif func.attr == "issubset" and test.args and not self.taint_of(test.args[0]):
                proved = self._set_of(func.value)
            elif test.args and func.attr in {"fullmatch", "match"}:
                pattern = self.module.patterns.get(dotted(func.value) or "")
                if func.attr == "fullmatch" or _reaches_the_end(pattern):
                    proved = _key(test.args[0])
        if proved:
            return {proved}, set()
        for path in paths:
            # `def is_valid(name): return name in ALLOWED`, right here.
            definitions = self.names.functions.get(path, [])
            if len(definitions) != 1 or path in self.asking:
                continue
            if answer := _only_returns(definitions[0]):
                self.asking.add(path)
                known = self._proves(answer)
                self.asking.discard(path)
                given = [a.arg for a in [*definitions[0].args.posonlyargs, *definitions[0].args.args]]
                keys = {name: _key(value) for name, value in zip(given, test.args, strict=False)}
                if_true, if_false = ({key for n in side if (key := keys.get(n))} for side in known)
                return if_true, if_false
        return set(), set()

    def _cleared(self, names: set[str]) -> State:
        """The current state with these no longer tainted."""
        state = self.state.copy()
        for name in names:
            _forget(state, name)
            state.tainted.pop(name, None)
            if not name.isidentifier():
                state.tainted[name] = ""
        return state

    # -- propagation ------------------------------------------------------
    def _bind(self, target: ast.AST, value: ast.AST | None, source: str | None, secret: str | None) -> None:
        """Assign one target, replacing whatever it was known to be."""
        if isinstance(target, (ast.Tuple, ast.List)):
            parts = value.elts if isinstance(value, (ast.Tuple, ast.List)) else []
            exact = len(parts) == len(target.elts) and not any(
                isinstance(e, ast.Starred) for e in [*parts, *target.elts]
            )
            for index, element in enumerate(target.elts):
                if exact:
                    part = parts[index]
                    self._bind(element, part, self.taint_of(part), self.bulk_secret(part))
                else:
                    self._bind(element, None, source, secret)
        elif isinstance(target, ast.Starred):
            self._bind(target.value, None, source, secret)
        elif isinstance(target, ast.Name):
            _forget(self.state, target.id)
            _set(self.state.tainted, target.id, source)
            if source and isinstance(value, ast.Dict):
                self._bind_items(target.id, value)
            _set(self.state.bulk, target.id, secret)
            _set(self.state.bulk, f"path:{target.id}", self._secret_path(value))
        elif isinstance(target, ast.Attribute):
            if name := dotted(target):
                self.state.tainted[name] = source or ""
        elif isinstance(target, ast.Subscript):
            # d["k"] = tainted taints d; d["k"] = "x" does not clean the rest.
            base, item = dotted(target.value), _key(target)
            if base:
                _disturb(self.state, base, item)
                if source:
                    self.state.tainted[base] = source
                elif item and self.state.tainted.get(base):
                    self.state.tainted[item] = ""
            if base and secret:
                self.state.bulk[base] = secret

    def _bind_items(self, name: str, value: ast.Dict) -> None:
        """`{"tool": "ping", "note": tainted}` has one key to worry about."""
        for key, item in zip(value.keys, value.values, strict=True):
            if key is None:
                return  # `**other` may bring any key along
            if isinstance(key, ast.Constant) and not self.taint_of(item):
                self.state.tainted[f"{name}[{key.value!r}]"] = ""

    def _checked(self, node: ast.expr) -> None:
        """`int(pid)` gets past this line only if `pid` is a number."""
        if isinstance(node, ast.Call) and node.args and self.names.of(node.func) & _CHECKS:
            if key := _key(node.args[0]):
                self.state = self._cleared({key})

    def visit_Expr(self, node: ast.Expr) -> None:
        self.generic_visit(node)
        self._checked(node.value)

    def visit_Assert(self, node: ast.Assert) -> None:
        self.generic_visit(node)
        self.state = self._cleared(self._proves(node.test)[0])

    def visit_Assign(self, node: ast.Assign) -> None:
        self.generic_visit(node)
        self._checked(node.value)
        source, secret = self.taint_of(node.value), self.bulk_secret(node.value)
        for target in node.targets:
            self._bind(target, node.value, source, secret)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self.generic_visit(node)
        if node.value is not None:
            self._bind(node.target, node.value, self.taint_of(node.value), self.bulk_secret(node.value))

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if name := dotted(node.target):
            if source := self.taint_of(node.value):
                self.state.tainted[name] = source
            if secret := self.bulk_secret(node.value):
                self.state.bulk[name] = secret

    def visit_NamedExpr(self, node: ast.NamedExpr) -> None:
        """`if (c := sys.argv[1]):` binds c, and it is tainted."""
        self.generic_visit(node)
        self._bind(node.target, node.value, self.taint_of(node.value), self.bulk_secret(node.value))

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        self.returns = self.returns or self.taint_of(node.value)
        self.exits.append(self.state.copy())

    # -- code that belongs to another scope --------------------------------
    def _visit_def(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        """Only what runs here: the body has its own names and its own turn."""
        for expression in [*node.decorator_list, *node.args.defaults, *node.args.kw_defaults]:
            if expression is not None:
                self.visit(expression)

    visit_FunctionDef = _visit_def
    visit_AsyncFunctionDef = _visit_def

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        before = self.state.copy()
        self.generic_visit(node)
        self.state = before

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in [*node.args.defaults, *node.args.kw_defaults]:
            if default is not None:
                self.visit(default)
        before = self.state
        self.state = self._cleared(set(self.names.local.get(node, ())))
        self.visit(node.body)
        self.state = before

    def _bind_generators(self, generators: list[ast.comprehension]) -> None:
        for generator in generators:
            self._bind(generator.target, None, self.taint_of(generator.iter), None)
            for condition in generator.ifs:
                self.state = self._cleared(self._proves(condition)[0])

    def _visit_comprehension(
        self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp
    ) -> None:
        for generator in node.generators:
            self.visit(generator.iter)
        before = self.state.copy()
        self._bind_generators(node.generators)
        for generator in node.generators:
            for condition in generator.ifs:
                self.visit(condition)
        if isinstance(node, ast.DictComp):
            self.visit(node.key)
            self.visit(node.value)
        else:
            self.visit(node.elt)
        self.state = before

    visit_ListComp = _visit_comprehension
    visit_SetComp = _visit_comprehension
    visit_GeneratorExp = _visit_comprehension
    visit_DictComp = _visit_comprehension

    # -- branches merge, they do not overwrite ----------------------------
    # Straight-line reassignment clears taint, which is deliberate: `c = x;
    # c = "safe"` really is safe. But branches are not straight line. In
    # `try: c = argv[1] except: c = "ls"`, c is tainted on one path, so it is
    # tainted afterwards. Each branch runs from the entry state and the
    # results are unioned. A branch that returns or raises never gets to the
    # code below, so it has no say in what holds there.
    def _branch(self, entry: State, body: list[ast.stmt]) -> State | None:
        """Run a branch; None if control never comes out of the bottom."""
        self.state = entry.copy()
        for statement in body:
            self.visit(statement)
        return None if self._leaves(body) else self.state

    def _join(self, states: Iterable[State | None], otherwise: State) -> None:
        alive = [s for s in states if s is not None]
        self.state = State.merge(alive) if alive else otherwise.copy()

    def _leaves(self, body: list[ast.stmt]) -> bool:
        if not body:
            return False
        last = body[-1]
        if isinstance(last, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
            return True
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
            return _never_returns(self.names, last.value)
        if isinstance(last, ast.If):
            return self._leaves(last.body) and self._leaves(last.orelse)
        return False

    def visit_If(self, node: ast.If) -> None:
        self.visit(node.test)
        entry = self.state
        if_true, if_false = self._proves(node.test)
        taken, other = self._cleared(if_true), self._cleared(if_false)
        self._join([self._branch(taken, node.body), self._branch(other, node.orelse)], entry)

    def visit_Try(self, node: ast.Try | ast.TryStar) -> None:
        entry = self.state.copy()
        self._branch(entry, node.body)
        after = self.state.copy()
        states = [self._branch(after, node.orelse) if node.orelse else after]
        if not node.orelse and self._leaves(node.body):
            states = [None]
        for handler in node.handlers:
            # The exception may have come before or after any assignment.
            states.append(self._branch(State.merge([entry, after]), handler.body))
        self._join(states, after)
        for statement in node.finalbody:
            self.visit(statement)

    def visit_TryStar(self, node: ast.TryStar) -> None:
        """Python 3.11 `except*`, which has the same shape."""
        self.visit_Try(node)

    def visit_Match(self, node: ast.Match) -> None:
        self.visit(node.subject)
        entry = self.state.copy()
        source, subject = self.taint_of(node.subject), _key(node.subject)
        states: list[State | None] = []
        exhausted = False
        for case in node.cases:
            state = entry.copy()
            if subject and _is_literal(case.pattern):  # case "start" | "stop":
                state = self._cleared({subject})
            exhausted = exhausted or (_matches_all(case.pattern) and case.guard is None)
            for pattern in ast.walk(case.pattern):
                # `case ["run", command]:` binds a piece of the subject.
                name = getattr(pattern, "name", None) or getattr(pattern, "rest", None)
                if isinstance(name, str):
                    _set(state.tainted, name, source)
            self.state = state
            if case.guard is not None:
                self.visit(case.guard)
                state = self._cleared(self._proves(case.guard)[0])
            states.append(self._branch(state, case.body))
            self.state = entry.copy()
        if not exhausted:
            states.append(entry)
        self._join(states, entry)

    def _loop(self, body: list[ast.stmt], start: Callable[[], None]) -> tuple[list[State], list[State]]:
        """Run a loop body until what it carries round settles.

        Leaves the state from which the loop looks whether to go on, and gives
        the ones it is left in by `break` and the ones it goes round with.
        """
        entry = self.state.copy()
        breaks: list[State] = []
        around: list[State] = []
        for _ in range(2 if len(self.jumps) < 3 else 1):
            breaks, around = [], []
            self.jumps.append((breaks, around))
            start()
            for statement in body:
                self.visit(statement)
            self.jumps.pop()
            if not self._leaves(body):
                around.append(self.state)
            settled = State.merge([entry, *around])
            self.state = settled.copy()
            if settled == entry:
                break
            entry = settled
        return breaks, around

    def visit_Break(self, node: ast.Break) -> None:
        if self.jumps:
            self.jumps[-1][0].append(self.state.copy())

    def visit_Continue(self, node: ast.Continue) -> None:
        if self.jumps:
            self.jumps[-1][1].append(self.state.copy())

    def _after(self, orelse: list[ast.stmt], breaks: list[State], ends: bool = True) -> None:
        """Past a loop: it ran out, and then its `else` did, or it was left."""
        entry = self.state
        finished = self._branch(entry, orelse) if ends else None
        self._join([finished, *breaks], entry)

    def _visit_for(self, node: ast.For | ast.AsyncFor) -> None:
        # `for arg in sys.argv[1:]` taints the loop variable
        self.visit(node.iter)
        source, secret = self.taint_of(node.iter), self.bulk_secret(node.iter)
        breaks, around = self._loop(node.body, lambda: self._bind(node.target, None, source, secret))
        items, item = _key(node.iter), _key(node.target)
        if source and items and item and not breaks and around:
            # `for t in tasks: if t not in ALLOWED: sys.exit()` checks them all.
            changed = any(
                isinstance(n, ast.Name) and n.id == item and not isinstance(n.ctx, ast.Load)
                for statement in node.body
                for n in ast.walk(statement)
            )
            if not changed and not any(item in state.tainted for state in around):
                self.state = self._cleared({items})
        self._after(node.orelse, breaks)

    visit_For = _visit_for
    visit_AsyncFor = _visit_for

    def visit_While(self, node: ast.While) -> None:
        def start() -> None:
            self.visit(node.test)
            self.state = self._cleared(self._proves(node.test)[0])

        breaks, _ = self._loop(node.body, start)
        # `while answer not in CHOICES: answer = input()` ends with an answer
        # that is one of the choices, and `while True` ends with a `break`.
        self.visit(node.test)
        self.state = self._cleared(self._proves(node.test)[1])
        self._after(node.orelse, breaks, ends=not is_true(node.test))

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            self.visit(item.context_expr)
            if item.optional_vars is not None:
                value = item.context_expr
                self._bind(item.optional_vars, None, self.taint_of(value), self.bulk_secret(value))
        for statement in node.body:
            self.visit(statement)

    visit_With = _visit_with
    visit_AsyncWith = _visit_with

    # -- sinks ------------------------------------------------------------
    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        self._collect(node)
        paths = self.names.of(node.func)
        if self._check_egress(node, paths):
            return
        for path in sorted(paths):
            if path in SINKS:
                label, parameter = SINKS[path]
                if not loads_safely(node, paths, self.module):
                    self._check(node, _argument(node, 0, parameter), label)
            elif path in SUBPROCESS:
                self._check(node, _argument(node, 0, SUBPROCESS[path]), self._process_label(node, path))
            elif helper := self._helper(path):
                self._check_helper(node, path, helper)
        # cursor.execute(f"... {tainted} ..."): SQL injection. Only the query
        # itself counts; a tainted value in the params tuple is the safe,
        # parameterized form and must never be reported.
        func = node.func
        if isinstance(func, ast.Attribute) and not self._is_ours(paths):
            is_raw = func.attr == "raw" and "objects" in (dotted(func.value) or "").split(".")
            query = node.args[0] if node.args else None
            if is_raw or (func.attr in SQL_METHODS and self._is_query(func.value, query)):
                self._check(node, query, f"sql {func.attr} (injection)")

    def _is_query(self, receiver: ast.expr, query: ast.expr | None) -> bool:
        """Is this `x.execute(...)` talking to a database?"""
        name = dotted(receiver) or (dotted(receiver.func) if isinstance(receiver, ast.Call) else "") or ""
        last = name.rpartition(".")[2].lower()
        if last.endswith("schema"):  # GraphQL
            return False
        if not _CURSOR_NAMES.isdisjoint(re.split(r"[_\d]+", last)) or self._imports(_DATABASES):
            return True
        texts = (n.value for n in ast.walk(query) if isinstance(n, ast.Constant)) if query else ()
        return any(isinstance(text, str) and _SQL_TEXT.search(text) for text in texts)

    def _check(self, node: ast.Call, argument: ast.expr | None, sink: str) -> None:
        if source := self.taint_of(argument):
            self._report(source, sink, node)

    @staticmethod
    def _process_label(node: ast.Call, path: str) -> str:
        if path.startswith("subprocess."):
            return f"{path}(shell=True)" if is_true(keyword(node, "shell")) else path
        # asyncio.create_subprocess_shell is command injection by construction:
        # the name says shell, so there is no shell= to check.
        shell = path.endswith("_shell") or is_true(keyword(node, "shell"))
        return f"{path} (injection)" if shell else path

    def _check_helper(self, node: ast.Call, path: str, helper: Helper) -> None:
        """`run(tainted)` where `run` passes that parameter on to a sink."""
        func = node.func
        name = dotted(func) or path.rpartition(".")[2]
        through_class = isinstance(func, ast.Attribute) and "()." not in path and self.names.of(func.value)
        offset = 1 if helper.bound and (helper.on_class or not through_class) else 0
        for index, argument in enumerate(node.args):
            if isinstance(argument, ast.Starred):
                break
            position = index + offset
            if position < len(helper.positional):
                if sink := helper.sinks.get(helper.positional[position]):
                    self._check(node, argument, f"{sink} (via {name}())")
        for kw in node.keywords:
            if kw.arg and (sink := helper.sinks.get(kw.arg)):
                self._check(node, kw.value, f"{sink} (via {name}())")

    def _collect(self, node: ast.Call) -> None:
        """`parts.append(tainted)` taints `parts`."""
        func = node.func
        if isinstance(func, ast.Attribute) and func.attr in _COLLECTS and (name := dotted(func.value)):
            arguments = _arguments(node)
            if source := self._first(self.taint_of, arguments):
                _disturb(self.state, name)
                self.state.tainted[name] = source
            if secret := self._first(self.bulk_secret, arguments):
                self.state.bulk[name] = secret

    def _check_egress(self, node: ast.Call, paths: Paths) -> bool:
        """Is a bulk secret being sent off the machine? Returns True if reported."""
        target = next((p.replace("()", "") for p in sorted(paths) if p in EGRESS), None)
        if target is None and isinstance(node.func, ast.Attribute) and node.func.attr in EGRESS_METHODS:
            target = node.func.attr
        if target is None:
            return False
        if secret := self._first(self.bulk_secret, _arguments(node)):
            self._report(secret, f"{target} (exfiltration)", node)
            return True
        return False


_COLLECTS = frozenset({"append", "appendleft", "add", "insert", "extend", "update"})


def _set(table: dict[str, str], key: str, label: str | None) -> None:
    if label:
        table[key] = label
    else:
        table.pop(key, None)


def _key(node: ast.AST | None) -> str | None:
    """A name for an expression that means the same thing each time it is
    written: `cmd`, `self.cmd`, `sys.argv[1]`, `request.args.get("mode")`."""
    if isinstance(node, ast.NamedExpr):
        return node.target.id
    if isinstance(node, (ast.Name, ast.Attribute)):
        if name := dotted(node):
            return name
        base = _key(node.value) if isinstance(node, ast.Attribute) else None
        return f"{base}.{node.attr}" if base and isinstance(node, ast.Attribute) else None
    value: ast.expr | None = None
    key: ast.expr | None = None
    if isinstance(node, ast.Subscript):
        value, key = node.value, node.slice
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "get":
        value, key = node.func.value, node.args[0] if node.args else None
    sign = ""
    if isinstance(key, ast.UnaryOp) and isinstance(key.op, ast.USub):
        sign, key = "-", key.operand
    if not isinstance(key, ast.Constant):
        return None
    base = _key(value)
    return f"{base}[{sign}{key.value!r}]" if base else None


def _forget(state: State, base: str) -> None:
    """`base` is something else now, so nothing is known about its parts."""
    for key in [k for k in state.tainted if k.startswith((f"{base}.", f"{base}["))]:
        del state.tainted[key]


def _disturb(state: State, base: str, item: str | None = None) -> None:
    """Something was put into `base`: at `item`, or who knows where, and then
    none of its items is known to be clean any longer."""
    changed = item or f"{base}["
    for key in [k for k, label in state.tainted.items() if not label and k.startswith(changed)]:
        del state.tainted[key]


def _reaches_the_end(pattern: object) -> bool:
    return isinstance(pattern, str) and pattern.endswith(("$", "\\Z"))


def _only_returns(function: Function) -> ast.expr | None:
    """The expression, if returning it is all that a function does."""
    body = function.body
    if len(body) > 1 and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    return body[0].value if len(body) == 1 and isinstance(body[0], ast.Return) else None


def _never_returns(names: Names, node: ast.Call, depth: int = 0) -> bool:
    """`sys.exit()`, or a `usage()` in this file that ends with one."""
    paths = names.of(node.func)
    if paths & _EXITS:
        return True
    definitions = [d for p in paths for d in names.functions.get(p, ())]
    if not definitions or depth > 3:
        return False
    for function in definitions:
        last = function.body[-1]
        if any(isinstance(n, (ast.Return, ast.Yield, ast.YieldFrom)) for n in ast.walk(function)):
            return False
        if isinstance(last, ast.Expr) and isinstance(last.value, ast.Call):
            if not _never_returns(names, last.value, depth + 1):
                return False
        elif not isinstance(last, ast.Raise):
            return False
    return True


def _is_literal(pattern: ast.pattern) -> bool:
    if isinstance(pattern, ast.MatchOr):
        return all(_is_literal(p) for p in pattern.patterns)
    return isinstance(pattern, (ast.MatchValue, ast.MatchSingleton))


def _matches_all(pattern: ast.pattern) -> bool:
    return isinstance(pattern, ast.MatchAs) and (pattern.pattern is None or _matches_all(pattern.pattern))


def _last(paths: Paths) -> str | None:
    """The bare name something imported is known by."""
    return next((p.rpartition(".")[2] for p in sorted(paths) if not p.startswith(":")), None)


def _arguments(node: ast.Call) -> list[ast.expr]:
    return [*node.args, *(kw.value for kw in node.keywords)]


def _argument(node: ast.Call, index: int, name: str) -> ast.expr | None:
    """An argument however it was passed."""
    if len(node.args) > index:
        return node.args[index]
    return keyword(node, name)


def _interpolated(node: ast.JoinedStr) -> Iterator[ast.expr]:
    return (v.value for v in node.values if isinstance(v, ast.FormattedValue))


# -- one hop through a helper ---------------------------------------------------


def _mentions_a_sink(module: Module, function: Function) -> bool:
    """A cheap filter: a function that never names a sink cannot carry a
    parameter to one, so it does not need the much more expensive probe. This is
    what keeps the interprocedural pass from costing a probe per parameter of
    every function in the file."""
    for node in ast.walk(function):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Attribute) and (
                node.func.attr in SQL_METHODS or node.func.attr == "raw"
            ):
                return True
            if any(p in SINKS or p in SUBPROCESS for p in module.names.of(node.func)):
                return True
    return False


def _sink_params(module: Module, function: Function) -> dict[str, str]:
    """Which parameters of this function reach a sink, and which sink.

    Computed by pretending each parameter is tainted in turn and asking the
    ordinary analysis what happens. That reuses every sink rule rather than
    duplicating them, so a helper can never drift from a direct call.
    """
    if not _mentions_a_sink(module, function):
        return {}
    result: dict[str, str] = {}
    for parameter in parameters(function):
        probe = TaintAnalyzer(module, state=State({parameter.arg: _PROBE}, {}))
        probe.run(function.body)
        for flow in probe.flows.values():
            if flow.source == _PROBE:
                result[parameter.arg] = flow.sink
                break
    return result


def summarize(module: Module) -> dict[str, Helper]:
    """What every function in a file does with its arguments."""
    helpers: dict[str, Helper] = {}
    for path, definitions in module.names.functions.items():
        for function in definitions:
            helper = _summarize_one(module, path, function)
            # An `@overload` stub does nothing; the definition that does counts.
            if helper and (path not in helpers or (helper.sinks and not helpers[path].sinks)):
                helpers[path] = helper
    return helpers


def _summarize_one(module: Module, path: str, function: Function) -> Helper | None:
    sinks = _sink_params(module, function)
    returns = None
    if any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(function)):
        probe = TaintAnalyzer(module)
        probe.run(function.body)
        returns = probe.returns
    if not sinks and not returns:
        return None
    positional = tuple(a.arg for a in [*function.args.posonlyargs, *function.args.args])
    bound = _receiver(module, path, function) is not None
    on_class = bound and any(dotted(d) == "classmethod" for d in function.decorator_list)
    return Helper(positional, sinks, returns, bound, on_class)


def _receiver(module: Module, path: str, function: Function) -> str | None:
    """`self` or `cls`, if this function is a method that has one."""
    if path.rpartition(".")[0] not in module.names.classes:
        return None
    if any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in function.decorator_list):
        return None
    positional = [*function.args.posonlyargs, *function.args.args]
    return positional[0].arg if positional else None


# -- a whole file ----------------------------------------------------------------


_ROUTES = frozenset({"api_route", "delete", "get", "patch", "post", "put", "route", "websocket"})
#: `<name>`, `<path:name>` in Flask, `{name}`, `{name:path}` in FastAPI.
_IN_ROUTE = re.compile(r"<(?:(\w+)(?:\([^)]*\))?:)?(\w+)>|\{(\w+)(?::(\w+))?\}")
_TEXT_CONVERTERS = frozenset({"", "default", "path", "str", "string"})


def _from_the_url(module: Module, function: Function) -> dict[str, str]:
    """Parameters of a view that the framework fills in from the request.

    `@app.get("/ping/<host>")` hands `host` over as the client typed it. One
    declared as an `int`, here or in the route, has been converted already.
    """
    out: dict[str, str] = {}
    fastapi = any(name.partition(".")[0] == "fastapi" for name in module.names.imports)
    for decorator in function.decorator_list:
        if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute):
            continue
        route = _argument(decorator, 0, "path") or keyword(decorator, "rule")
        text = route.value if isinstance(route, ast.Constant) else None
        if decorator.func.attr not in _ROUTES or not isinstance(text, str) or text[:1] not in ("", "/"):
            continue
        converters = {
            in_flask or in_braces: before or after
            for before, in_flask, in_braces, after in _IN_ROUTE.findall(text)
        }
        for name, about in _declared(function).items():
            if converters.get(name, "") not in _TEXT_CONVERTERS:
                continue
            # FastAPI takes any other parameter from the query string, unless a
            # `Depends` supplies it.
            words = {n.id for part in about for n in ast.walk(part) if isinstance(n, ast.Name)}
            typed = "str" in words and words.isdisjoint({"Depends", "Security"})
            if (name in converters and (typed or not about)) or (fastapi and typed):
                out[name] = f"request parameter {name!r}"
    return out


def _declared(function: Function) -> dict[str, list[ast.expr]]:
    """parameter -> its annotation and default, whichever it has."""
    args = function.args
    positional = [*args.posonlyargs, *args.args]
    out = {a.arg: [a.annotation] if a.annotation else [] for a in [*positional, *args.kwonlyargs]}
    for a, default in zip(reversed(positional), reversed(args.defaults), strict=False):
        out[a.arg].append(default)
    for a, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
        if kw_default is not None:
            out[a.arg].append(kw_default)
    return out


#: Where the name in a key ends: `argv[1]`, `self.cmd`.
_ROOT = re.compile(r"[.\[]")


def _nested(tree: ast.Module) -> Iterator[tuple[Function, Function | None]]:
    """Every function with the one it is defined in, outermost first."""
    stack: list[tuple[ast.AST, Function | None]] = [(tree, None)]
    while stack:
        node, enclosing = stack.pop()
        # A `def` is a statement, so only blocks of statements can hold one.
        for block in ("body", "orelse", "finalbody", "handlers", "cases"):
            for child in getattr(node, block, ()):
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    yield child, enclosing
                    stack.append((child, child))
                else:
                    stack.append((child, enclosing))


def taint_module(module: Module, helpers: Helpers | None = None) -> list[Flow]:
    """Untrusted-input-to-sink flows in one file.

    `helpers` summarizes the functions it may call. Without it, only those in
    the same file are known.
    """
    if helpers is None:
        helpers = summarize(module)
    names = module.names
    paths = {node: path for path, nodes in names.functions.items() for node in nodes}
    flows: dict[tuple[int, int, str, str], Flow] = {}

    top = TaintAnalyzer(module, helpers)
    final: dict[Function | None, State] = {None: top.run(module.tree.body)}
    flows.update(top.flows)

    functions = list(_nested(module.tree))
    #: class -> attribute -> label, for attributes a method leaves tainted.
    attributes: dict[str, dict[str, str]] = {}

    def inherited(cls: str) -> dict[str, str]:
        out: dict[str, str] = {}
        for info in lineage(names.classes.get(cls), names.classes):
            for attribute, label in attributes.get(info.path, {}).items():
                out.setdefault(attribute, label)
        return out

    def analyze(function: Function, enclosing: Function | None) -> None:
        path = paths.get(function, "")
        receiver = _receiver(module, path, function)
        cls = path.rpartition(".")[0]
        # A name the function does not bind is the enclosing scope's: `CMD =
        # sys.argv[1]` at the top of the file is still tainted in `main`.
        outer, local = final[enclosing], names.local.get(function, frozenset())
        seed = State(
            {k: v for k, v in outer.tainted.items() if _ROOT.split(k, maxsplit=1)[0] not in local},
            {k: v for k, v in outer.bulk.items() if k.removeprefix("path:") not in local},
        )
        seed.tainted.update(_from_the_url(module, function))
        analyzer = TaintAnalyzer(module, helpers, seed, receiver, inherited(cls) if receiver else {})
        final[function] = analyzer.run(function.body)
        flows.update(analyzer.flows)
        if receiver:
            for name, label in final[function].tainted.items():
                owner, _, attribute = name.partition(".")
                if label and owner == receiver and "." not in attribute:
                    attributes.setdefault(cls, {}).setdefault(attribute, label)

    for function, enclosing in functions:
        analyze(function, enclosing)
    if attributes:
        # `self.cmd = sys.argv[1]` in one method and `os.system(self.cmd)` in
        # another is one of the commonest shapes in real Python. The first pass
        # learned which attributes are tainted; this one uses them.
        for function, enclosing in functions:
            analyze(function, enclosing)
    return sorted(flows.values(), key=lambda f: (f.line, f.column, f.sink, f.source))


def taint(file: str, source: str) -> list[Flow]:
    """Flows in one file on its own. Raises SyntaxError if it does not parse."""
    return taint_module(load(file, source))
