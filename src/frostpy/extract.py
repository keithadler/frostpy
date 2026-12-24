"""Find the capabilities a Python file reaches for.

The rule that makes this usable is the same one frostjs follows: a name only
counts when it really refers to the thing. `import subprocess as sp` makes
`sp.run(...)` a subprocess call; a local variable called `eval` is not the
builtin; `from os import system` makes a bare `system(...)` a shell call.
Anything the analysis cannot resolve is not reported, so a finding is a fact.

`frostpy.names` answers what each expression refers to. This module knows which
of those things are capabilities, and when the code that uses them runs.

Handing a capability to somebody else is using it. `map(os.system, commands)`
never writes `os.system(...)`, and neither does `run = subprocess.run`, but
both have reached for it.
"""

from __future__ import annotations

import ast
import operator
from collections.abc import Callable, Iterable, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import Any

from .names import RETURNS, Paths, dotted
from .source import Module, load


@dataclass(frozen=True)
class Use:
    """One capability use, located in a file."""

    capability: str
    file: str
    line: int
    column: int
    expression: str
    #: True when this runs merely by importing the module, rather than when
    #: some function is called. Importing is not a decision the caller makes
    #: per use, so a network call or a subprocess here is a different and
    #: worse thing than the same call inside a function.
    at_import: bool = False
    end_line: int = 0
    #: Builds a client and connects to nothing yet. Still a use, because it is
    #: how the network gets into a file, but not something that has happened.
    idle: bool = False
    #: Set when `expression` was shortened: identifies all of it.
    digest: str = ""
    #: The function that has to be called for this to run, as `:module.name`.
    #: Empty at module level, and for a use that is only a mention.
    function: str = ""
    #: Calling that function may well not get here: it is in an `if`.
    conditional: bool = False

    def __str__(self) -> str:  # pragma: no cover - convenience only
        when = " [import-time]" if self.at_import else ""
        return f"{self.file}:{self.line}:{self.column}: {self.capability}{when}: {self.expression}"


def _all(capability: str, names: str) -> dict[str, str]:
    return dict.fromkeys(names.split(), capability)


#: module -> {attribute: capability}. `subprocess.run` -> process.subprocess
MODULE_ATTRS: dict[str, dict[str, str]] = {
    # -- running another program
    "subprocess": _all(
        "process.subprocess", "run Popen call check_call check_output getoutput getstatusoutput"
    ),
    "os": {
        **_all("process.system", "system popen startfile"),
        **_all(
            "process.spawn",
            "execl execle execlp execlpe execv execve execvp execvpe "
            "spawnl spawnle spawnlp spawnlpe spawnv spawnve spawnvp spawnvpe "
            "posix_spawn posix_spawnp fork forkpty",
        ),
        **_all("filesystem.open", "open"),
        **_all("filesystem.remove", "remove unlink rmdir removedirs"),
        **_all(
            "filesystem.write",
            "rename renames replace mkdir makedirs link symlink truncate chmod chown mkfifo",
        ),
        **_all("env.read", "getenv getenvb"),
        **_all("env.write", "putenv unsetenv"),
    },
    "pty": _all("process.spawn", "spawn fork"),
    "pexpect": _all("process.spawn", "spawn spawnu run runu"),
    "asyncio": {
        **_all("process.subprocess", "create_subprocess_shell create_subprocess_exec"),
        **_all("network.socket", "open_connection start_server"),
    },
    "asyncio.loop()": {
        **_all("process.subprocess", "subprocess_shell subprocess_exec"),
        **_all("network.socket", "create_connection create_server create_datagram_endpoint sock_connect"),
    },
    "asyncio.subprocess": _all("process.subprocess", "create_subprocess_shell create_subprocess_exec"),
    "anyio": {
        **_all("process.subprocess", "run_process open_process"),
        **_all("network.socket", "connect_tcp create_tcp_listener"),
    },
    "trio": {
        **_all("process.subprocess", "run_process open_process"),
        **_all("network.socket", "open_tcp_stream serve_tcp"),
    },
    # -- reaching off the machine
    "socket": _all(
        "network.socket",
        "socket create_connection create_server getaddrinfo gethostbyname gethostbyname_ex gethostbyaddr",
    ),
    "logging.handlers": {
        **_all("network.socket", "SocketHandler DatagramHandler"),
        **_all("network.http", "HTTPHandler"),
        **_all("network.protocol", "SMTPHandler"),
    },
    "multiprocessing.connection": _all("network.socket", "Client Listener"),
    "socketserver": _all("network.socket", "TCPServer UDPServer ThreadingTCPServer ThreadingUDPServer"),
    "http.server": _all("network.socket", "HTTPServer ThreadingHTTPServer"),
    "wsgiref.simple_server": _all("network.socket", "make_server"),
    "websockets": _all("network.socket", "connect serve"),
    "websocket": _all("network.socket", "create_connection WebSocket WebSocketApp"),
    "requests": _all("network.http", "get options head post put patch delete request Session session"),
    "httpx": _all("network.http", "get options head post put patch delete request stream Client AsyncClient"),
    "aiohttp": _all("network.http", "ClientSession request"),
    "http.client": _all("network.http", "HTTPConnection HTTPSConnection"),
    "urllib3": _all(
        "network.http",
        "request PoolManager ProxyManager HTTPConnectionPool HTTPSConnectionPool connection_from_url",
    ),
    "httplib2": _all("network.http", "Http"),
    "pycurl": _all("network.http", "Curl"),
    "xmlrpc.client": _all("network.http", "ServerProxy"),
    "urllib.request": _all("network.urlopen", "urlopen urlretrieve build_opener URLopener FancyURLopener"),
    "smtplib": _all("network.protocol", "SMTP SMTP_SSL LMTP"),
    "ftplib": _all("network.protocol", "FTP FTP_TLS"),
    "imaplib": _all("network.protocol", "IMAP4 IMAP4_SSL"),
    "poplib": _all("network.protocol", "POP3 POP3_SSL"),
    "nntplib": _all("network.protocol", "NNTP NNTP_SSL"),
    "telnetlib": _all("network.protocol", "Telnet"),
    "paramiko": _all("network.protocol", "SSHClient Transport"),
    # -- the file system
    "shutil": {
        **_all("filesystem.remove", "rmtree"),
        **_all("filesystem.write", "move copy copy2 copyfile copytree chown make_archive unpack_archive"),
    },
    "pathlib.Path()": {
        **_all("filesystem.open", "open read_text read_bytes"),
        **_all(
            "filesystem.write",
            "write_text write_bytes touch mkdir rename replace symlink_to hardlink_to chmod",
        ),
        **_all("filesystem.remove", "unlink rmdir"),
    },
    "tempfile": _all(
        "filesystem.write", "mkstemp mkdtemp NamedTemporaryFile TemporaryFile TemporaryDirectory"
    ),
    "zipfile.ZipFile()": _all("filesystem.write", "extract extractall"),
    "tarfile.TarFile()": _all("filesystem.write", "extract extractall"),
    "codecs": _all("filesystem.open", "open"),
    "gzip": _all("filesystem.open", "open"),
    "bz2": _all("filesystem.open", "open"),
    "lzma": _all("filesystem.open", "open"),
    "io": _all("filesystem.open", "open_code FileIO"),
    # -- building objects from bytes
    "pickle": _all("deserialize.pickle", "load loads Unpickler"),
    "dill": _all("deserialize.pickle", "load loads Unpickler"),
    "cloudpickle": _all("deserialize.pickle", "load loads"),
    "joblib": _all("deserialize.pickle", "load"),
    "pandas": _all("deserialize.pickle", "read_pickle"),
    "torch": _all("deserialize.pickle", "load"),
    "jsonpickle": _all("deserialize.pickle", "decode loads"),
    "marshal": _all("deserialize.marshal", "load loads"),
    "shelve": _all("deserialize.shelve", "open DbfilenameShelf"),
    "yaml": _all("deserialize.yaml", "load load_all unsafe_load unsafe_load_all full_load full_load_all"),
    # -- turning data into code, or choosing it at run time
    "code": _all("codegen.exec", "interact InteractiveConsole InteractiveInterpreter"),
    "importlib": _all("importing.dynamic", "import_module __import__"),
    "importlib.util": _all("importing.dynamic", "spec_from_file_location"),
    "importlib.machinery": _all("importing.dynamic", "SourceFileLoader SourcelessFileLoader"),
    "imp": _all("importing.dynamic", "load_module load_source load_compiled load_dynamic"),
    "runpy": _all("importing.dynamic", "run_module run_path"),
    # -- leaving the interpreter
    "ctypes": _all("native.ctypes", "CDLL PyDLL WinDLL OleDLL LibraryLoader cdll pydll windll oledll"),
    "cffi.FFI()": _all("native.ctypes", "dlopen"),
    "numpy.ctypeslib": _all("native.ctypes", "load_library"),
}

#: Builtins that are a capability when called as themselves.
BUILTINS: dict[str, str] = {
    "eval": "codegen.eval",
    "exec": "codegen.exec",
    "compile": "codegen.compile",
    "open": "filesystem.open",
    "__import__": "importing.dynamic",
}

#: `os.environ[...]` / `os.environ.get(...)` and friends.
ENVIRON_ATTR = {"environ": "env.read", "environb": "env.read"}

#: Methods that change the environment rather than look at it.
ENVIRON_WRITES = frozenset({"update", "setdefault", "pop", "popitem", "clear", "__setitem__", "__delitem__"})
_ENVIRONS = frozenset(f"os.{attr}" for attr in ENVIRON_ATTR)

#: Objects whose every attribute is the capability: `ctypes.cdll.msvcrt` loads
#: a library just by being written down.
_LOADERS = frozenset(f"ctypes.{name}" for name in ("cdll", "pydll", "windll", "oledll"))

#: Starts a shell by definition, with no `shell=True` to look for.
SHELL_ALWAYS = frozenset(
    {
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "asyncio.create_subprocess_shell",
        "asyncio.subprocess.create_subprocess_shell",
        "asyncio.loop().subprocess_shell",
    }
)
#: `["bash", "-c", text]` is a shell as well, started by hand.
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"})

#: `yaml.load(text, Loader=SafeLoader)` is `safe_load` spelled out: it builds
#: plain data and nothing else.
_YAML_TAKES_LOADER = frozenset({"yaml.load", "yaml.load_all"})
_SAFE_LOADERS = frozenset(
    f"yaml.{name}" for name in ("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader")
)

#: Calls that look at a function without running it or passing it on.
_INSPECTS = frozenset(
    f"builtins.{name}"
    for name in [
        "isinstance",
        "issubclass",
        "hasattr",
        "getattr",
        "callable",
        "id",
        "type",
        "repr",
        "str",
        "vars",
        "dir",
        "help",
        "print",
    ]
) | {"functools.wraps", "functools.update_wrapper"}
_INSPECTS_MODULES = ("inspect.", "typing.", "unittest.mock.", "mock.")

#: Calls that run what they are given, so a function passed to one at module
#: level does run on import.
_INVOKES = frozenset(
    {
        "builtins.map",
        "builtins.filter",
        "builtins.sorted",
        "builtins.max",
        "builtins.min",
        "functools.reduce",
        "asyncio.to_thread",
        "threading.Thread",
        "threading.Timer",
        "multiprocessing.Process",
        "_thread.start_new_thread",
        "concurrent.futures.ThreadPoolExecutor().map",
        "concurrent.futures.ThreadPoolExecutor().submit",
        "concurrent.futures.ProcessPoolExecutor().map",
        "concurrent.futures.ProcessPoolExecutor().submit",
        # Not yet, but without being asked.
        "atexit.register",
    }
)


_PLATFORM = frozenset({"sys.platform", "os.name", "platform.system", "platform.machine"})

#: Constructors that open no connection. `socket.socket` and `smtplib.SMTP` do.
_IDLE = frozenset(
    {
        "urllib3.PoolManager",
        "urllib3.ProxyManager",
        "urllib3.HTTPConnectionPool",
        "urllib3.HTTPSConnectionPool",
        "requests.Session",
        "requests.session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
    }
)

_COMPARE: dict[type[ast.cmpop], Callable[[Any, Any], Any]] = {
    ast.Eq: operator.eq,
    ast.NotEq: operator.ne,
    ast.Lt: operator.lt,
    ast.LtE: operator.le,
    ast.Gt: operator.gt,
    ast.GtE: operator.ge,
}


def capability_of(path: str) -> str | None:
    """The capability a dotted path names, if it is one."""
    module, _, attr = path.rpartition(".")
    if module == "pathlib.Path":  # Path.unlink(p) is p.unlink()
        module = "pathlib.Path()"
    if module == "builtins":
        return BUILTINS.get(attr)
    if found := MODULE_ATTRS.get(module, {}).get(attr):
        return found
    if module in _LOADERS:
        return "native.ctypes"
    if path in _ENVIRONS:
        return "env.read"
    if module in _ENVIRONS:
        return "env.write" if attr in ENVIRON_WRITES else "env.read"
    return None


def members_of(module: str) -> list[str]:
    """The capabilities `from <module> import *` brings into scope."""
    names = list(MODULE_ATTRS.get(module, ()))
    if module == "os":
        names += ENVIRON_ATTR
    if module == "builtins":
        names += BUILTINS
    # Not a capability, but what makes one: `Path` in `from pathlib import *`.
    names += [attr for owner, _, attr in (p.rpartition(".") for p in RETURNS) if owner == module]
    if module == "sys":
        names += ["argv", "stdin", "modules"]
    return names


def _is_class(path: str) -> bool:
    """`subprocess.Popen` is a type as well as a way to start a process, so
    naming it in an annotation or an `except` is not a use of it."""
    last = path.rpartition(".")[2]
    return last[:1].isupper() or path == "socket.socket"


#: The "function" that code which importing does not run belongs to.
_NEVER = "<not on import>"


def _is_main_guard(test: ast.AST) -> bool:
    """`__name__ == "__main__"` in either order, and the `!=` inverse is not one.

    `sys.platform != "win32" and __name__ == "__main__"` needs both, so it is one.
    """
    if isinstance(test, ast.BoolOp) and isinstance(test.op, ast.And):
        return any(_is_main_guard(value) for value in test.values)
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    sides = [test.left, test.comparators[0]]
    names = {s.id for s in sides if isinstance(s, ast.Name)}
    literals = {s.value for s in sides if isinstance(s, ast.Constant)}
    return "__name__" in names and "__main__" in literals


def keyword(node: ast.Call, name: str) -> ast.expr | None:
    return next((k.value for k in node.keywords if k.arg == name), None)


def is_zero(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and node.value == 0


def is_true(node: ast.expr | None) -> bool:
    return isinstance(node, ast.Constant) and bool(node.value)


def may_be_true(node: ast.expr | None) -> bool:
    """`shell=sys.platform == "win32"` is a shell on somebody's machine."""
    return node is not None and not (isinstance(node, ast.Constant) and not node.value)


def _wants_shell(node: ast.Call) -> bool:
    """Does this subprocess call hand its command to a shell, or may it?"""
    if may_be_true(keyword(node, "shell")):
        return True
    for unpacked in (k.value for k in node.keywords if k.arg is None):
        if isinstance(unpacked, ast.Dict):
            for key, value in zip(unpacked.keys, unpacked.values, strict=True):
                if isinstance(key, ast.Constant) and key.value == "shell" and may_be_true(value):
                    return True
    command = node.args[0] if node.args else keyword(node, "args")
    if isinstance(command, (ast.List, ast.Tuple)) and len(command.elts) > 2:
        program, flag = (e.value if isinstance(e, ast.Constant) else None for e in command.elts[:2])
        if isinstance(program, str) and isinstance(flag, str):
            name = program.replace("\\", "/").rpartition("/")[2].lower()
            return name in _SHELLS and flag.lower() in {"-c", "-lc", "-ec", "/c", "-command"}
    return False


def loads_safely(node: ast.Call, paths: Paths, module: Module) -> bool:
    """`yaml.load` given a loader that only builds plain data."""
    if not paths & _YAML_TAKES_LOADER:
        return False
    loader = keyword(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
    return _is_safe_loader(module.names.of(loader), module)


def _is_safe_loader(found: Paths, module: Module, depth: int = 0) -> bool:
    """A safe loader, or a subclass of one written in this file."""
    if not found or depth > 8:
        return False
    classes = module.names.classes
    return all(
        p in _SAFE_LOADERS or (p in classes and _is_safe_loader(classes[p].bases, module, depth + 1))
        for p in found
    )


def reached(start: Iterable[str], calls: Mapping[str | None, set[str]]) -> set[str]:
    """Every function that calling these ends up calling."""
    seen: set[str] = set()
    todo = list(start)
    while todo:
        path = todo.pop()
        if path not in seen:
            seen.add(path)
            todo.extend(calls.get(path, ()))
    return seen


class Extractor(ast.NodeVisitor):
    """Walk a resolved module and collect capability uses."""

    def __init__(self, module: Module) -> None:
        self.module = module
        self.names = module.names
        self.found: list[Use] = []
        # How many function bodies deep we are. Zero means this code runs when
        # the module is imported: module level, a class body, a decorator or a
        # default argument all execute at import.
        self.deferred = 0
        self.function: str | None = None
        #: function (None for import time) -> what it calls in this project.
        self.calls: dict[str | None, set[str]] = {}
        #: The same, without the calls a function makes only in some cases.
        #: What a file does for sure when something in it is called.
        self.sure_calls: dict[str | None, set[str]] = {}
        self.conditional = 0
        #: Past a `return`, so whatever follows is for the cases it was not for.
        self.returned = False
        #: Names assigned a Python version test: `PY2 = sys.version_info[0] == 2`.
        self.flags: dict[str, bool] = {}
        self._owners = {node: path for path, nodes in module.names.functions.items() for node in nodes}

    def uses(self) -> list[Use]:
        """Every use, in source order, each reported once."""
        self.visit(self.module.tree)
        # `def setup(): ...` followed by a bare `setup()` runs on import exactly
        # as if the body were written at module level, and hiding a payload one
        # call deep is the first thing anybody would try.
        on_import = reached(self.calls.get(None, ()), self.calls)
        unique: dict[tuple[int, int, str], Use] = {}
        for use in self.found:
            if use.function in on_import:
                use = replace(use, at_import=True)
            unique.setdefault((use.line, use.column, use.capability), use)
        return sorted(unique.values(), key=lambda u: (u.line, u.column, u.capability))

    # -- helpers ---------------------------------------------------------
    def _add(self, capability: str, node: ast.AST, runs: bool = True, idle: bool = False) -> None:
        use = Use(
            capability=capability,
            file=self.module.file,
            line=getattr(node, "lineno", 0),
            column=self.module.column(node),
            expression=self.module.segment(node),
            at_import=runs and self.deferred == 0,
            end_line=getattr(node, "end_lineno", None) or 0,
            idle=idle,
            digest=self.module.digest(node),
            # A mere reference inside a function does not run when the function does.
            function=(self.function or "") if runs and self.deferred else "",
            conditional=self.conditional > 0 or self.returned,
        )
        self.found.append(use)

    def _capabilities(self, paths: Iterable[str]) -> list[str]:
        return sorted({c for c in map(capability_of, paths) if c})

    def _visit_receiver(self, node: ast.expr) -> None:
        """Visit under `a.b.c` without counting `a.b` as a second use."""
        while isinstance(node, ast.Attribute):
            node = node.value
        if not isinstance(node, ast.Name):
            self.visit(node)

    # -- when does this run? ----------------------------------------------
    def _visit_function(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # Decorators and default arguments are evaluated where the `def` is,
        # so they keep the current deferral; only the body is deferred.
        for decorator in node.decorator_list:
            self._visit_decorator(decorator)
            if not self.names.of(decorator).isdisjoint(_INVOKES) and node in self._owners:
                self._record_call(frozenset({self._owners[node]}))
        self._visit_defaults(node.args)
        for arg in ast.walk(node.args):
            if isinstance(arg, ast.arg) and arg.annotation:
                self._visit_type(arg.annotation)
        if node.returns:
            self._visit_type(node.returns)
        outer = self.function
        # A function defined where importing never gets to is not the one that
        # code elsewhere calls by that name. six defines `exec_` twice.
        if outer != _NEVER:
            self.function = self._owners.get(node, outer)
        around = self.conditional, self.returned
        self.conditional, self.returned = 0, False
        self.deferred += 1
        for statement in node.body:
            self.visit(statement)
        self.deferred -= 1
        self.conditional, self.returned = around
        self.function = outer

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def _visit_decorator(self, node: ast.expr) -> None:
        """`@name` calls `name`, so a bare decorator is a call and not a mention."""
        paths = self.names.of(node)
        self._record_call(paths)
        if isinstance(node, (ast.Name, ast.Attribute)) and (found := self._capabilities(paths)):
            for capability in found:
                self._add(capability, node)
            return
        self.visit(node)

    def _visit_defaults(self, args: ast.arguments) -> None:
        for default in [*args.defaults, *args.kw_defaults]:
            if default is not None:
                self.visit(default)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self._visit_decorator(decorator)
        for base in node.bases:
            # Subclassing an Unpickler is how you get one, whatever it is called.
            if found := self._capabilities(self.names.of(base)):
                for capability in found:
                    self._add(capability, base, runs=False)
            else:
                self._visit_type(base)
            self._record_call(frozenset(f"{p}.__init_subclass__" for p in self.names.of(base)))
        for kw in node.keywords:
            self.visit(kw.value)
        for statement in node.body:
            self.visit(statement)

    def _visit_with(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            for method in ("__enter__", "__exit__", "__aenter__", "__aexit__"):
                self._record_call(frozenset(f"{p}.{method}" for p in self.names.of(item.context_expr)))
        self.generic_visit(node)

    visit_With = _visit_with
    visit_AsyncWith = _visit_with

    def visit_If(self, node: ast.If) -> None:
        """`if __name__ == "__main__":` never runs on import.

        Its body is module level and so looks like import-time code, but it
        only executes when the file is run as a script. Counting it as
        import-time behavior means reporting every CLI entry point in the
        index; fonttools' `eval` under such a guard was exactly that.
        """
        self.visit(node.test)
        version = self._on_python_3(node.test)
        platform = self._asks_for_platform(node.test)
        before = self.returned
        with self._perhaps(self.deferred > 0 and not platform):
            self._visit_block(node.body, _is_main_guard(node.test) or version is False)
            self._visit_block(node.orelse, version is True)
        if platform:
            self.returned = before

    def _asks_for_platform(self, test: ast.expr) -> bool:
        """`if sys.platform == "win32":` is true for somebody, and false for
        somebody, whatever else is going on."""
        if isinstance(test, ast.BoolOp):
            each = map(self._asks_for_platform, test.values)
            return all(each) if isinstance(test.op, ast.And) else any(each)
        return any(not self.names.of(n).isdisjoint(_PLATFORM) for n in ast.walk(test))

    def visit_Return(self, node: ast.Return) -> None:
        self.generic_visit(node)
        self.returned = True

    @contextmanager
    def _perhaps(self, unsure: bool = True) -> Iterator[None]:
        """Code in here runs in some cases only."""
        self.conditional += unsure
        yield
        self.conditional -= unsure

    def visit_While(self, node: ast.While) -> None:
        self.visit(node.test)
        with self._perhaps(not is_true(node.test)):
            for statement in [*node.body, *node.orelse]:
                self.visit(statement)

    def visit_IfExp(self, node: ast.IfExp) -> None:
        self.visit(node.test)
        with self._perhaps():
            self.visit(node.body)
            self.visit(node.orelse)

    def visit_BoolOp(self, node: ast.BoolOp) -> None:
        self.visit(node.values[0])
        with self._perhaps():
            for value in node.values[1:]:
                self.visit(value)

    def visit_match_case(self, node: ast.match_case) -> None:
        with self._perhaps():
            self.generic_visit(node)

    def _visit_block(self, body: list[ast.stmt], never: bool) -> None:
        """Statements at this level, which importing the file may never reach."""
        outer = self.function
        never = never and outer is None
        if never:
            self.function = _NEVER
        self.deferred += never
        for statement in body:
            self.visit(statement)
        self.deferred -= never
        self.function = outer

    def _on_python_3(self, test: ast.expr) -> bool | None:
        """What a version test says on every Python 3, or None if it depends.

        Half of PyPI still ships a branch for Python 2, usually through a copy
        of six, and that branch is where the `exec` is.
        """
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            inner = self._on_python_3(test.operand)
            return None if inner is None else not inner
        if isinstance(test, (ast.Name, ast.Attribute)):
            paths = self.names.of(test)
            if paths and paths <= {"six.PY2", "six.PY3"} and len(paths) == 1:
                return "six.PY3" in paths
            return self.flags.get(test.id) if isinstance(test, ast.Name) else None
        if not isinstance(test, ast.Compare) or len(test.ops) != 1:
            return None
        compare, left, major = _COMPARE.get(type(test.ops[0])), test.left, False
        if (isinstance(left, ast.Subscript) and is_zero(left.slice)) or (
            isinstance(left, ast.Attribute) and left.attr == "major"
        ):
            left, major = left.value, True
        if compare is None or "sys.version_info" not in self.names.of(left):
            return None
        try:
            wanted = ast.literal_eval(test.comparators[0])
            oldest, newest = (3 if major else version for version in ((3, 0), (3, 99)))
            answers = {compare(oldest, wanted), compare(newest, wanted)}
        except (TypeError, ValueError):
            return None
        return answers.pop() if len(answers) == 1 else None

    def _bound_once(self, name: str) -> bool:
        times = 0
        for node in ast.walk(self.module.tree):
            if isinstance(node, ast.Name) and node.id == name:
                times += not isinstance(node.ctx, ast.Load)
            elif isinstance(node, ast.alias):
                times += (node.asname or node.name) in (name, "*")
        return times == 1

    def visit_Lambda(self, node: ast.Lambda) -> None:
        self._visit_defaults(node.args)
        outer = self.function
        if self.deferred == 0:
            self.function = "<lambda>"
        self.deferred += 1
        self.visit(node.body)
        self.deferred -= 1
        self.function = outer

    # -- places where naming a thing is not using it ----------------------
    def _visit_type(self, node: ast.expr | None) -> None:
        """An annotation or a base class: a call inside one runs, a name does not."""
        todo: list[ast.AST] = [node] if node else []
        while todo:
            child = todo.pop()
            if isinstance(child, ast.Call):
                self.visit(child)
            else:
                todo.extend(ast.iter_child_nodes(child))

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        self._visit_type(node.annotation)
        self._visit_target(node.target)
        if node.value is not None:
            self.visit(node.value)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        self._visit_type(node.type)
        with self._perhaps():
            for statement in node.body:
                self.visit(statement)

    def visit_Compare(self, node: ast.Compare) -> None:
        sides = [node.left, *node.comparators]
        while sides:
            side = sides.pop()
            if isinstance(side, (ast.Tuple, ast.List, ast.Set)):  # hook in (open, print)
                sides.extend(side.elts)
                continue
            # `if hook is open` compares; `x in os.environ` reads.
            if self.names.of(side) & _ENVIRONS or not isinstance(side, (ast.Name, ast.Attribute)):
                self.visit(side)

    # -- writing the environment ------------------------------------------
    def _visit_target(self, target: ast.expr) -> None:
        if isinstance(target, ast.Subscript) and self.names.of(target.value) & _ENVIRONS:
            self._add("env.write", target)
            self._visit_receiver(target.value)
            self.visit(target.slice)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for element in target.elts:
                self._visit_target(element)
        elif isinstance(target, ast.Attribute):
            if self.names.of(target) & _ENVIRONS:
                self._add("env.write", target)
            self.visit(target.value)
        else:
            self.visit(target)

    def visit_Assign(self, node: ast.Assign) -> None:
        if self.function is None and (flag := self._on_python_3(node.value)) is not None:
            names = [t.id for t in node.targets if isinstance(t, ast.Name)]
            # Set again anywhere, it is no longer an answer to that question.
            self.flags.update({name: flag for name in names if self._bound_once(name)})
        for target in node.targets:
            self._visit_target(target)
        self.visit(node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self._visit_target(node.target)
        self.visit(node.value)

    def visit_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            self._visit_target(target)

    # -- the interesting nodes -------------------------------------------
    def _record_call(self, paths: Paths) -> None:
        """Remember calls to anything defined in this project. Whether that is
        a function or a class can depend on another file, so both are noted."""
        caller = self.function if self.deferred else None
        called: set[str] = set()
        for path in paths:
            if path.startswith(":"):
                path = path.replace("().", ".")
                called.update((path, f"{path}.__new__", f"{path}.__init__"))
                if path.endswith(".start"):  # a Thread of their own making
                    called.add(path.removesuffix("start") + "run")
        self.calls.setdefault(caller, set()).update(called)
        if not self.conditional and not self.returned:
            self.sure_calls.setdefault(caller, set()).update(called)

    def visit_Call(self, node: ast.Call) -> None:
        paths = self.names.of(node.func)
        # A string has a `replace` too, and that is the one that takes two.
        text = "pathlib.Path().replace" in paths and len(node.args) > 1
        if text:
            paths = frozenset()
        self._record_call(paths)
        found = self._capabilities(paths)
        only_data = "torch.load" in paths and is_true(keyword(node, "weights_only"))
        if only_data or loads_safely(node, paths, self.module):
            self._visit_receiver(node.func)
            self._visit_arguments(node, paths)
            return
        if any(p in SHELL_ALWAYS for p in paths) or ("process.subprocess" in found and _wants_shell(node)):
            # The string goes to a shell, whichever function carried it there.
            found.append("process.system")
        if "numpy.load" in paths and is_true(keyword(node, "allow_pickle")):
            found.append("deserialize.pickle")
        for capability in found:
            self._add(capability, node, idle=bool(paths) and paths <= _IDLE)
        if found or text or not isinstance(node.func, (ast.Name, ast.Attribute)):
            self._visit_receiver(node.func)
        else:
            self.visit(node.func)
        if "functools.partial" in paths and node.args and may_be_true(keyword(node, "shell")):
            if "process.subprocess" in self._capabilities(self.names.of(node.args[0])):
                self._add("process.system", node, runs=False)
        if not found and "builtins.getattr" in paths:
            # `getattr(os, "system")`, handed on or called later.
            for capability in self._capabilities(self.names.of(node)):
                self._add(capability, node, runs=False)
        self._visit_arguments(node, paths)

    def _visit_arguments(self, node: ast.Call, paths: Paths) -> None:
        looks_only = any(p in _INSPECTS or p.startswith(_INSPECTS_MODULES) for p in paths)
        invokes = not paths.isdisjoint(_INVOKES)
        for argument in [*node.args, *[k.value for k in node.keywords]]:
            if invokes:
                self._record_call(self.names.of(argument))
                if isinstance(argument, ast.Lambda):
                    self._visit_defaults(argument.args)
                    self.visit(argument.body)
                    continue
            if isinstance(argument, (ast.Name, ast.Attribute)) and not self.names.of(argument) & _ENVIRONS:
                if looks_only:
                    self._visit_receiver(argument)
                    continue
                prepared = "functools.partial" in paths and argument is node.args[0]
                self._reference(argument, runs=invokes, types_too=prepared)
            else:
                self.visit(argument)

    def _reference(self, node: ast.expr, runs: bool = False, types_too: bool = False) -> None:
        """A capability named but not called: assigned, passed on or returned."""
        paths = self.names.of(node)
        if not types_too:
            paths = frozenset(p for p in paths if not _is_class(p))
        if isinstance(node, ast.Name):
            # `kernel32 = windll.kernel32` loaded the library, and was reported.
            # Every later mention of `kernel32` is not another load.
            paths = frozenset(p for p in paths if p.rpartition(".")[0] not in _LOADERS)
        found = self._capabilities(paths)
        for capability in found:
            # Touching os.environ or ctypes.cdll is itself the use.
            touched = any(self._is_object(p) for p in paths)
            self._add(capability, node, runs=runs or touched)
        if found:
            self._visit_receiver(node)
        elif isinstance(node, ast.Attribute):
            self.visit(node.value)

    @staticmethod
    def _is_object(path: str) -> bool:
        return any(path == o or path.startswith(o + ".") for o in _ENVIRONS | _LOADERS)

    def visit_Name(self, node: ast.Name) -> None:
        if isinstance(node.ctx, ast.Load):
            self._reference(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        if not isinstance(node.ctx, ast.Load):
            self.visit(node.value)
            return
        # `open.__doc__` and `subprocess.run.__name__` only look.
        if node.attr.startswith("__") and dotted(node):
            return
        self._reference(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        # `Popen[bytes]` is a type; `os.environ["X"]` is a read.
        self.visit(node.value)
        self.visit(node.slice)


def extract_module(module: Module) -> list[Use]:
    return Extractor(module).uses()


def extract(file: str, source: str) -> list[Use]:
    """Capability uses in one Python source file. Raises SyntaxError if unparseable."""
    return extract_module(load(file, source))


def triggers() -> Iterator[tuple[str, str]]:
    """(capability, dotted path) for everything recognized, for the docs."""
    for name, capability in BUILTINS.items():
        yield capability, name
    for attr, capability in ENVIRON_ATTR.items():
        yield capability, f"os.{attr}"
    for module, table in MODULE_ATTRS.items():
        for attr, capability in table.items():
            yield capability, f"{module.replace('()', '')}.{attr}"
