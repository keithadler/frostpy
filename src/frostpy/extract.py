"""Find the capabilities a Python file reaches for.

The rule that makes this usable is the same one frostjs follows: a name only
counts when it really refers to the thing. `import subprocess as sp` makes
`sp.run(...)` a subprocess call; a local variable called `eval` is not the
builtin; `from os import system` makes a bare `system(...)` a shell call.
Anything the analysis cannot resolve is not reported, so a finding is a fact.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass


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

    def __str__(self) -> str:  # pragma: no cover - convenience only
        when = " [import-time]" if self.at_import else ""
        return f"{self.file}:{self.line}:{self.column}: {self.capability}{when}: {self.expression}"


#: module -> {attribute: capability}. `subprocess.run` -> process.subprocess
MODULE_ATTRS: dict[str, dict[str, str]] = {
    "subprocess": {
        "run": "process.subprocess",
        "Popen": "process.subprocess",
        "call": "process.subprocess",
        "check_call": "process.subprocess",
        "check_output": "process.subprocess",
        "getoutput": "process.subprocess",
        "getstatusoutput": "process.subprocess",
    },
    "os": {
        "system": "process.system",
        "popen": "process.system",
        "execv": "process.spawn",
        "execve": "process.spawn",
        "execvp": "process.spawn",
        "spawnv": "process.spawn",
        "spawnve": "process.spawn",
        "spawnl": "process.spawn",
        "fork": "process.spawn",
        "remove": "filesystem.remove",
        "unlink": "filesystem.remove",
        "rmdir": "filesystem.remove",
        "removedirs": "filesystem.remove",
        "getenv": "env.read",
        "putenv": "env.write",
        "unsetenv": "env.write",
    },
    "shutil": {
        "rmtree": "filesystem.remove",
        "move": "filesystem.write",
        "copy": "filesystem.write",
        "copy2": "filesystem.write",
        "copytree": "filesystem.write",
    },
    "pickle": {
        "load": "deserialize.pickle",
        "loads": "deserialize.pickle",
        "Unpickler": "deserialize.pickle",
    },
    "cPickle": {"load": "deserialize.pickle", "loads": "deserialize.pickle"},
    "dill": {"load": "deserialize.pickle", "loads": "deserialize.pickle"},
    "marshal": {"load": "deserialize.marshal", "loads": "deserialize.marshal"},
    "shelve": {"open": "deserialize.shelve"},
    "yaml": {"load": "deserialize.yaml", "load_all": "deserialize.yaml", "unsafe_load": "deserialize.yaml"},
    "socket": {"socket": "network.socket", "create_connection": "network.socket"},
    "requests": {
        "get": "network.http",
        "post": "network.http",
        "put": "network.http",
        "patch": "network.http",
        "delete": "network.http",
        "head": "network.http",
        "request": "network.http",
        "Session": "network.http",
    },
    "httpx": {
        "get": "network.http",
        "post": "network.http",
        "put": "network.http",
        "patch": "network.http",
        "delete": "network.http",
        "request": "network.http",
        "stream": "network.http",
        "Client": "network.http",
        "AsyncClient": "network.http",
    },
    "aiohttp": {"ClientSession": "network.http", "request": "network.http"},
    "urllib.request": {"urlopen": "network.urlopen", "urlretrieve": "network.urlopen"},
    "asyncio": {
        "create_subprocess_shell": "process.subprocess",
        "create_subprocess_exec": "process.subprocess",
        "open_connection": "network.socket",
        "start_server": "network.socket",
    },
    "anyio": {"run_process": "process.subprocess", "open_process": "process.subprocess"},
    "trio": {"run_process": "process.subprocess", "open_process": "process.subprocess"},
    "importlib": {"import_module": "importing.dynamic"},
    "ctypes": {"CDLL": "native.ctypes", "WinDLL": "native.ctypes", "cdll": "native.ctypes"},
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


def _dotted(node: ast.AST) -> str | None:
    """`a.b.c` as a string, or None if it is not a plain dotted name."""
    parts: list[str] = []
    cur = node
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if not isinstance(cur, ast.Name):
        return None
    parts.append(cur.id)
    return ".".join(reversed(parts))


def _is_main_guard(test: ast.AST) -> bool:
    """`__name__ == "__main__"` in either order, and the `!=` inverse is not one."""
    if not isinstance(test, ast.Compare) or len(test.ops) != 1:
        return False
    if not isinstance(test.ops[0], ast.Eq):
        return False
    sides = [test.left, test.comparators[0]]
    names = {s.id for s in sides if isinstance(s, ast.Name)}
    literals = {s.value for s in sides if isinstance(s, ast.Constant)}
    return "__name__" in names and "__main__" in literals


class _Scopes:
    """Names bound locally, so a shadowed builtin or module is not reported."""

    def __init__(self) -> None:
        self.stack: list[set[str]] = [set()]

    def push(self) -> None:
        self.stack.append(set())

    def pop(self) -> None:
        self.stack.pop()

    def bind(self, name: str) -> None:
        self.stack[-1].add(name)

    def shadowed(self, name: str) -> bool:
        return any(name in frame for frame in self.stack)


class Extractor(ast.NodeVisitor):
    """Walk a module and collect capability uses."""

    def __init__(self, file: str, source: str) -> None:
        self.file = file
        self.lines = source.splitlines()
        self.uses: list[Use] = []
        # alias -> canonical module name, e.g. {"sp": "subprocess"}
        self.modules: dict[str, str] = {}
        # alias -> (module, attribute), e.g. {"system": ("os", "system")}
        self.from_imports: dict[str, tuple[str, str]] = {}
        #: (local name, relative level, module, original name) for every
        #: from-import, including relative ones. Used for cross-file analysis.
        self.local_imports: list[tuple[str, int, str, str]] = []
        self.scopes = _Scopes()
        # How many function bodies deep we are. Zero means this code runs when
        # the module is imported: module level, a class body, a decorator or a
        # default argument all execute at import.
        self.deferred = 0

    # -- helpers ---------------------------------------------------------
    def _expr(self, node: ast.AST) -> str:
        try:
            text = ast.get_source_segment("\n".join(self.lines), node)
        except Exception:  # pragma: no cover - defensive
            text = None
        if not text:
            text = getattr(node, "id", None) or type(node).__name__
        return " ".join(str(text).split())[:100]

    def _add(self, capability: str, node: ast.AST) -> None:
        self.uses.append(
            Use(
                capability=capability,
                file=self.file,
                line=getattr(node, "lineno", 0),
                column=getattr(node, "col_offset", 0),
                expression=self._expr(node),
                at_import=self.deferred == 0,
            )
        )

    # -- imports ---------------------------------------------------------
    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            if alias.asname:
                # `import urllib.request as r` binds r to the full module.
                self.modules[alias.asname] = alias.name
            else:
                # `import urllib.request` binds only `urllib`; the rest of the
                # dotted path is written out at the call site, so the root must
                # map to the root or `urllib.request.urlopen` resolves wrongly.
                root = alias.name.split(".")[0]
                self.modules[root] = root
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        # Record every from-import with its relative level, so a whole-project
        # pass can resolve `from .utils import run` to the file that defines
        # it. This is separate from `from_imports`, which is only about
        # recognising the standard library.
        for alias in node.names:
            self.local_imports.append((alias.asname or alias.name, node.level, module, alias.name))
        if node.level:  # relative import: not a stdlib capability
            self.generic_visit(node)
            return
        for alias in node.names:
            local = alias.asname or alias.name
            # `from os import system` -> system() is os.system
            self.from_imports[local] = (module, alias.name)
            # `from urllib import request` -> request.urlopen(...)
            self.modules.setdefault(local, f"{module}.{alias.name}")
        self.generic_visit(node)

    # -- scopes ----------------------------------------------------------
    def _visit_function(self, node: ast.AST) -> None:
        # Decorators and default arguments are evaluated where the `def` is,
        # so they keep the current deferral; only the body is deferred.
        for decorator in node.decorator_list:  # type: ignore[attr-defined]
            self.visit(decorator)
        args = node.args  # type: ignore[attr-defined]
        for default in [*args.defaults, *[d for d in args.kw_defaults if d is not None]]:
            self.visit(default)
        self.scopes.push()
        for arg in ast.walk(args):
            if isinstance(arg, ast.arg):
                self.scopes.bind(arg.arg)
        self.deferred += 1
        for statement in node.body:  # type: ignore[attr-defined]
            self.visit(statement)
        self.deferred -= 1
        self.scopes.pop()

    visit_FunctionDef = _visit_function  # type: ignore[assignment]
    visit_AsyncFunctionDef = _visit_function  # type: ignore[assignment]

    def visit_If(self, node: ast.If) -> None:
        """`if __name__ == "__main__":` never runs on import.

        Its body is module level and so looks like import-time code, but it
        only executes when the file is run as a script. Counting it as
        import-time behaviour means reporting every CLI entry point in the
        index; fonttools' `eval` under such a guard was exactly that.
        """
        if _is_main_guard(node.test):
            self.visit(node.test)
            self.deferred += 1
            for statement in node.body:
                self.visit(statement)
            self.deferred -= 1
            for statement in node.orelse:
                self.visit(statement)
            return
        self.generic_visit(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]:
            self.visit(default)
        self.scopes.push()
        for arg in ast.walk(node.args):
            if isinstance(arg, ast.arg):
                self.scopes.bind(arg.arg)
        self.deferred += 1
        self.visit(node.body)
        self.deferred -= 1
        self.scopes.pop()

    def visit_Assign(self, node: ast.Assign) -> None:
        for target in node.targets:
            for sub in ast.walk(target):
                if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                    # A name assigned a module alias keeps pointing at it.
                    if not (isinstance(node.value, ast.Name) and node.value.id in self.modules):
                        self.scopes.bind(sub.id)
        self.generic_visit(node)

    # -- the interesting nodes -------------------------------------------
    def _module_of(self, name: str) -> str | None:
        """Canonical module for an alias, if it is a module and not shadowed."""
        if self.scopes.shadowed(name):
            return None
        return self.modules.get(name)

    def visit_Call(self, node: ast.Call) -> None:
        func = node.func
        # bare name: eval(...), exec(...), open(...), or `from x import y`
        if isinstance(func, ast.Name):
            name = func.id
            if not self.scopes.shadowed(name):
                if name in self.from_imports:
                    module, attr = self.from_imports[name]
                    cap = MODULE_ATTRS.get(module, {}).get(attr)
                    if cap:
                        self._add(cap, node)
                elif name in BUILTINS:
                    self._add(BUILTINS[name], node)
        # dotted: sp.run(...), os.system(...), urllib.request.urlopen(...)
        elif isinstance(func, ast.Attribute):
            dotted = _dotted(func)
            if dotted:
                head, _, attr = dotted.rpartition(".")
                cap = self._capability_for(head, attr)
                if cap:
                    self._add(cap, node)
        self.generic_visit(node)

    def _capability_for(self, head: str, attr: str) -> str | None:
        """Capability for `head.attr`, resolving aliases through imports."""
        if not head:
            return None
        root, _, rest = head.partition(".")
        module = self._module_of(root)
        if module is None:
            return None
        full = f"{module}.{rest}" if rest else module
        table = MODULE_ATTRS.get(full)
        if table and attr in table:
            return table[attr]
        # os.environ.get(...) -> env.read
        if full == "os" and rest == "" and attr in ENVIRON_ATTR:
            return ENVIRON_ATTR[attr]
        if module == "os" and rest == "environ":
            return "env.read"
        return None

    def visit_Attribute(self, node: ast.Attribute) -> None:
        # `os.environ[...]` as a value, not a call.
        dotted = _dotted(node)
        if dotted:
            head, _, attr = dotted.rpartition(".")
            if attr in ENVIRON_ATTR and self._module_of(head) == "os":
                self._add(ENVIRON_ATTR[attr], node)
        self.generic_visit(node)


def extract(file: str, source: str) -> list[Use]:
    """Capability uses in one Python source file. Raises SyntaxError if unparseable."""
    tree = ast.parse(source, filename=file)
    ex = Extractor(file, source)
    ex.visit(tree)
    return ex.uses
