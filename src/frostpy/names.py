"""What does a name refer to?

Everything frostpy says rests on this answer. `run(cmd)` is a subprocess call
if `run` came from `from subprocess import run`, and it is nobody's business if
it is a parameter, a loop variable or a function defined ten lines up. So this
module walks a file the way Python would bind it and records, for each
expression, the dotted path it can refer to: `sp.run` is `subprocess.run`,
`Path(x) / "y"` is an instance of `pathlib.Path`, `getattr(os, "system")` is
`os.system`.

The rules are Python's own:

* a name assigned anywhere in a function is local to all of it;
* a class body is not an enclosing scope for its methods;
* a function body runs later, so it sees every binding its module makes, even
  one written below it;
* branches merge. After `try: import yaml` / `except ImportError: yaml = None`
  the name may be the module, so it is treated as the module.

Straight-line rebinding replaces: after `os = Thing()` the name is a `Thing`.
Anything that cannot be resolved has no path, and nothing is claimed about it.

Paths that start with `:` are the project's own code (`:pkg.utils.run`), so a
local module called `subprocess.py` is never mistaken for the real one.
"""

from __future__ import annotations

import ast
import builtins
import sys
from collections import deque
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field

Paths = frozenset[str]
NOTHING: Paths = frozenset()

BUILTIN_NAMES: frozenset[str] = frozenset(dir(builtins)) | {"raw_input", "unicode"}

#: Different spellings of the same module or class. `posix` really is what `os`
#: re-exports, and `six.moves` exists to rename the standard library.
ALIASES: dict[str, str] = {
    "__builtin__": "builtins",
    "_io.open": "builtins.open",
    "_pickle": "pickle",
    "_socket": "socket",
    "aiohttp.client.ClientSession": "aiohttp.ClientSession",
    "cPickle": "pickle",
    "io.open": "builtins.open",
    "nt": "os",
    "paramiko.client.SSHClient": "paramiko.SSHClient",
    "pathlib.PosixPath": "pathlib.Path",
    "pathlib.WindowsPath": "pathlib.Path",
    "posix": "os",
    "requests.api": "requests",
    "requests.sessions.Session": "requests.Session",
    "requests.sessions.session": "requests.session",
    "six.moves.builtins": "builtins",
    "six.moves.cPickle": "pickle",
    "six.moves.http_client": "http.client",
    "six.moves.input": "builtins.input",
    "six.moves.urllib.request": "urllib.request",
    "socket._socket": "socket",
    "urllib3.connectionpool.HTTPConnectionPool": "urllib3.HTTPConnectionPool",
    "urllib3.connectionpool.HTTPSConnectionPool": "urllib3.HTTPSConnectionPool",
    "urllib3.poolmanager.PoolManager": "urllib3.PoolManager",
    "urllib3.poolmanager.ProxyManager": "urllib3.ProxyManager",
}
_ALIAS_ROOTS = {alias.partition(".")[0] for alias in ALIASES}

_PATH = "pathlib.Path()"

#: What calling something gives back, for the few objects worth following.
#: `Path("x")` is an instance, and so is `Path("x").resolve()`.
RETURNS: dict[str, str] = {
    "pathlib.Path": _PATH,
    "pathlib.Path.cwd": _PATH,
    "pathlib.Path.home": _PATH,
    **{
        f"{_PATH}.{method}": _PATH
        for method in (
            "absolute",
            "expanduser",
            "joinpath",
            "readlink",
            "relative_to",
            "rename",
            "replace",
            "resolve",
            "with_name",
            "with_stem",
            "with_suffix",
        )
    },
    "requests.Session": "requests.Session()",
    "requests.session": "requests.Session()",
    "httpx.Client": "httpx.Client()",
    "httpx.AsyncClient": "httpx.AsyncClient()",
    "aiohttp.ClientSession": "aiohttp.ClientSession()",
    "socket.socket": "socket.socket()",
    "socket.create_connection": "socket.socket()",
    "jinja2.Environment": "jinja2.Environment()",
    "urllib.request.Request": "urllib.request.Request()",
    "cffi.FFI": "cffi.FFI()",
    "zipfile.ZipFile": "zipfile.ZipFile()",
    "tarfile.open": "tarfile.TarFile()",
    "tarfile.TarFile": "tarfile.TarFile()",
    "concurrent.futures.ThreadPoolExecutor": "concurrent.futures.ThreadPoolExecutor()",
    "concurrent.futures.ProcessPoolExecutor": "concurrent.futures.ProcessPoolExecutor()",
    "asyncio.get_event_loop": "asyncio.loop()",
    "asyncio.get_running_loop": "asyncio.loop()",
    "asyncio.new_event_loop": "asyncio.loop()",
    # A collection of something is written with `[]`: these give many paths.
    **{f"{_PATH}.{method}": f"{_PATH}[]" for method in ("glob", "rglob", "iterdir")},
}

#: Calls that give back what was in the collection they were given.
_SAME_ITEMS = frozenset(
    f"builtins.{name}" for name in ("frozenset", "iter", "list", "reversed", "set", "sorted", "tuple")
)
_ONE_ITEM = frozenset(f"builtins.{name}" for name in ("max", "min", "next"))
#: Annotations for a collection of whatever is in the brackets.
_COLLECTION_TYPES = frozenset(
    [
        *(f"builtins.{name}" for name in ("frozenset", "list", "set", "tuple")),
        *(f"typing.{name}" for name in ("FrozenSet", "List", "Set", "Tuple")),
        *(
            f"{module}.{name}"
            for module in ("typing", "collections.abc")
            for name in ("Collection", "Generator", "Iterable", "Iterator", "Sequence")
        ),
    ]
)
#: Annotations that wrap a type and leave it the same: `Annotated[Path, ...]`.
_WRAPPER_TYPES = frozenset(
    f"{module}.{name}"
    for module in ("typing", "typing_extensions")
    for name in ("Annotated", "ClassVar", "Final", "Required", "NotRequired")
)

#: Attributes of an instance that are themselves instances.
ATTRIBUTES: dict[str, str] = {f"{_PATH}.parent": _PATH}

#: Classes whose annotation says what a parameter is: `def f(p: Path)`.
ANNOTATABLE: frozenset[str] = frozenset(
    {
        "pathlib.Path",
        "requests.Session",
        "httpx.Client",
        "httpx.AsyncClient",
        "aiohttp.ClientSession",
        "socket.socket",
        "jinja2.Environment",
    }
)

FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_COMPREHENSIONS = (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)


def canonical(path: str) -> str:
    """The one spelling a path is known by: `posix.system` is `os.system`."""
    if path.partition(".")[0] not in _ALIAS_ROOTS:
        return path
    head = path
    while head:
        if head in ALIASES:
            return ALIASES[head] + path[len(head) :]
        head = head.rpartition(".")[0]
    return path


def dotted(node: ast.AST) -> str | None:
    """`a.b.c` as written, or None if the expression is not a plain dotted name."""
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return ".".join(reversed(parts))


def bindings(
    body: Iterable[ast.AST], walrus: bool = True
) -> tuple[set[str], list[ast.Global | ast.Nonlocal]]:
    """Every name these statements bind in their own scope, and the names they
    declare to belong to another one.

    Does not descend into nested functions or classes, whose names are theirs.
    A comprehension keeps its loop variables, but a walrus inside one binds in
    the enclosing scope. A caller that knows the file has no walrus can say so,
    and expressions, which are most of a tree, are then not searched for one.
    """
    out: set[str] = set()
    declared: list[ast.Global | ast.Nonlocal] = []
    stack: list[ast.AST] = list(body)
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            out.add(node.name)
            continue
        if isinstance(node, ast.Lambda):
            continue
        if isinstance(node, _COMPREHENSIONS):
            out.update(n.target.id for n in ast.walk(node) if isinstance(n, ast.NamedExpr))
            continue
        if isinstance(node, ast.Name):
            if not isinstance(node.ctx, ast.Load):
                out.add(node.id)
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            out.update(a.asname or a.name.partition(".")[0] for a in node.names if a.name != "*")
            continue
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            declared.append(node)
            continue
        if isinstance(node, (ast.ExceptHandler, ast.MatchAs, ast.MatchStar)) and node.name:
            out.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            out.add(node.rest)
        for child in ast.iter_child_nodes(node):
            target = isinstance(getattr(child, "ctx", None), (ast.Store, ast.Del))
            if walrus or target or not isinstance(child, ast.expr):
                stack.append(child)
    return out - {name for node in declared for name in node.names}, declared


def parameters(node: FunctionNode) -> list[ast.arg]:
    """Named parameters in call order: positional first, then keyword-only."""
    return [*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs]


def _all_parameters(args: ast.arguments) -> Iterator[ast.arg]:
    yield from (*args.posonlyargs, *args.args, *args.kwonlyargs)
    if args.vararg:
        yield args.vararg
    if args.kwarg:
        yield args.kwarg


@dataclass
class Scope:
    """One namespace: a module, a class body, a function or a comprehension."""

    kind: str
    parent: Scope | None = None
    #: What each name refers to right now, at this point in the walk.
    names: dict[str, Paths] = field(default_factory=dict)
    #: Everything each name has ever referred to. A function body runs later,
    #: so this is what it may see.
    ever: dict[str, Paths] = field(default_factory=dict)
    #: Function scopes only: names local to the whole body.
    local: frozenset[str] = frozenset()
    #: Names declared `global` or `nonlocal`, and the scope they belong to.
    elsewhere: dict[str, Scope] = field(default_factory=dict)
    #: The class this scope is the body of, or a method of.
    cls: ClassInfo | None = None
    #: A method's name for its instance or class, usually `self`.
    receiver: str | None = None
    qualname: str = ""

    def bind(self, name: str, paths: Paths) -> None:
        owner = self.elsewhere.get(name, self)
        owner.names[name] = paths
        owner.ever[name] = owner.ever.get(name, NOTHING) | paths


@dataclass
class ClassInfo:
    """What `self.x` can mean inside a class."""

    path: str
    bases: Paths = NOTHING
    #: Instance attributes assigned through `self`, across every method.
    attributes: dict[str, Paths] = field(default_factory=dict)
    #: Names bound in the class body: methods and class attributes.
    members: dict[str, Paths] = field(default_factory=dict)


def lineage(cls: ClassInfo | None, classes: dict[str, ClassInfo]) -> Iterator[ClassInfo]:
    """A class and the ones it inherits from, each once, nearest first."""
    todo = [cls]
    seen: set[str] = set()
    while todo:
        info = todo.pop()
        if info is not None and info.path not in seen:
            seen.add(info.path)
            yield info
            todo.extend(classes.get(base) for base in sorted(info.bases, reverse=True))


@dataclass
class Names:
    """The answer for one file."""

    paths: dict[ast.AST, Paths]
    #: `:module.function` -> its definitions, for everything defined here.
    #: More than one when there are `@overload` stubs, or a branch per platform.
    functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]]
    classes: dict[str, ClassInfo]
    #: Names local to each function, so taint from an outer scope can be seeded.
    local: dict[ast.AST, frozenset[str]]
    #: What each module-level name refers to, for files that import this one.
    exports: dict[str, Paths]
    #: `from x import *` sources, in project terms.
    stars: list[str]
    #: Every module this file imports, as a path.
    imports: set[str]

    def of(self, node: ast.AST | None) -> Paths:
        """The dotted paths this expression can refer to. Empty if unknown."""
        return self.paths.get(node, NOTHING) if node is not None else NOTHING


class Linker:
    """How a file's imports connect to the rest of its project.

    The default knows of no other files, so relative imports lead nowhere and
    absolute ones are taken at their word. `frostpy.project` supplies a real
    one.
    """

    def relative(self, module: str, level: int) -> str | None:
        """The project path `from <level dots><module>` names, or None."""
        return None

    def absolute(self, module: str) -> str | None:
        """The project path an absolute import names, if it is one of ours."""
        return None

    def expand(self, path: str) -> Paths:
        """Follow a project path through re-exports to what it really is."""
        return frozenset({path})

    def public(self, path: str) -> dict[str, Paths]:
        """What `from <path> import *` binds."""
        return {}


class Resolver:
    """Walk one file, binding names as Python would."""

    def __init__(
        self,
        tree: ast.Module,
        module: str = "__main__",
        linker: Linker | None = None,
        known: Callable[[str], Iterable[str]] = lambda module: (),
        walrus: bool = True,
    ) -> None:
        self.tree = tree
        self.walrus = walrus
        self.module = module
        self.linker = linker or Linker()
        #: Names worth binding for `from <stdlib module> import *`.
        self.known = known
        self.classes: dict[str, ClassInfo] = {}
        self._learned = False
        self._reset()

    def _reset(self) -> None:
        self.paths: dict[ast.AST, Paths] = {}
        self.functions: dict[str, list[ast.FunctionDef | ast.AsyncFunctionDef]] = {}
        #: function -> what its annotation says it returns.
        self.results: dict[str, Paths] = {}
        #: Functions that are read like an attribute rather than called.
        self.properties: set[str] = set()
        self.local: dict[ast.AST, frozenset[str]] = {}
        self.stars: list[str] = []
        self.imports: set[str] = set()
        self.scope = Scope("module", qualname=f":{self.module}")
        self.top = self.scope
        self.pending: deque[tuple[FunctionNode, Scope]] = deque()

    def run(self) -> Names:
        self._pass()
        if self._learned:
            # `self.path = Path(x)` may be read by a method above the one that
            # sets it. The first pass learned the attributes; this one uses them.
            self._pass()
        return Names(
            self.paths, self.functions, self.classes, self.local, self.top.ever, self.stars, self.imports
        )

    def _pass(self) -> None:
        self._reset()
        self._body(self.tree.body)
        # Function bodies run after the code around them has finished binding.
        while self.pending:
            node, scope = self.pending.popleft()
            self.scope = scope
            if isinstance(node, ast.Lambda):
                self.expr(node.body)
            else:
                self._body(node.body)

    # -- looking names up --------------------------------------------------
    def _builtin(self, name: str) -> Paths:
        if name == "__builtins__":
            return frozenset({"builtins"})
        return frozenset({canonical(f"builtins.{name}")}) if name in BUILTIN_NAMES else NOTHING

    def _lookup(self, name: str, scope: Scope | None = None) -> Paths:
        start = scope or self.scope
        if name in start.elsewhere:
            owner = start.elsewhere[name]
            return owner.ever.get(name, self._builtin(name) if owner is self.top else NOTHING)
        current: Scope | None = start
        live = True
        while current is not None:
            if current is start or current.kind != "class":
                table = current.names if live else current.ever
                if name in table:
                    return table[name]
                if name in current.local:
                    return NOTHING  # local, but not bound yet
            if current.kind == "function":
                live = False
            current = current.parent
        return self._builtin(name)

    def _member(self, cls: ClassInfo | None, name: str) -> Paths:
        """What `self.<name>` refers to, looking through base classes we can see."""
        for info in lineage(cls, self.classes):
            if found := info.attributes.get(name, NOTHING) | info.members.get(name, NOTHING):
                return found
        return NOTHING

    def _receiver_class(self, name: str) -> ClassInfo | None:
        """The class `name` is an instance of, if it is a method's `self`."""
        scope: Scope | None = self.scope
        while scope is not None:
            if scope.receiver == name:
                return scope.cls
            if name in scope.local or (scope.kind != "class" and name in scope.names):
                return None
            scope = scope.parent
        return None

    def _attribute(self, base: Paths, attr: str) -> Paths:
        """`<base>.attr`, following aliases, instances and re-exports."""
        out: set[str] = set()
        for path in base:
            full = canonical(f"{path}.{attr}")
            full = ATTRIBUTES.get(full, full)
            if path.startswith(":") and path.endswith("()"):
                # An instance of a class defined here: its method is the class's.
                out |= self._member(self.classes.get(path[:-2]), attr) or {full}
            elif full.startswith(":"):
                out |= self.linker.expand(full)
            else:
                out.add(full)
        return frozenset(out)

    # -- branches ----------------------------------------------------------
    def _snapshot(self) -> dict[str, Paths]:
        return dict(self.scope.names)

    def _merge(self, states: list[dict[str, Paths]]) -> None:
        """After a branch a name may be whatever any path left it as."""
        merged: dict[str, Paths] = {}
        for name in {name for state in states for name in state}:
            found: Paths = NOTHING
            for state in states:
                if name in state:
                    found |= state[name]
                elif self.scope.kind != "function":
                    # Not bound on this path, so the outer meaning survives:
                    # `if PY2: def open(...)` may still leave the builtin.
                    parent = self.scope.parent
                    found |= self._lookup(name, parent) if parent else self._builtin(name)
            merged[name] = found
            self.scope.ever[name] = self.scope.ever.get(name, NOTHING) | found
        self.scope.names = merged

    def _branches(self, *bodies: list[ast.stmt]) -> None:
        entry = self._snapshot()
        states = []
        for body in bodies:
            self.scope.names = dict(entry)
            self._body(body)
            states.append(self._snapshot())
        self._merge(states)

    # -- statements --------------------------------------------------------
    def _body(self, body: Iterable[ast.stmt]) -> None:
        for statement in body:
            handler = getattr(self, f"_do_{type(statement).__name__}", None)
            if handler:
                handler(statement)
            else:
                self._children(statement)

    def _do_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.add(alias.name)
            # `import a.b as r` binds r to the submodule; `import a.b` binds a.
            name = alias.name if alias.asname else alias.name.partition(".")[0]
            self.scope.bind(alias.asname or name, self._module(name))
            if local := self.linker.absolute(alias.name):
                self.imports.add(local)

    def _module(self, name: str) -> Paths:
        """An absolute import: the real module, and ours if we have one too.

        When both exist we cannot tell which one `sys.path` would find, so it
        may be either. Assuming ours would let an empty `yaml.py` hide every
        real use. The standard library always wins, as it does for a package.
        """
        local = self.linker.absolute(name)
        if local and name.partition(".")[0] not in sys.stdlib_module_names:
            return frozenset({canonical(name)}) | self.linker.expand(local)
        return frozenset({canonical(name)})

    def _do_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        base: Paths
        if node.level:
            local = self.linker.relative(module, node.level)
            # Unresolvable, but certainly not the standard library.
            base = frozenset({local or f":?{module}"})
        else:
            base = self._module(module)
        self.imports |= base
        for alias in node.names:
            if alias.name == "*":
                for path in base:
                    if path.startswith(":"):
                        self.stars.append(path)
                        for name, paths in self.linker.public(path).items():
                            self.scope.bind(name, paths)
                    else:
                        for name in self.known(path):
                            self.scope.bind(name, frozenset({f"{path}.{name}"}))
                continue
            self.imports |= {f"{path}.{alias.name}" for path in base}
            self.scope.bind(alias.asname or alias.name, self._attribute(base, alias.name))

    def _do_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for decorator in node.decorator_list:
            self.expr(decorator)
        path = f"{self.scope.qualname}.{node.name}"
        self.functions.setdefault(path, []).append(node)
        if node.returns and (result := self._annotation(node.returns)):
            self.results[path] = result
            if any(dotted(d) in _PROPERTIES for d in node.decorator_list):
                self.properties.add(path)
        self._defer(node, path)
        # A decorated function is whatever the decorator returned, but it is
        # still ours, and following it is what a reader would do.
        self.scope.bind(node.name, frozenset({path}))

    _do_AsyncFunctionDef = _do_FunctionDef

    def _defer(self, node: FunctionNode, path: str) -> None:
        """Bind the parameters now, where the `def` is; run the body later."""
        args = node.args
        positional = [*args.posonlyargs, *args.args]
        defaults: dict[str, Paths] = {}
        for arg, default in zip(reversed(positional), reversed(args.defaults), strict=False):
            defaults[arg.arg] = self.expr(default)
        for arg, kw_default in zip(args.kwonlyargs, args.kw_defaults, strict=True):
            if kw_default is not None:
                defaults[arg.arg] = self.expr(kw_default)
        body: list[ast.AST] = [node.body] if isinstance(node, ast.Lambda) else list(node.body)
        scope = Scope("function", self.scope, qualname=f"{path}.<locals>")
        for arg in _all_parameters(args):
            annotated = self._annotation(arg.annotation)
            scope.bind(arg.arg, defaults.get(arg.arg, NOTHING) | annotated)
        bound, declared = bindings(body, self.walrus)
        scope.local = frozenset(bound | set(scope.names))
        self.local[node] = scope.local
        for declaration in declared:
            for name in declaration.names:
                owner = self.top if isinstance(declaration, ast.Global) else self._enclosing(name)
                if owner:
                    scope.elsewhere[name] = owner
        if self.scope.kind == "class" and not isinstance(node, ast.Lambda) and positional:
            decorators = {dotted(d) for d in node.decorator_list}
            if "staticmethod" not in decorators:
                scope.cls = self.scope.cls
                scope.receiver = positional[0].arg
        self.pending.append((node, scope))

    def _enclosing(self, name: str) -> Scope | None:
        scope: Scope | None = self.scope
        while scope is not None:
            if scope.kind == "function" and name in scope.local:
                return scope
            scope = scope.parent
        return None

    def _annotation(self, node: ast.expr | None) -> Paths:
        """What an annotation says about a value: `p: Path` is a Path."""
        if node is None:
            return NOTHING
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            try:
                node = ast.parse(node.value, mode="eval").body
            except (SyntaxError, ValueError):
                return NOTHING
        self.expr(node)
        return self._type(node)

    def _type(self, node: ast.expr) -> Paths:
        """The instances a type stands for."""
        if isinstance(node, ast.BinOp):  # Path | None
            return self._type(node.left) | self._type(node.right)
        if isinstance(node, ast.Subscript):
            outer = self.paths.get(node.value, NOTHING)
            parts = node.slice.elts if isinstance(node.slice, ast.Tuple) else [node.slice]
            if outer & {"typing.Optional", "typing.Union"}:
                return frozenset().union(*map(self._type, parts))
            if outer & _WRAPPER_TYPES and parts:
                return self._type(parts[0])
            if outer & _COLLECTION_TYPES and parts:
                return frozenset(f"{p}[]" for p in self._type(parts[0]))
            return NOTHING
        out = set()
        for path in self.paths.get(node, NOTHING):
            if path in ANNOTATABLE:
                out.add(RETURNS[path])
            elif path in self.classes or (
                path.rpartition(".")[2][:1].isupper() and not path.startswith(("builtins.", "typing"))
            ):
                # Nothing to look up on it, but it is not some other thing: a
                # `request: BuildRequest` did not come from the web.
                out.add(f"{path}()")
        return frozenset(out)

    def _do_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.expr(decorator)
        bases = [self.expr(base) for base in node.bases]
        for keyword in node.keywords:
            self.expr(keyword.value)
        path = f"{self.scope.qualname}.{node.name}"
        info = self.classes.setdefault(path, ClassInfo(path))
        info.bases = frozenset().union(*bases)
        outer = self.scope
        self.scope = Scope("class", outer, cls=info, qualname=path)
        self._body(node.body)
        info.members = self.scope.ever
        self.scope = outer
        outer.bind(node.name, frozenset({path}))

    def _do_Assign(self, node: ast.Assign) -> None:
        value = self.expr(node.value)
        for target in node.targets:
            self._assign(target, value, node.value)

    def _do_AnnAssign(self, node: ast.AnnAssign) -> None:
        annotated = self._annotation(node.annotation)
        if node.value is not None:
            self._assign(node.target, self.expr(node.value) | annotated, node.value)
        elif annotated:
            # `path: Path` in a dataclass, or a declaration before assignment.
            self._assign(node.target, annotated, None)
        else:
            self._children(node.target)

    def _do_AugAssign(self, node: ast.AugAssign) -> None:
        self.expr(node.value)
        if isinstance(node.target, ast.Name):
            # `p /= "x"` leaves a Path a Path; `n += 1` leaves nothing known.
            before = self._lookup(node.target.id)
            self.paths[node.target] = before
            self.scope.bind(node.target.id, before & {_PATH})
        else:
            self.expr(node.target)

    def _assign(self, target: ast.expr, value: Paths, source: ast.expr | None) -> None:
        if isinstance(target, ast.Name):
            self.scope.bind(target.id, value)
        elif isinstance(target, ast.Starred):
            self._assign(target.value, NOTHING, None)
        elif isinstance(target, (ast.Tuple, ast.List)):
            parts: list[ast.expr | None] = [None] * len(target.elts)
            if (
                isinstance(source, (ast.Tuple, ast.List))
                and len(source.elts) == len(target.elts)
                and not any(isinstance(e, ast.Starred) for e in [*source.elts, *target.elts])
            ):
                parts = list(source.elts)
            for element, part in zip(target.elts, parts, strict=True):
                self._assign(element, self.paths.get(part, NOTHING) if part else NOTHING, part)
        elif isinstance(target, ast.Attribute):
            self.expr(target.value)
            if isinstance(target.value, ast.Name) and value:
                cls = self._receiver_class(target.value.id)
                if cls is not None:
                    before = cls.attributes.get(target.attr, NOTHING)
                    if not value <= before:
                        cls.attributes[target.attr] = before | value
                        self._learned = True
        else:
            self._children(target)

    def _do_Delete(self, node: ast.Delete) -> None:
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.scope.names[target.id] = NOTHING
            else:
                self._children(target)

    def _do_If(self, node: ast.If) -> None:
        self.expr(node.test)
        self._branches(node.body, node.orelse)

    def _do_While(self, node: ast.While) -> None:
        self.expr(node.test)
        self._branches(node.body, [])
        self._body(node.orelse)

    def _do_For(self, node: ast.For | ast.AsyncFor) -> None:
        self.expr(node.iter)
        entry = self._snapshot()
        self._each(node.target, node.iter)
        self._body(node.body)
        self._merge([entry, self._snapshot()])
        self._body(node.orelse)

    _do_AsyncFor = _do_For

    def _each(self, target: ast.expr, iterable: ast.expr) -> None:
        """Bind a loop variable: `path.glob("*")` gives paths."""
        if (
            isinstance(iterable, ast.Call)
            and iterable.args
            and "builtins.enumerate" in self.paths.get(iterable.func, NOTHING)
            and isinstance(target, (ast.Tuple, ast.List))
            and len(target.elts) == 2
        ):
            self._assign(target.elts[0], NOTHING, None)
            self._each(target.elts[1], iterable.args[0])
        else:
            self._assign(target, _items(self.paths.get(iterable, NOTHING)), None)

    def _do_With(self, node: ast.With | ast.AsyncWith) -> None:
        for item in node.items:
            value = self.expr(item.context_expr)
            if item.optional_vars is not None:
                # `with requests.Session() as s`: the object hands back itself.
                instances = frozenset(p for p in value if p.endswith("()"))
                self._assign(item.optional_vars, instances, None)
        self._body(node.body)

    _do_AsyncWith = _do_With

    def _do_Try(self, node: ast.Try) -> None:
        entry = self._snapshot()
        self._body(node.body)
        after = self._snapshot()
        states = []
        for handler in node.handlers:
            # The exception may have come before or after any binding.
            self.scope.names = dict(entry)
            self._merge([entry, after])
            if handler.type is not None:
                self.expr(handler.type)
            if handler.name:
                self.scope.bind(handler.name, NOTHING)
            self._body(handler.body)
            states.append(self._snapshot())
        self.scope.names = after
        self._body(node.orelse)
        self._merge([self._snapshot(), *states])
        self._body(node.finalbody)

    _do_TryStar = _do_Try

    def _do_Match(self, node: ast.Match) -> None:
        self.expr(node.subject)
        entry = self._snapshot()
        states = [entry]
        for case in node.cases:
            self.scope.names = dict(entry)
            for pattern in ast.walk(case.pattern):
                if isinstance(pattern, ast.expr):
                    self.expr(pattern)
            for name in bindings([case.pattern])[0]:
                self.scope.bind(name, NOTHING)
            if case.guard is not None:
                self.expr(case.guard)
            self._body(case.body)
            states.append(self._snapshot())
        self._merge(states)

    # -- expressions -------------------------------------------------------
    def expr(self, node: ast.expr) -> Paths:
        """Visit an expression and everything in it; return what it refers to."""
        handler = getattr(self, f"_of_{type(node).__name__}", None)
        found: Paths = handler(node) if handler else self._children(node)
        if found:
            self.paths[node] = found
        return found

    def _children(self, node: ast.AST) -> Paths:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.expr(child)
            elif isinstance(child, ast.stmt):
                self._body([child])
            else:
                self._children(child)
        return NOTHING

    def _of_Name(self, node: ast.Name) -> Paths:
        return self._lookup(node.id) if isinstance(node.ctx, ast.Load) else NOTHING

    def _of_Attribute(self, node: ast.Attribute) -> Paths:
        base = self.expr(node.value)
        if isinstance(node.value, ast.Name) and not base:
            found = self._member(self._receiver_class(node.value.id), node.attr)
        else:
            found = self._attribute(base, node.attr)
        if self.properties.isdisjoint(found):
            return found
        return frozenset().union(*(self.results[p] if p in self.properties else {p} for p in found))

    def _of_Subscript(self, node: ast.Subscript) -> Paths:
        base = self.expr(node.value)
        self.expr(node.slice)
        out: set[str] = set()
        key = node.slice.value if isinstance(node.slice, ast.Constant) else None
        for path in base:
            if path == f"{_PATH}.parents":
                out.add(_PATH)
            elif path.endswith("[]"):
                out.add(path if isinstance(node.slice, ast.Slice) else path[:-2])
            elif isinstance(key, str):
                if path == "sys.modules":
                    out.add(canonical(key))
                elif path == "builtins" or path.endswith(".__dict__"):
                    out |= self._attribute(frozenset({path.removesuffix(".__dict__")}), key)
        return frozenset(out)

    def _of_Call(self, node: ast.Call) -> Paths:
        func = self.expr(node.func)
        for argument in node.args:
            self.expr(argument)
        for keyword in node.keywords:
            self.expr(keyword.value)
        out: set[str] = set()
        for path in func:
            if path in RETURNS:
                out.add(RETURNS[path])
            elif path in self.results:
                out |= self.results[path]
            elif path in _SAME_ITEMS or path in _ONE_ITEM:
                items = self.paths.get(node.args[0], NOTHING) if len(node.args) == 1 else NOTHING
                out |= _items(items) if path in _ONE_ITEM else {p for p in items if p.endswith("[]")}
            elif path in self.classes or (path.startswith(":") and path.rpartition(".")[2][:1].isupper()):
                # A class defined here, or by its name one defined next door.
                out.add(f"{path}()")
            elif path in _REFLECTIVE:
                out |= self._reflect(path, node)
        return frozenset(out)

    def _reflect(self, path: str, node: ast.Call) -> Paths:
        """Lookups by a literal string, which are as plain as the attribute.

        `getattr(os, "system")` names `os.system` outright. A name assembled at
        run time does not, and is left alone.
        """
        first = node.args[0] if node.args else None
        if first is None:
            return NOTHING
        base = self.paths.get(first, NOTHING)
        if path == "functools.partial":
            return base
        if path == "builtins.vars":
            return frozenset(f"{p}.__dict__" for p in base)
        if path == "builtins.getattr":
            name = node.args[1] if len(node.args) > 1 else None
            if isinstance(name, ast.Constant) and isinstance(name.value, str):
                return self._attribute(base, name.value)
            return NOTHING
        if not (isinstance(first, ast.Constant) and isinstance(first.value, str)):
            return NOTHING
        name_ = first.value
        if name_.startswith("."):
            return NOTHING
        if path == "builtins.__import__" and len(node.args) < 4:
            name_ = name_.partition(".")[0]  # __import__("a.b") returns a
        return self._module(name_)

    def _of_BinOp(self, node: ast.BinOp) -> Paths:
        left, right = self.expr(node.left), self.expr(node.right)
        if isinstance(node.op, ast.Div):
            return (left | right) & {_PATH}
        return NOTHING

    def _of_IfExp(self, node: ast.IfExp) -> Paths:
        self.expr(node.test)
        return self.expr(node.body) | self.expr(node.orelse)

    def _of_BoolOp(self, node: ast.BoolOp) -> Paths:
        return frozenset().union(*[self.expr(value) for value in node.values])

    def _of_Await(self, node: ast.Await) -> Paths:
        return self.expr(node.value)

    def _of_NamedExpr(self, node: ast.NamedExpr) -> Paths:
        value = self.expr(node.value)
        scope = self.scope
        while scope.kind == "comprehension" and scope.parent is not None:
            scope = scope.parent
        scope.bind(node.target.id, value)
        return value

    def _of_Lambda(self, node: ast.Lambda) -> Paths:
        self._defer(node, f"{self.scope.qualname}.<lambda>")
        return NOTHING

    def _of_ListComp(self, node: ast.ListComp | ast.SetComp | ast.GeneratorExp | ast.DictComp) -> Paths:
        # The first iterable is evaluated outside, the rest inside.
        self.expr(node.generators[0].iter)
        outer = self.scope
        self.scope = Scope("comprehension", outer, qualname=outer.qualname)
        for index, generator in enumerate(node.generators):
            if index:
                self.expr(generator.iter)
            self._each(generator.target, generator.iter)
            for condition in generator.ifs:
                self.expr(condition)
        items = NOTHING
        if isinstance(node, ast.DictComp):
            self.expr(node.key)
            self.expr(node.value)
        else:
            items = self.expr(node.elt)
        self.scope = outer
        return _collection(items)

    _of_SetComp = _of_GeneratorExp = _of_DictComp = _of_ListComp

    def _of_List(self, node: ast.List | ast.Tuple | ast.Set) -> Paths:
        return _collection(frozenset().union(*[self.expr(element) for element in node.elts]))

    _of_Tuple = _of_Set = _of_List


def _items(paths: Paths) -> Paths:
    """What is in a collection."""
    return frozenset(p[:-2] for p in paths if p.endswith("[]"))


def _collection(items: Paths) -> Paths:
    """A collection of these, as far as they are instances of something."""
    return frozenset(f"{p}[]" for p in items if p.endswith("()"))


_PROPERTIES = {"property", "cached_property", "functools.cached_property"}

_REFLECTIVE = {
    "builtins.__import__",
    "builtins.getattr",
    "builtins.vars",
    "functools.partial",
    "importlib.__import__",
    "importlib.import_module",
}
