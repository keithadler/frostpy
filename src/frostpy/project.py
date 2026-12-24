"""Whole-project analysis: follow a name into the file that defines it.

Looking at one file at a time stops at the import. Real projects put
`run_command` in `utils.py` and call it from `views.py`, and they keep a
`compat.py` whose only job is to re-export things: after `from .compat import
run`, a call to `run(...)` is `subprocess.run` in every way that matters, and
neither file shows it alone.

So this makes three passes. The first learns what every module exports. The
second resolves names again knowing that, finds the uses and the flows, and
summarizes what each function does with its arguments. The third returns to the
files that call one of those functions from another file.

Resolution is deliberately literal. `from .utils import run` in `pkg/views.py`
is `pkg/utils.py`; `from pkg.utils import run` is the same file if `pkg` is in
the tree. Anything that cannot be tied to one file in the project is left alone
rather than guessed at, so a third-party `run` is never confused with a local
one.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .extract import Extractor, Use
from .names import NOTHING, Linker, Paths, canonical
from .source import Module, SourceError, load, read
from .taint import Flow, Helper, helper_for, summarize, taint_module

#: How many re-exports to follow before deciding it is a loop.
_MAX_STEPS = 64


def module_name(root: Path, file: Path) -> str:
    """`pkg/sub/mod.py` under `root` -> `pkg.sub.mod`; `__init__.py` -> `pkg.sub`."""
    # `.core` and `a.b` are not names an import can spell. A slash cannot be in
    # a file name, so what they become is not the name of anything else either.
    parts = [part.replace(".", "/") for part in file.relative_to(root).with_suffix("").parts]
    if parts and parts[-1] == "__init__":
        parts.pop()
    return ".".join(parts)


def resolve(
    importer: str, level: int, module: str, available: Iterable[str], package: bool = False
) -> str | None:
    """Which module does this from-import name, if it is one of ours?

    `level` is the number of leading dots. Level 0 is absolute, so it only
    resolves if the project actually contains that module. `package` says the
    importer is an `__init__.py`, whose own name is the package it sits in.
    """
    if level == 0:
        return module if module in available else None
    # A relative import counts dots up from the importing module's package.
    # Inside `pkg.views`, `from . import x` means `pkg`; the module's own name
    # is not part of the package, so drop it first.
    base = importer.split(".") if importer else []
    if not package:
        base = base[:-1]
    if level - 1 > len(base):
        return None
    base = base[: len(base) - (level - 1)]
    target = ".".join([*base, module] if module else base)
    return target if target in available else None


@dataclass
class Result:
    """Everything found in one file."""

    path: Path
    file: str
    uses: list[Use] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    source: str = ""
    #: Why the file could not be analyzed, if it could not. Never silence.
    error: str | None = None
    #: Modules it imports, as `:project.path` or `third.party`.
    imports: set[str] = field(default_factory=set)
    #: function, or None for import time -> what it is sure to call in this
    #: project.
    calls: dict[str | None, set[str]] = field(default_factory=dict)


@dataclass
class _File:
    path: Path
    file: str
    name: str
    package: bool


class Project:
    """A set of files that may import each other."""

    def __init__(
        self,
        root: Path,
        files: Iterable[Path],
        label: Callable[[Path], str] = str,
        read: Callable[[Path], str] = read,
    ) -> None:
        self._read = read
        order = {path: position for position, path in enumerate(files)}
        self.files: list[_File] = []
        self.modules: set[str] = set()
        # `core/__init__.py` hides a `core.py` beside it, and `deploy` can sit
        # next to `deploy.py`. Only one of them is what an import finds, and
        # the other must not be mistaken for it, or go missing.
        for path in sorted(order, key=lambda path: path.stem != "__init__"):
            name = module_name(root, path)
            while name in self.modules:
                name += "/"
            self.modules.add(name)
            self.files.append(_File(path, label(path), name, path.stem == "__init__"))
        self.files.sort(key=lambda f: order[f.path])
        #: Modules, and the directories that contain them.
        self.available = set(self.modules)
        for name in self.modules:
            while name := name.rpartition(".")[0]:
                self.available.add(name)
        self.exports: dict[str, dict[str, Paths]] = {}
        self.stars: dict[str, list[str]] = {}
        self._expanded: dict[str, Paths] = {}
        self._public: dict[str, dict[str, Paths]] = {}
        #: What each function in the project does with its arguments.
        self.helpers: dict[str, Helper] = {}
        #: Links are only followed once every file has said what it exports.
        self.linked = False
        self._importable = self._import_names(root)

    def _import_names(self, root: Path) -> dict[str, set[str]]:
        """The names an absolute import could use, and which module each means.

        `src/pkg/utils.py` is imported as `pkg.utils`: the import root is the
        first directory above the file that is not itself a package.
        """
        out: dict[str, set[str]] = {}
        packages = {f.path.parent for f in self.files if f.package}
        for f in self.files:
            top = f.path.parent
            while top in packages and top != root:
                top = top.parent
            for start in {root, top}:
                name = module_name(start, f.path)
                own = f.name
                # Register the containing packages too, for `import pkg.utils`.
                while name and own:
                    out.setdefault(name, set()).add(own)
                    name, own = name.rpartition(".")[0], own.rpartition(".")[0]
        return out

    def locate(self, name: str, importer: _File) -> str | None:
        """The one module here that an absolute import names, or None."""
        beside = ".".join([*importer.name.split(".")[:-1], name])
        found = self._importable.get(name, set())
        if len(found) == 1:
            return next(iter(found))
        # Two scripts directories can each have a `utils.py`; the one next to
        # the importer is the one Python would find.
        return beside if beside in found else None

    def expand(self, path: str) -> Paths:
        """Follow `:pkg.compat.run` through re-exports to `subprocess.run`."""
        if path in self._expanded:
            return self._expanded[path]
        out: set[str] = set()
        seen: set[str] = set()
        todo = [path]
        while todo:
            current = todo.pop()
            if current in seen:
                continue
            seen.add(current)
            # `A = A.wrapped` in two modules that import each other leads to an
            # ever longer path. No real chain of re-exports is this long.
            follow = current.startswith(":") and len(seen) <= _MAX_STEPS
            following = self._follow(current) if follow else None
            if following is None:
                out.add(canonical(current))
            else:
                todo.extend(following)
        self._expanded[path] = frozenset(out)
        return self._expanded[path]

    def _follow(self, path: str) -> set[str] | None:
        """One step: what the module that owns this name bound it to."""
        parts = path[1:].split(".")
        for cut in range(len(parts) - 1, 0, -1):
            module, name = ".".join(parts[:cut]), parts[cut]
            if module not in self.exports:
                if module in self.modules:
                    return None  # ours, but it did not parse
                continue
            rest = "".join(f".{part}" for part in parts[cut + 1 :])
            bound = self.exports[module].get(name)
            if bound is None:
                hits = {f"{s}.{name}{rest}" for s in self.stars[module] if name in self.public(s)}
                return hits or None
            here = f":{module}.{name}"
            if not bound or bound == {here}:
                return None  # defined right there, or unknown
            # A name rebuilt from itself (`run = run.cached`) leads nowhere new.
            return {f"{target}{rest}" for target in bound if not target.startswith(f"{here}.")} or None
        return None

    def public(self, path: str) -> dict[str, Paths]:
        """What `from <module> import *` brings along, through any number of them."""
        if path not in self._public:
            out: dict[str, Paths] = {}
            seen: set[str] = set()
            todo = [path.removeprefix(":")]
            while todo:
                module = todo.pop()
                if module in seen or module not in self.exports:
                    continue
                seen.add(module)
                # Its own names first, then those of its last star import.
                for name, paths in self.exports[module].items():
                    if not name.startswith("_"):
                        out.setdefault(name, paths)
                todo.extend(star.removeprefix(":") for star in self.stars[module])
            self._public[path] = out
        return self._public[path]

    # -- the passes --------------------------------------------------------
    def run(self) -> list[Result]:
        """Analyze every file.

        A syntax tree is some forty times the size of its source, so each one
        is finished with before the next is read. The price is that a file
        which calls into another is parsed again, and it is worth paying: the
        alternative is a scanner that needs gigabytes for one large package.
        """
        results = [Result(f.path, f.file) for f in self.files]
        waiting = []
        for f, result in zip(self.files, results, strict=True):
            with self._reading(f, result) as module:
                if module is None:
                    continue
                self.exports[f.name] = module.names.exports
                self.stars[f.name] = module.names.stars
                # Only a file that imports from the project can learn anything
                # from the rest of it. The others are done.
                if any(i.startswith(":") for i in module.names.imports):
                    waiting.append((f, result))
                else:
                    self._finish(module, result)
        self.linked = True

        borrowed = []
        for f, result in waiting:
            with self._reading(f, result) as module:
                if module is not None:
                    self._finish(module, result)
                    mentioned = set().union(*set(module.names.paths.values()))
                    borrowed.append((f, result, {p for p in mentioned if p.startswith(":")}))

        # By now every function in the project has been summarized. A file that
        # mentions one that matters, from another file, gets a second look.
        for f, result, mentioned in borrowed:
            if any(helper_for(path, self.helpers) not in (None, self._own(path, f)) for path in mentioned):
                with self._reading(f, result) as module:
                    if module is not None:
                        result.flows = taint_module(module, self.helpers)
        return results

    def _own(self, path: str, f: _File) -> Helper | None:
        """The helper a path names, if it is defined in this very file."""
        return helper_for(path, self.helpers) if path.startswith(f":{f.name}.") else None

    def _finish(self, module: Module, result: Result) -> None:
        own = summarize(module)
        self.helpers.update(own)
        extractor = Extractor(module)
        result.uses = extractor.uses()
        result.calls = extractor.sure_calls
        result.flows = taint_module(module, own)
        result.imports = module.names.imports

    @contextmanager
    def _reading(self, f: _File, result: Result) -> Iterator[Module | None]:
        """One parsed file, or None with the reason recorded in its result."""
        module = None
        try:
            result.source = result.source or self._read(f.path)
            module = load(f.file, result.source, f.name, _ProjectLinker(self, f))
        except SourceError as e:
            result.error = f"{f.file}: {e}"
        except SyntaxError as e:
            result.error = f"{f.file}:{e.lineno or 0}: syntax error: {e.msg}"
        except RecursionError:
            result.error = f"{f.file}: too deeply nested to analyze"
        try:
            yield module
        except RecursionError:
            result.error = f"{f.file}: too deeply nested to analyze"


class _ProjectLinker(Linker):
    """One file's view of the project around it."""

    def __init__(self, project: Project, file: _File) -> None:
        self.project = project
        self.file = file

    def relative(self, module: str, level: int) -> str | None:
        found = resolve(self.file.name, level, module, self.project.available, self.file.package)
        return f":{found}" if found else None

    def absolute(self, module: str) -> str | None:
        found = self.project.locate(module, self.file)
        return f":{found}" if found else None

    def expand(self, path: str) -> Paths:
        return self.project.expand(path) if self.project.linked else frozenset({path})

    def public(self, path: str) -> dict[str, Paths]:
        if not self.project.linked:
            return {}
        return {
            name: self.expand(f"{path}.{name}") if paths else NOTHING
            for name, paths in self.project.public(path).items()
        }


def analyze(root: Path, files: list[Path]) -> list[Flow]:
    """Every taint flow in a set of files, including ones that cross a file."""
    return [flow for result in Project(root, files).run() for flow in result.flows]
