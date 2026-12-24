"""What did you just install?

Python's distinguishing supply-chain risk is not that a package *can* run
dangerous code. It is that installing one runs `setup.py`, importing one runs
every module-level statement, and a `.pth` file dropped next to it runs at
every interpreter start whether or not anybody imports anything. All three
happen before you have called a single function.

`frostpy deps` reads an installed tree (or any directory of packages) and
reports, per package, what happens at startup, at install time and merely on
import, and what is only reachable if you call something. The first three are
the ones nobody chose.
"""

from __future__ import annotations

import csv
import json
import re
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import TextIO

from .discover import printable, walk
from .extract import Use, extract, reached
from .project import Project, Result
from .source import SourceError, read
from .taint import Flow, taint

#: Capabilities that are alarming *at install time*. Narrower than the import
#: set on purpose: every setup.py reads files and imports setuptools, so
#: flagging those would flag the whole index. Fetching, spawning, evaluating or
#: unpickling during `pip install` is another matter: that is payload
#: delivery, and there is no legitimate reason for it.
ALARMING_AT_INSTALL: frozenset[str] = frozenset(
    {
        "network.socket",
        "network.http",
        "network.urlopen",
        "network.protocol",
        "process.subprocess",
        "process.system",
        "process.spawn",
        "codegen.eval",
        "codegen.exec",
        "deserialize.pickle",
        "deserialize.marshal",
    }
)

#: Capabilities that are alarming when they happen just because you imported
#: something. Reading an environment variable at import is ordinary
#: configuration; opening a socket or spawning a process is not.
ALARMING_AT_IMPORT: frozenset[str] = ALARMING_AT_INSTALL | {"native.ctypes", "filesystem.remove"}

#: Directories that ship with a package and that using it does not import.
TEST_DIRS = frozenset({"tests", "test", "testing", "_test", "_tests"})
METADATA = ("-info", ".dist-info", ".egg-info")
#: Modules the interpreter itself imports at startup, if they exist.
_STARTUP_MODULES = frozenset({"sitecustomize.py", "usercustomize.py"})


@dataclass
class Package:
    """One distribution's capability picture."""

    name: str
    files: int = 0
    #: Runs at every interpreter start, imported or not.
    startup: list[Use] = field(default_factory=list)
    at_import: list[Use] = field(default_factory=list)
    at_call: list[Use] = field(default_factory=list)
    install_time: list[Use] = field(default_factory=list)
    #: Capabilities in files that ship with the package but are never imported:
    #: dev scripts, tests, project templates. Recorded, not alarmed about.
    shipped: list[Use] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    #: Files nobody could read, and why. An unread file is not a clean one.
    errors: list[str] = field(default_factory=list)

    @property
    def parse_errors(self) -> int:
        return len(self.errors)

    @property
    def alarming(self) -> list[Use]:
        """Import-time uses that nobody asked for."""
        return [u for u in self.at_import if u.capability in ALARMING_AT_IMPORT and not u.idle]

    @property
    def dangerous_startup(self) -> list[Use]:
        """Code that runs in every Python process, because of a file name."""
        return [u for u in self.startup if u.capability in ALARMING_AT_IMPORT]

    @property
    def dangerous_install(self) -> list[Use]:
        """Install-time code that delivers a payload rather than building a wheel."""
        return [u for u in self.install_time if u.capability in ALARMING_AT_INSTALL]

    @property
    def exfiltration(self) -> list[Flow]:
        """Secrets leaving the machine: the signature of a hijacked package."""
        return [f for f in self.flows if "exfiltration" in f.sink]

    @property
    def flagged(self) -> bool:
        return bool(self.exfiltration or self.dangerous_startup or self.dangerous_install or self.alarming)

    @property
    def risk(self) -> tuple[int, int, int, int, int]:
        """Sort key: exfiltration, then what runs with the least invitation.
        Loading a native library counts for less than running a command."""
        return (
            len(self.exfiltration),
            len(self.dangerous_startup),
            len(self.dangerous_install),
            len([u for u in self.alarming if u.capability != "native.ctypes"]),
            len(self.alarming),
        )


def _package_name(root: Path, file: Path) -> str:
    """The distribution-ish name a file belongs to: its top-level directory."""
    first = file.relative_to(root).parts[0]
    return first[:-3] if first.endswith(".py") else first


def importable(root: Path, file: Path, installed: bool = False) -> bool:
    """Is this file actually reached by `import thepackage`?

    An sdist ships more than the package: dev scripts at its root, a `scripts/`
    directory, project templates meant to be copied into somebody else's tree.
    None of those run when the package is imported, so counting them as
    import-time behavior is how a scanner cries wolf. A file is package code
    if its directory is a package (has `__init__.py`), or if it sits directly
    in the tree being scanned, where a single-module distribution would live.

    In an installed tree a directory without an `__init__.py` is a namespace
    package, and just as importable, unless it sits inside a regular one.
    """
    if file.parent == root:
        return True
    if (file.parent / "__init__.py").exists():
        return True
    if not installed:
        return False
    inside = [file.parent, *file.parent.parents]
    return not any((d / "__init__.py").exists() for d in inside[: inside.index(root)])


def _python_files(root: Path, unreadable: Callable[[Path, str], None]) -> list[Path]:
    def skip(directory: Path) -> bool:
        return directory.name == "__pycache__" or directory.name.endswith(METADATA)

    return [path for path in walk(root, skip, unreadable) if path.suffix == ".py"]


def _is_test(root: Path, file: Path) -> bool:
    return file.name == "conftest.py" or not TEST_DIRS.isdisjoint(file.relative_to(root).parts[:-1])


# -- install time ----------------------------------------------------------
_BACKEND = re.compile(r"""^\s*build-backend\s*=\s*["']([\w.]+)""", re.MULTILINE)
_BACKEND_PATH = re.compile(r"""^\s*backend-path\s*=\s*\[\s*["']([^"']*)""", re.MULTILINE)


def _installers(root: Path, files: Iterable[Path]) -> set[Path]:
    """Files that `pip install` runs as programs: `setup.py`, or a build
    backend the source distribution brings along itself."""
    out = set()
    for file in files:
        # The root of a source distribution, scanned directly or as the
        # `name-1.0/` directory its archive unpacks to.
        if file.name == "setup.py" and (
            file.parent == root or (file.parent.parent == root and not (file.parent / "__init__.py").exists())
        ):
            out.add(file)
    for config in [root / "pyproject.toml", *root.glob("*/pyproject.toml")]:
        try:
            text = read(config)
        except SourceError:
            continue
        backend, where = _BACKEND.search(text), _BACKEND_PATH.search(text)
        if backend and where:
            base = config.parent / where.group(1) / Path(*backend.group(1).split("."))
            out |= {base.with_suffix(".py"), base / "__init__.py"}
    return out


# -- interpreter startup ---------------------------------------------------
def _owners(root: Path) -> dict[str, str]:
    """`.pth` file -> the distribution whose RECORD says it put it there."""
    out = {}
    for record in root.glob("*.dist-info/RECORD"):
        try:
            rows = list(csv.reader(read(record).splitlines()))
        except (SourceError, csv.Error):
            continue
        for row in rows:
            if row and row[0].endswith(".pth"):
                out[row[0]] = record.parent.name.split("-")[0]
    return out


def _startup(root: Path, packages: dict[str, Package]) -> None:
    """Lines in a `.pth` file that start with `import` are executed by every
    Python process that uses this environment."""
    owners = _owners(root)
    for path in sorted(root.glob("*.pth")):
        name = owners.get(path.name, path.stem)
        package = packages.setdefault(name, Package(name))
        file = printable(path.name)
        try:
            lines = read(path).split("\n")
        except SourceError as e:
            package.errors.append(f"{file}: {e}")
            continue
        for number, line in enumerate(lines, start=1):
            if not line.startswith(("import ", "import\t")):
                continue
            try:
                uses, flows = extract(file, line), taint(file, line)
            except (SyntaxError, RecursionError):
                package.errors.append(f"{file}:{number}: a startup line that could not be analyzed")
                continue
            package.startup.extend(replace(u, line=number, end_line=number) for u in uses)
            package.flows.extend(replace(f, line=number, end_line=number) for f in flows)


# -- the scan --------------------------------------------------------------
def _reached(start: set[str], results: dict[str, Result]) -> set[str]:
    """Every module in the package that importing these ends up importing."""
    seen: set[str] = set()
    todo = list(start)
    while todo:
        module = todo.pop()
        if module in seen:
            continue
        seen.add(module)
        if module in results:
            todo += [i[1:] for i in results[module].imports if i.startswith(":")]
    return seen


def _analyze(root: Path, name: str, files: list[Path], installed: bool, installers: set[Path]) -> Package:
    package = Package(name, files=len(files))
    project = Project(root, files, lambda path: printable(path.relative_to(root).as_posix()))
    names = {f.path: f.name for f in project.files}
    results = {names[result.path]: result for result in project.run()}

    normal = {
        module
        for module, r in results.items()
        if r.path not in installers and importable(root, r.path, installed) and not _is_test(root, r.path)
    }
    imported = _reached(normal, results)
    installing = {m for m, r in results.items() if r.path in installers}
    building = _reached(installing, results)

    # A module-level `start()` runs the function, whichever file it is in. What
    # it does only in some cases is not claimed: django would run git to find
    # its version if it were a pre-release.
    calls: dict[str | None, set[str]] = {}
    for result in results.values():
        for caller, called in result.calls.items():
            calls.setdefault(caller, set()).update(called)
    at_once = {m: r.calls.get(None, set()) for m, r in results.items()}
    # `__main__.py` runs with `python -m`, which is not an import.
    programs = {m for m, r in results.items() if r.path.name == "__main__.py"}
    on_import = reached({c for m in imported - programs for c in at_once.get(m, ())}, calls)
    # All of a setup.py runs, not only what its own top level calls.
    everything = {c for m in installing for called in results[m].calls.values() for c in called}
    on_install = reached(everything | {c for m in building for c in at_once.get(m, ())}, calls)
    for module, result in results.items():
        uses = [
            replace(u, at_import=True) if u.function in on_import and not u.conditional else u
            for u in result.uses
        ]
        if result.error and (module in imported or module in building):
            package.errors.append(result.error)
        if result.path in installers:
            # These run as programs at install time, so everything in them is
            # install-time, not merely import-time.
            package.install_time.extend(uses)
            package.flows.extend(result.flows)
            continue
        if module in building:
            # What setup.py imports runs too. A helper beside it exists for
            # nothing else; the package itself is only imported.
            helper = module not in imported
            package.install_time.extend(
                u
                for u in result.uses
                if helper or u.at_import or (u.function in on_install and not u.conditional)
            )
            if helper:
                package.flows.extend(result.flows)
                continue
        if module not in imported:
            package.shipped.extend(uses)
            if not _is_test(root, result.path):
                package.flows.extend(result.flows)
            continue
        package.flows.extend(result.flows)
        for use in uses:
            if result.path.name in _STARTUP_MODULES and result.path.parent == root and use.at_import:
                package.startup.append(use)
            elif use.at_import and result.path.name != "__main__.py":
                package.at_import.append(use)
            else:
                package.at_call.append(use)
    return package


def scan(root: Path) -> list[Package]:
    """Every package under `root`, with its capabilities split by when they run."""
    root = root.absolute()
    by_name: dict[str, list[Path]] = {}
    closed: list[tuple[Path, str]] = []
    files = _python_files(root, lambda directory, why: closed.append((directory, why)))
    for file in files:
        by_name.setdefault(_package_name(root, file), []).append(file)
    installed = any(root.glob("*.dist-info")) or any(root.glob("*.egg-info"))
    installers = _installers(root, files)
    packages = {
        name: _analyze(root, name, members, installed, installers) for name, members in by_name.items()
    }
    for directory, why in closed:
        name = _package_name(root, directory) if directory != root else root.name
        package = packages.setdefault(name, Package(name))
        package.errors.append(f"{printable(directory.relative_to(root).as_posix())}: {why}")
    _startup(root, packages)
    return sorted(packages.values(), key=lambda p: p.risk, reverse=True)


# -- reports ---------------------------------------------------------------
_SHOWN = 6


def report(packages: list[Package], out: TextIO, verbose: bool = False) -> int:
    """Print the tree, worst first. Returns the number of flagged packages."""
    leaking = [p for p in packages if p.exfiltration]
    early = [p for p in packages if p.dangerous_startup or p.dangerous_install or p.alarming]
    # Loading a system library on import is common enough in packages that
    # support Windows to bury everything else, so those get a line each.
    native = [p for p in early if _only_native(p)]
    early = [p for p in early if p not in native]
    print(f"{len(packages)} packages, {sum(p.files for p in packages)} files", file=out)

    # Secrets leaving the machine is the one finding that is never ordinary.
    if leaking:
        print("\nSECRETS LEAVING THE MACHINE", file=out)
        for pkg in leaking:
            print(f"\n  {pkg.name}", file=out)
            for flow in pkg.exfiltration[:_SHOWN]:
                print(f"    {flow.file}:{flow.line}  {flow.source} -> {flow.sink}", file=out)
                print(f"      {flow.expression[:80]}", file=out)
            _more(len(pkg.exfiltration), out)

    if early:
        print("\nRUNS BEFORE YOU CALL ANYTHING", file=out)
        for pkg in early:
            kinds = [
                ("startup:", "at startup", pkg.dangerous_startup),
                ("install:", "at install", pkg.dangerous_install),
                ("import:", "on import", pkg.alarming),
            ]
            headline = ", ".join(f"{len(uses)} {when}" for _, when, uses in kinds if uses)
            print(f"\n  {pkg.name}  ({headline})", file=out)
            for kind, _, uses in kinds:
                for use in uses[:_SHOWN]:
                    where = f"{use.file}:{use.line}"
                    print(f"    {kind:<8} {where} {use.capability}: {use.expression[:70]}", file=out)
                _more(len(uses), out)

    if native:
        print("\nLOADS A NATIVE LIBRARY ON IMPORT", file=out)
        for pkg in native:
            use = (pkg.dangerous_startup + pkg.alarming)[0]
            print(f"  {pkg.name:<20} {use.file}:{use.line} {use.expression[:60]}", file=out)

    if not early and not leaking and not native:
        if any(p.startup or p.install_time for p in packages):
            print("\nNothing alarming runs at startup, at install time or on import.", file=out)
        else:
            print("\nNothing runs at install time or reaches an alarming capability on import.", file=out)
    if unread := sum(len(p.errors) for p in packages):
        print(f"\n{unread} files could not be analyzed, so nothing is claimed about them.", file=out)

    print("\nBY PACKAGE (import-time / call-time capability uses)", file=out)
    for pkg in sorted(packages, key=lambda p: p.name):
        if not verbose and not (pkg.at_import or pkg.at_call):
            continue
        mark = "!" if pkg.flagged else " "
        print(f"  {mark} {pkg.name:<28} {len(pkg.at_import):>4} / {len(pkg.at_call):<4}", file=out)
        if verbose:
            for when, uses in (
                ("startup", pkg.startup),
                ("install", pkg.install_time),
                ("import", pkg.at_import),
                ("call", pkg.at_call),
            ):
                for capability, count in sorted(Counter(u.capability for u in uses).items()):
                    print(f"      {when:<7} {capability:<22} {count}", file=out)
    return sum(p.flagged for p in packages)


def _only_native(package: Package) -> bool:
    found = package.dangerous_startup + package.dangerous_install + package.alarming
    return all(use.capability == "native.ctypes" for use in found)


def _more(count: int, out: TextIO) -> None:
    if count > _SHOWN:
        print(f"    ... and {count - _SHOWN} more", file=out)


def _uses(uses: list[Use]) -> list[dict[str, object]]:
    return [{"capability": u.capability, "file": u.file, "line": u.line} for u in uses]


def as_json(packages: list[Package], out: TextIO) -> None:
    payload = {
        "packages": [
            {
                "name": p.name,
                "files": p.files,
                "startup": len(p.startup),
                "install_time": len(p.install_time),
                "at_import": len(p.at_import),
                "at_call": len(p.at_call),
                "alarming_at_startup": _uses(p.dangerous_startup),
                "alarming_at_install": _uses(p.dangerous_install),
                "alarming_on_import": _uses(p.alarming),
                "exfiltration": [
                    {"source": f.source, "sink": f.sink, "file": f.file, "line": f.line}
                    for f in p.exfiltration
                ],
                "errors": p.errors,
            }
            for p in packages
        ]
    }
    json.dump(payload, out, indent=2)
    print("", file=out)
