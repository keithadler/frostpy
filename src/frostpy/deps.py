"""What did you just install?

Python's distinguishing supply-chain risk is not that a package *can* run
dangerous code. It is that installing one runs `setup.py`, and importing one
runs every module-level statement, both before you have called anything. A
package that opens a socket in its `__init__.py` has already done it by the
time your first line runs.

`frostpy deps` reads an installed tree (or any directory of packages) and
reports, per distribution, what happens at install time, what happens merely
on import, and what is only reachable if you call something. The first two are
the ones nobody chose.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .extract import Use, extract
from .taint import Flow, taint

#: Capabilities that are alarming when they happen just because you imported
#: something. Reading an environment variable at import is ordinary
#: configuration; opening a socket or spawning a process is not.
ALARMING_AT_IMPORT: frozenset[str] = frozenset(
    {
        "network.socket",
        "network.http",
        "network.urlopen",
        "process.subprocess",
        "process.system",
        "process.spawn",
        "codegen.eval",
        "codegen.exec",
        "deserialize.pickle",
        "deserialize.marshal",
        "native.ctypes",
        "filesystem.remove",
    }
)

#: Capabilities that are alarming *at install time*. Narrower than the import
#: set on purpose: every setup.py reads files and imports setuptools, so
#: flagging those would flag the whole index. Fetching, spawning, evaluating or
#: unpickling during `pip install` is another matter -- that is payload
#: delivery, and there is no legitimate reason for it.
ALARMING_AT_INSTALL: frozenset[str] = frozenset(
    {
        "network.socket",
        "network.http",
        "network.urlopen",
        "process.subprocess",
        "process.system",
        "process.spawn",
        "codegen.eval",
        "codegen.exec",
        "deserialize.pickle",
        "deserialize.marshal",
    }
)

SKIP_DIRS = {"__pycache__", "tests", "test", "testing", "_vendor", "vendored"}
SKIP_SUFFIXES = ("-info", ".dist-info", ".egg-info")


@dataclass
class Package:
    """One distribution's capability picture."""

    name: str
    files: int = 0
    at_import: list[Use] = field(default_factory=list)
    at_call: list[Use] = field(default_factory=list)
    install_time: list[Use] = field(default_factory=list)
    #: Capabilities in files that ship with the package but are never imported:
    #: dev scripts, `scripts/`, project templates. Recorded, not alarmed about.
    shipped: list[Use] = field(default_factory=list)
    flows: list[Flow] = field(default_factory=list)
    parse_errors: int = 0

    @property
    def alarming(self) -> list[Use]:
        """Import-time uses that nobody asked for."""
        return [u for u in self.at_import if u.capability in ALARMING_AT_IMPORT]

    @property
    def dangerous_install(self) -> list[Use]:
        """Install-time code that delivers a payload rather than building a wheel."""
        return [u for u in self.install_time if u.capability in ALARMING_AT_INSTALL]

    @property
    def exfiltration(self) -> list[Flow]:
        """Secrets leaving the machine: the signature of a hijacked package."""
        return [f for f in self.flows if "exfiltration" in f.sink]

    @property
    def risk(self) -> tuple[int, int, int, int]:
        """Sort key: exfiltration first, then install-time code, then import."""
        return (
            len(self.exfiltration),
            len(self.dangerous_install),
            len(self.alarming),
            len(self.at_import),
        )


def _package_name(root: Path, file: Path) -> str:
    """The distribution-ish name a file belongs to: its top-level directory."""
    relative = file.relative_to(root)
    first = relative.parts[0]
    if first.endswith(SKIP_SUFFIXES):
        return first.split("-")[0]
    return first[:-3] if first.endswith(".py") else first


def importable(root: Path, file: Path) -> bool:
    """Is this file actually reached by `import thepackage`?

    An sdist ships more than the package: dev scripts at its root, a `scripts/`
    directory, project templates meant to be copied into somebody else's tree.
    None of those run when the package is imported, so counting them as
    import-time behaviour is how a scanner cries wolf. A file is package code
    if its directory is a package (has `__init__.py`), or if it sits directly
    in the tree being scanned, where a single-module distribution would live.
    """
    if file.parent == root:
        return True
    return (file.parent / "__init__.py").exists()


def _python_files(root: Path) -> list[Path]:
    out = []
    for path in sorted(root.rglob("*.py")):
        parts = path.relative_to(root).parts
        if any(p in SKIP_DIRS or p.endswith(SKIP_SUFFIXES) for p in parts):
            continue
        out.append(path)
    return out


def scan(root: Path) -> list[Package]:
    """Every package under `root`, with its capabilities split by when they run."""
    packages: dict[str, Package] = defaultdict(lambda: Package(name=""))
    for file in _python_files(root):
        name = _package_name(root, file)
        pkg = packages[name]
        pkg.name = name
        pkg.files += 1
        try:
            source = file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            relative = str(file.relative_to(root))
            uses = extract(relative, source)
            pkg.flows.extend(taint(relative, source))
        except (SyntaxError, RecursionError):
            pkg.parse_errors += 1
            continue
        # setup.py runs as a program at install time, so everything in it is
        # install-time, not merely import-time.
        if file.name in {"setup.py", "conftest.py"} and file.parent == root:
            pkg.install_time.extend(uses)
            continue
        if not importable(root, file):
            pkg.shipped.extend(uses)
            continue
        for use in uses:
            (pkg.at_import if use.at_import else pkg.at_call).append(use)
    return sorted(packages.values(), key=lambda p: p.risk, reverse=True)


def report(packages: list[Package], out, verbose: bool = False) -> int:
    """Print the tree, worst first. Returns the number of alarming packages."""
    leaking = [p for p in packages if p.exfiltration]
    flagged = [p for p in packages if p.dangerous_install or p.alarming]
    total_files = sum(p.files for p in packages)
    print(f"{len(packages)} packages, {total_files} files", file=out)

    # Secrets leaving the machine is the one finding that is never ordinary.
    if leaking:
        print("\nSECRETS LEAVING THE MACHINE", file=out)
        for pkg in leaking:
            print(f"\n  {pkg.name}", file=out)
            for flow in pkg.exfiltration[:6]:
                print(f"    {flow.file}:{flow.line}  {flow.source} -> {flow.sink}", file=out)
                print(f"      {flow.expression[:80]}", file=out)

    if flagged:
        print("\nRUNS BEFORE YOU CALL ANYTHING", file=out)
        for pkg in flagged:
            headline = []
            if pkg.dangerous_install:
                headline.append(f"{len(pkg.dangerous_install)} at install")
            if pkg.alarming:
                headline.append(f"{len(pkg.alarming)} on import")
            print(f"\n  {pkg.name}  ({', '.join(headline)})", file=out)
            for use in pkg.dangerous_install[:6]:
                print(f"    install: {use.file}:{use.line} {use.capability}: {use.expression[:70]}", file=out)
            for use in pkg.alarming[:6]:
                print(f"    import:  {use.file}:{use.line} {use.capability}: {use.expression[:70]}", file=out)
    if not flagged and not leaking:
        print("\nNothing runs at install time or reaches an alarming capability on import.", file=out)

    print("\nBY PACKAGE (import-time / call-time capability uses)", file=out)
    for pkg in sorted(packages, key=lambda p: p.name):
        if not verbose and not (pkg.at_import or pkg.at_call):
            continue
        mark = "!" if (pkg.dangerous_install or pkg.alarming) else " "
        print(f"  {mark} {pkg.name:<28} {len(pkg.at_import):>4} / {len(pkg.at_call):<4}", file=out)
        if verbose:
            counts = Counter(u.capability for u in pkg.at_import)
            for capability, count in sorted(counts.items()):
                print(f"      import {capability:<22} {count}", file=out)
    return len(flagged) + len(leaking)
