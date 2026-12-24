"""Which files are we judging, and what do we call them?

A gate that looked at nothing must not report success, so everything that
stops a file from being looked at is a problem to report: a path that is not
there, a directory that cannot be opened, a tree with no Python in it.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path

#: Other people's code and generated output, when it is not a package.
SKIP_DIRS = frozenset({"__pycache__", "build", "dist", "node_modules", "site-packages", "venv"})
SUFFIXES = (".py", ".pyw")


def printable(text: str) -> str:
    """Text from somebody else's repository, safe to put on a terminal."""
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)


@dataclass
class Files:
    """What was found, in a stable order, and what went wrong looking."""

    #: absolute path -> the argument that led to it
    found: dict[Path, Path] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)
    #: Policy files met on the way down, which govern only what is above them.
    policies: list[Path] = field(default_factory=list)

    def add(self, path: Path, argument: Path) -> None:
        """The deepest argument leading to a file wins, in whatever order they
        came: `frostpy . svc` means svc as itself, and so does `frostpy svc .`."""
        known = self.found.get(path)
        if known is None or len(argument.parts) > len(known.parts):
            self.found[path] = argument


_SHEBANG = re.compile(rb"#!.*\b(python|pypy|uv run|pipx run)")


def _is_python(path: Path) -> bool:
    """By its name, or for an extensionless file by its first line."""
    if path.name.lower().endswith(SUFFIXES):
        return True
    # A pipe or a socket would keep us waiting for somebody to write to it.
    if "." in path.name or not path.is_file():
        return False
    with path.open("rb") as f:
        return _SHEBANG.match(f.readline(200)) is not None


def _skip(directory: Path) -> bool:
    if directory.name.startswith("."):
        return True
    # `build` is where setuptools leaves copies, and also a fine name for a
    # package. The `__init__.py` says which one this is.
    if (directory / "__init__.py").is_file():
        return False
    return directory.name in SKIP_DIRS or (directory / "pyvenv.cfg").is_file()


def walk(top: Path, skip: Callable[[Path], bool], unreadable: Callable[[Path, str], None]) -> Iterator[Path]:
    """Every file under `top`, in order, except in directories to skip."""

    def failed(e: OSError) -> None:
        unreadable(Path(e.filename), e.strerror or "cannot be read")

    # Links are followed, because `import` follows them. One that leads back to
    # a directory we are already inside would never end.
    for root, dirs, files in os.walk(top, onerror=failed, followlinks=True):
        dirs[:] = sorted(d for d in dirs if not skip(Path(root, d)) and not _loops(Path(root, d)))
        for name in sorted(files):
            if not name.startswith(".#"):  # an Emacs lock, a link to nothing
                yield Path(root, name)


def _loops(directory: Path) -> bool:
    if not directory.is_symlink():
        return False
    target = directory.resolve()
    return any(parent.resolve().is_relative_to(target) for parent in directory.parents)


def discover(paths: list[str]) -> Files:
    """Every Python file under the given paths.

    A file named outright is always analyzed, whatever it is called: somebody
    asked about it.
    """
    out = Files()
    for raw in paths:
        # Not resolved: a symlink belongs to where it sits, which is what the
        # policy's globs and the reader are talking about.
        top = Path(os.path.abspath(raw))
        if top.is_dir():
            for path in walk(top, _skip, lambda p, why: out.problems.append(f"{label(p)}: {why}")):
                try:
                    if path.name == "frostpy.policy" and path.parent != top:
                        out.policies.append(path)
                    elif _is_python(path):
                        out.add(path, top)
                except OSError as e:
                    out.problems.append(f"{label(path)}: {e.strerror}")
            if not any(top in p.parents for p in out.found):
                out.problems.append(f"{label(top)}: no Python files here")
        elif top.is_file():
            out.add(top, top)
        else:
            out.problems.append(f"{printable(raw)}: no such file or directory")
    return out


def relative_to(path: Path, directory: Path) -> str | None:
    """`path` relative to `directory` with forward slashes, if it is inside."""
    for a, b in ((path, directory), (path.resolve(), directory.resolve())):
        if a.is_relative_to(b):
            return a.relative_to(b).as_posix()
    return None


def label(path: Path) -> str:
    """What to call a file in a report: relative when it is near, else whole."""
    text = printable(relative_to(path, Path.cwd()) or str(path))
    # At the start of a line in a GitHub log, `::` is a command.
    return f"./{text}" if text.startswith("::") else text
