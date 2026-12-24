"""Read a Python file the way Python does.

A source file is bytes with a declared encoding: UTF-8 unless a byte order
mark or a `# coding:` comment says otherwise. Reading everything as strict
UTF-8 turns an ordinary latin-1 file into an error, and for a dependency audit
it is worse than that: one odd byte would be a way to go unread.
"""

from __future__ import annotations

import ast
import hashlib
import io
import tokenize
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from .discover import printable
from .names import Linker, Names, Resolver

#: How much of an expression a report shows.
_SHOWN = 100


class SourceError(Exception):
    """A file that could not be analyzed, with a reason worth printing."""

    def __init__(self, message: str, line: int | None = None) -> None:
        super().__init__(message)
        self.line = line


def decode(data: bytes) -> str:
    """Source text from raw bytes, with newlines normalized to `\\n`."""
    try:
        encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
        text = data.decode(encoding)
    except (SyntaxError, UnicodeDecodeError, LookupError) as e:
        raise SourceError(str(e)) from e
    # The parser counts \r\n and a lone \r as line breaks, and nothing else.
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read(path: Path) -> str:
    try:
        return decode(path.read_bytes())
    except OSError as e:
        raise SourceError(e.strerror or str(e)) from e


@dataclass
class Module:
    """One parsed file: its text, its tree and what its names refer to."""

    file: str
    source: str
    tree: ast.Module
    names: Names
    name: str = "__main__"
    #: `SAFE = re.compile("...")` at the top of the file: the name -> the pattern.
    patterns: dict[str, str] = field(default_factory=dict)
    #: The source as UTF-8 lines, because `ast` columns are UTF-8 byte offsets.
    _lines: list[bytes] = field(default_factory=list, repr=False)

    def segment(self, node: ast.AST) -> str:
        """The source of an expression on one line, shortened for a report."""
        return printable(self._text(node)[:_SHOWN]) or type(node).__name__

    def digest(self, node: ast.AST) -> str:
        """What tells two expressions apart that look the same when shortened."""
        text = self._text(node)
        return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16] if len(text) > _SHOWN else ""

    def _text(self, node: ast.AST) -> str:
        if not self._lines:
            self._lines = [line.encode("utf-8", "replace") for line in self.source.split("\n")]
        line, column = getattr(node, "lineno", 0), getattr(node, "col_offset", 0)
        end_line, end_column = getattr(node, "end_lineno", None), getattr(node, "end_col_offset", None)
        if not line or end_line is None or end_column is None:
            return ""
        rows = self._lines[line - 1 : end_line]
        if not rows:
            return ""
        rows = [*rows[:-1], rows[-1][:end_column]]
        rows[0] = rows[0][column:]
        text = b" ".join(rows).decode("utf-8", "replace")
        return " ".join(text.split())

    def column(self, node: ast.AST) -> int:
        """Character column, which is what an editor and SARIF count in."""
        if not self._lines:
            self._text(node)
        line, column = getattr(node, "lineno", 0), getattr(node, "col_offset", 0)
        if not 0 < line <= len(self._lines):
            return column
        return len(self._lines[line - 1][:column].decode("utf-8", "replace"))


def load(
    file: str,
    source: str,
    name: str = "__main__",
    linker: Linker | None = None,
    known: Callable[[str], Iterable[str]] | None = None,
) -> Module:
    """Parse and resolve one file. Raises SyntaxError if it does not parse."""
    if known is None:
        from .extract import members_of

        known = members_of
    try:
        tree = ast.parse(source, filename=file)
    except ValueError as e:  # a null byte, before Python 3.12
        raise SyntaxError(str(e)) from e
    except MemoryError as e:  # the older parser's way of saying "too deep"
        raise RecursionError(str(e)) from e
    names = Resolver(tree, name, linker, known, walrus=":=" in source).run()
    return Module(file, source, tree, names, name, _patterns(tree, names))


def _patterns(tree: ast.Module, names: Names) -> dict[str, str]:
    found: dict[str, str] = {}
    assigned: set[str] = set()
    for node in tree.body:
        for target in node.targets if isinstance(node, ast.Assign) else []:
            if isinstance(target, ast.Name) and target.id not in assigned:
                assigned.add(target.id)
                value = node.value if isinstance(node, ast.Assign) else None
                if isinstance(value, ast.Call) and value.args and "re.compile" in names.of(value.func):
                    text = value.args[0]
                    if isinstance(text, ast.Constant) and isinstance(text.value, str):
                        found[target.id] = text.value
            elif isinstance(target, ast.Name):
                found.pop(target.id, None)
    return found
