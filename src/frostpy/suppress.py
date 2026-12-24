"""Inline suppressions: an exception you can read at the point it applies.

    subprocess.run(cmd)   # frostpy: allow process.subprocess -- vetted, fixed argv

A suppression must name the capability (never a bare "ignore this line") and
must carry a reason after `--`; without one it does not apply, because an
exception nobody explained is the thing this tool exists to prevent.

At the end of a line it covers that line and no other. On a line of its own it
covers the statement below it, down to its last line; of a `def`, an `if` or a
`with`, that is the header and not the block. It has to be a real comment: the same words
inside a string are data, and data does not get to grant anything.
"""

from __future__ import annotations

import io
import re
import tokenize

from .capabilities import covers, resolve_capability

SUPPRESSION = re.compile(r"#\s*frostpy:\s*allow\s+(.+?)\s*--\s*(\S.*)$")
#: Close enough that somebody meant one, so silence would mislead them.
_ATTEMPT = re.compile(r"#\s*frostpy:\s*(allow|ignore|disable|noqa|skip)\b")

Mark = tuple[str, str]


class Marks(dict[int, Mark]):
    """line -> (capability, reason), and where each one applies."""

    def __init__(self) -> None:
        super().__init__()
        #: Lines whose comment follows code, and so covers only that line.
        self.trailing: set[int] = set()
        #: line -> the comment lines above the statement it is part of.
        self.above: dict[int, list[int]] = {}
        #: (line, why) for comments that look like suppressions and are not.
        self.problems: list[tuple[int, str]] = []
        self.used: set[int] = set()

    @property
    def unused(self) -> list[int]:
        return sorted(set(self) - self.used)


def _capabilities(words: str) -> tuple[list[str], str | None]:
    """The codes a suppression names, or what is wrong with it."""
    codes = []
    for part in words.split(","):
        code = "taint" if part.strip() == "taint" else resolve_capability(part)
        if code == "*" or part.strip() == "*":
            return [], "name the capability; there is no blanket suppression"
        if code is None:
            return [], f"unknown capability {part.strip()!r}"
        codes.append(code)
    return codes, None


def suppressions(source: str) -> Marks:
    """Every well-formed suppression in a file."""
    marks = Marks()
    if "frostpy:" not in source:
        return marks
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    except (tokenize.TokenError, SyntaxError):
        return marks  # it will not parse either, and that is reported
    waiting: list[int] = []
    start = 0  # the first line of the statement we are in, or 0
    blank = {tokenize.NL, tokenize.INDENT, tokenize.DEDENT, tokenize.NEWLINE, tokenize.COMMENT}
    for token in tokens:
        line = token.start[0]
        if token.type not in blank:
            start = start or line
            if waiting:
                marks.above[line] = waiting
                waiting = []
            continue
        if token.type == tokenize.NEWLINE and start:
            for inner in range(start + 1, line + 1):
                marks.above[inner] = marks.above.get(inner, []) + marks.above.get(start, [])
            start = 0
        if token.type != tokenize.COMMENT:
            continue
        match = SUPPRESSION.search(token.string)
        if match is None:
            if _ATTEMPT.search(token.string):
                marks.problems.append((line, "write it as `allow <capability> -- <reason>`"))
            continue
        codes, problem = _capabilities(match.group(1))
        if problem:
            marks.problems.append((line, problem))
            continue
        marks[line] = (", ".join(codes), match.group(2).strip())
        if token.line[: token.start[1]].strip():
            marks.trailing.add(line)
        else:
            waiting.append(line)
    return marks


def suppressed(marks: dict[int, Mark], line: int, capability: str) -> bool:
    """Is this capability suppressed on this line, or by a comment above it?"""
    candidates = [line]
    if line - 1 not in getattr(marks, "trailing", ()):
        candidates.append(line - 1)
    candidates += getattr(marks, "above", {}).get(line, [])
    for candidate in candidates:
        mark = marks.get(candidate)
        if mark and any(covers(code, capability) for code in mark[0].split(", ")):
            if isinstance(marks, Marks):
                marks.used.add(candidate)
            return True
    return False
