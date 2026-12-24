"""A baseline: the debt you have agreed to pay down later, written down.

Adopting a policy on a codebase with history should not mean fixing
everything on the first afternoon. `--update-baseline` records today's
findings; `--baseline` then reports only what is new. The file is plain
text, one fingerprint per line with the location beside it, so a diff shows
what someone added and review can ask why.

Each line accepts one finding. Two identical `eval(x)` calls in a file share a
fingerprint, so accepting one does not accept the second. The path counts too:
two services with a policy each can both have an `app.py`, and accepting
something in one says nothing about the other.
"""

from __future__ import annotations

import os
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .discover import printable
from .report import Finding

HEADER = "# frostpy baseline: findings accepted for now. New findings still fail.\n"
#: Files written before this line existed did not say where a path starts, and
#: are matched on the fingerprint alone.
_ANCHOR = "# Paths are relative to this file."

Key = tuple[str, str]


class BaselineError(Exception):
    """A baseline that cannot be read or written, with a reason."""


@dataclass
class Accepted:
    """What a baseline file accepts, and how often."""

    entries: Counter[Key] = field(default_factory=Counter)
    anchored: bool = True


def _location(finding: Finding, directory: Path) -> str:
    """Where a finding is, seen from the baseline: the same on every machine."""
    try:
        path = os.path.relpath(finding.path or finding.file, directory)
    except ValueError:  # another drive
        path = finding.identity or finding.file
    return printable(path.replace(os.sep, "/"))


def write(path: Path, findings: list[Finding]) -> None:
    directory = path.absolute().parent
    lines = [HEADER, _ANCHOR + "\n"]
    for f in sorted(findings, key=lambda f: (_location(f, directory), f.line, f.code)):
        lines.append(f"{f.fingerprint}  {_location(f, directory)}:{f.line}  {f.code}\n")
    try:
        path.write_text("".join(lines), encoding="utf-8")
    except OSError as e:
        raise BaselineError(f"cannot write {printable(str(path))}: {e.strerror}") from e


def read(path: Path) -> Accepted:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise BaselineError(f"cannot read {printable(str(path))}: {e}") from e
    accepted = Accepted(anchored=_ANCHOR in text.split("\n"))
    for line in text.split("\n"):
        if line.strip() and not line.startswith("#"):
            fingerprint, _, rest = line.strip().partition("  ")
            location = rest.rpartition("  ")[0].rpartition(":")[0]
            accepted.entries[fingerprint, location if accepted.anchored else ""] += 1
    return accepted


def apply(findings: list[Finding], accepted: Accepted, directory: Path) -> tuple[list[Finding], int]:
    """(new findings, how many accepted entries no longer match anything)."""
    left = Counter(accepted.entries)
    fresh = []
    for f in findings:
        key = (f.fingerprint, _location(f, directory) if accepted.anchored else "")
        if left[key] > 0:
            left[key] -= 1
        else:
            fresh.append(f)
    return fresh, sum(left.values())
