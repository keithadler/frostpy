"""Changed lines only: what this branch added, not what it inherited.

Adopting a gate on a codebase with history is easier if the first run only
judges the diff. `--diff <ref>` asks git which lines the working tree adds
since the branch left `ref`, and findings on any other line are held back.

Holding a finding back is a decision to stay quiet, so every doubt goes the
other way. A file git does not track in this repository (new, ignored, part of
a submodule, outside it altogether) has no history to inherit from and is
judged in full, and if git cannot answer then everything is judged.

Line numbers are not enough on their own. Changing `from .safe import run` to
`from subprocess import run` makes every untouched `run(...)` below it a new
finding, and so does deleting the suppression or the grant that covered it. So
a finding is inherited only if the same check would have reported it before.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")

# The prefixes, renames, submodule format and external tools are all user
# configuration, and any of them would change what this has to parse.
_DIFF = ["diff", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--submodule=short"]


@dataclass
class Changes:
    """What the working tree changed since a commit."""

    root: Path
    base: str
    #: Files in git's index. Anything else is new as far as this repo knows.
    tracked: set[Path]
    #: Files that differ from the base.
    changed: set[Path]
    _whole: dict[Path, bool] = field(default_factory=dict)
    _lines: dict[Path, set[int]] = field(default_factory=dict)
    _blobs: dict[Path, bytes | None] = field(default_factory=dict)

    def whole(self, file: Path) -> bool:
        """Does every line of this file count as changed?"""
        if file not in self._whole:
            self._whole[file] = self._has_no_history(file)
        return self._whole[file]

    def _has_no_history(self, file: Path) -> bool:
        if file.resolve() not in self.tracked:
            return True
        # A link that points somewhere else now brings all of it along.
        for part in [file, *file.parents]:
            if part.is_symlink():
                link = part.parent.resolve() / part.name
                if link.is_relative_to(self.root) and (link not in self.tracked or link in self.changed):
                    return True
        try:
            data = file.read_bytes()
        except OSError:
            return True
        # Python ends a line at a lone \r and git does not, so the two would
        # be talking about different lines.
        return b"\r" in data.replace(b"\r\n", b"")

    def touch(self, file: Path, first: int, last: int) -> bool:
        """Did the change touch any line of this expression?

        The whole expression, because adding `shell=True` to the third line of
        a call is what makes it a finding, and the call starts two lines up.
        """
        if self.whole(file):
            return True
        file = file.resolve()
        if file not in self.changed:
            return False
        if file not in self._lines:
            self._lines[file] = self._added(file)
        return any(line in self._lines[file] for line in range(first, max(first, last) + 1))

    def _added(self, file: Path) -> set[int]:
        # One file at a time, so that nothing in the output has to say whose
        # lines these are. Every line of content starts with `+`, `-` or `\`,
        # so a file cannot forge a hunk header either.
        name = file.relative_to(self.root).as_posix()
        patch = _git(["--literal-pathspecs", *_DIFF, "--unified=0", self.base, "--", name], self.root)
        out: set[int] = set()
        for line in (patch or b"").split(b"\n"):
            if match := HUNK.match(line):
                start, count = int(match.group(1)), int(match.group(2) or 1)
                out.update(range(start, start + count))
        return out

    def before(self, file: Path) -> bytes | None:
        """What a file said at the branch point, or None if it was not there."""
        file = file.parent.resolve() / file.name
        if file.is_symlink() and file not in self.changed:
            file = file.resolve()
        if not file.is_relative_to(self.root) or (file in self.tracked and file not in self.changed):
            try:
                return file.read_bytes()
            except OSError:
                return None
        if file not in self._blobs:
            name = f"{self.base}:{file.relative_to(self.root).as_posix()}"
            self._blobs[file] = _git(["cat-file", "blob", name], self.root)
        return self._blobs[file]

    def deleted(self, under: Path) -> list[Path]:
        """Files below a directory that were there at the branch point only."""
        top = under.resolve()
        gone = [file for file in self.changed if file.is_relative_to(top) and not os.path.lexists(file)]
        return [under / file.relative_to(top) for file in sorted(gone)]


def _git(args: list[str], cwd: Path) -> bytes | None:
    try:
        # frostpy: allow process.subprocess -- fixed argv, no shell, only reads git
        out = subprocess.run(["git", *args], cwd=cwd, capture_output=True, check=False)
    except (OSError, ValueError):
        return None
    return out.stdout if out.returncode == 0 else None


def changed_lines(ref: str, cwd: Path) -> Changes | None:
    """What changed since the branch left `ref`, or None if git cannot say."""
    top = _git(["rev-parse", "--show-toplevel"], cwd)
    # Resolving the ref first means nothing the user typed is ever read as an option.
    commit = _git(["rev-parse", "--verify", "--end-of-options", f"{ref}^{{commit}}"], cwd)
    if top is None or commit is None:
        return None
    root = Path(top.decode("utf-8", "surrogateescape").rstrip("\n")).resolve()
    base = commit.decode().strip()
    # What `ref` gained since the branch point is not this branch's doing.
    if fork := _git(["merge-base", base, "HEAD"], root):
        base = fork.decode().strip()
    changed = _git([*_DIFF, "--name-only", "-z", base, "--"], root)
    tracked = _git(["ls-files", "-z"], root)
    if changed is None or tracked is None:
        return None
    return Changes(root, base, _paths(root, tracked), _paths(root, changed))


def _paths(root: Path, listing: bytes) -> set[Path]:
    return {root / name.decode("utf-8", "surrogateescape") for name in listing.split(b"\0") if name}
