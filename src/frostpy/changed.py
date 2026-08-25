"""Changed lines only: what this pull request added, not what it inherited.

Adopting a gate on a codebase with history is easier if the first run only
judges the diff. `--diff <ref>` asks git which lines the working tree adds
relative to a ref, and findings on any other line are held back.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

HUNK = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")


def changed_lines(ref: str, cwd: Path | None = None) -> dict[str, set[int]] | None:
    """{path: {line, ...}} added or modified since `ref`, or None if git fails."""
    try:
        out = subprocess.run(  # frostpy: allow process.subprocess -- fixed argv, no shell, reads git
            ["git", "diff", "--unified=0", "--no-color", ref, "--"],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, ValueError):
        return None
    if out.returncode != 0:
        return None
    result: dict[str, set[int]] = {}
    current: str | None = None
    for line in out.stdout.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
            result.setdefault(current, set())
        elif line.startswith("@@") and current is not None:
            if m := HUNK.match(line):
                start = int(m.group(1))
                count = int(m.group(2) or 1)
                result[current].update(range(start, start + count))
    return result


def touches(changed: dict[str, set[int]], file: str, line: int, root: Path) -> bool:
    """Is this finding on a line the diff added? Paths are matched loosely,
    because git reports repo-relative paths and findings carry the path the
    user typed."""
    try:
        rel = str(Path(file).resolve().relative_to(root.resolve()))
    except ValueError:
        rel = file
    for candidate in (rel, file, file.lstrip("./")):
        if candidate in changed:
            return line in changed[candidate]
    # Fall back to a suffix match so `src/a.py` matches `./src/a.py`.
    for path, lines in changed.items():
        if file.endswith(path) or path.endswith(rel):
            return line in lines
    return False
