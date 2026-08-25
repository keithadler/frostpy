"""A baseline: the debt you have agreed to pay down later, written down.

Adopting a policy on a codebase with history should not mean fixing
everything on the first afternoon. `--update-baseline` records today's
findings; `--baseline` then reports only what is new. The file is plain
text, one fingerprint per line with the location beside it, so a diff shows
what someone added and review can ask why.
"""

from __future__ import annotations

from pathlib import Path

from .report import Finding

HEADER = "# frostpy baseline: findings accepted for now. New findings still fail.\n"


def write(path: Path, findings: list[Finding]) -> None:
    lines = [HEADER]
    for f in sorted(findings, key=lambda f: (f.file, f.line, f.code)):
        lines.append(f"{f.fingerprint}  {f.file}:{f.line}  {f.code}\n")
    path.write_text("".join(lines), encoding="utf-8")


def read(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    keys: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        keys.add(line.split()[0])
    return keys


def apply(findings: list[Finding], accepted: set[str]) -> tuple[list[Finding], int]:
    """(new findings, number silenced by the baseline)."""
    fresh = [f for f in findings if f.fingerprint not in accepted]
    return fresh, len(findings) - len(fresh)
