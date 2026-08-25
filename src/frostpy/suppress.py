"""Inline suppressions: an exception you can read at the point it applies.

    subprocess.run(cmd)   # frostpy: allow process.subprocess -- vetted, fixed argv

A suppression must name the capability (never a bare "ignore this line") and
must carry a reason after `--`; without one it does not apply, because an
exception nobody explained is the thing this tool exists to prevent.
"""

from __future__ import annotations

import re

SUPPRESSION = re.compile(r"#\s*frostpy:\s*allow\s+([A-Za-z0-9_.*]+)\s*--\s*(.+)$")


def suppressions(source: str) -> dict[int, tuple[str, str]]:
    """line number -> (capability, reason) for every well-formed suppression."""
    out: dict[int, tuple[str, str]] = {}
    for number, line in enumerate(source.splitlines(), start=1):
        if m := SUPPRESSION.search(line):
            out[number] = (m.group(1), m.group(2).strip())
    return out


def suppressed(marks: dict[int, tuple[str, str]], line: int, capability: str) -> bool:
    """Is this capability suppressed on this line (or the line above it)?"""
    from .capabilities import covers

    for candidate in (line, line - 1):
        mark = marks.get(candidate)
        if mark and covers(mark[0], capability):
            return True
    return False
