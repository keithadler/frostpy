"""The policy file: what this project may do, in plain words.

    policy "etl-job"
    may use the network         -- pulls the nightly extract
    may use pickle in "src/legacy/*"   -- old cache format, rewrite by Q4
    forbid shell commands       -- nothing here should shell out

Grammar, one rule per line: `policy "<name>"`, `may use <capability>
[in "<glob>"]`, `forbid <capability>`, `--` starts a comment. Everything not
granted is denied, which is the whole idea.

A glob is matched against the path relative to the project's `frostpy.policy`,
with forward slashes, so `src/legacy/*` means the same thing whatever directory
the check runs from. That goes for inherited rules too: a shared base speaks
about the project that extends it, not about the directory it is kept in.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import date
from pathlib import Path

from .capabilities import covers, resolve_capability


class PolicyError(Exception):
    """A policy file that does not parse."""


@dataclass
class Rule:
    capability: str
    glob: str | None
    note: str
    line: int
    forbid: bool = False
    until: date | None = None
    #: The file this rule came from, when that is not the policy itself.
    origin: str | None = None

    @property
    def where(self) -> str:
        """`line 4`, or `line 4 of shared/base.policy` for an inherited rule."""
        return f"line {self.line} of {self.origin}" if self.origin else f"line {self.line}"

    def applies_to(self, path: str) -> bool:
        return self.glob is None or fnmatch.fnmatch(path, self.glob)

    def expired(self, today: date) -> bool:
        return self.until is not None and today > self.until


@dataclass
class Policy:
    name: str = "unnamed"
    rules: list[Rule] = field(default_factory=list)
    path: str | None = None
    extends: list[str] = field(default_factory=list)

    def verdict(self, capability: str, file: str, today: date | None = None) -> tuple[bool, Rule | None]:
        """(allowed, rule). A `forbid` beats a `may use`; default is deny.

        An expired grant does not grant: the exception you gave yourself in
        March stops holding the door open in December.
        """
        today = today or date.today()
        grant: Rule | None = None
        lapsed: Rule | None = None
        for rule in self.rules:
            if not rule.applies_to(file) or not covers(rule.capability, capability):
                continue
            if rule.forbid:
                return False, rule
            if rule.expired(today):
                # Remember it, so the denial can say the grant lapsed rather
                # than pretending nobody ever wrote one.
                lapsed = lapsed or rule
                continue
            grant = grant or rule
        if grant:
            return True, grant
        return False, lapsed

    def expiring(self, today: date | None = None, within: int = 14) -> list[tuple[Rule, int]]:
        """Grants with an `until` that has passed or is close, with days left."""
        today = today or date.today()
        out = []
        for rule in self.rules:
            if rule.until is None:
                continue
            days = (rule.until - today).days
            if days <= within:
                out.append((rule, days))
        return out


_POLICY = re.compile(r'^policy\s+"([^"]*)"$')
_EXTENDS = re.compile(r'^extends\s+"([^"]*)"$')
_MAY = re.compile(r'^may use\s+(.+?)(?:\s+in\s+"([^"]*)")?(?:\s+until\s+(\d{4}-\d{2}-\d{2}))?$')
_FORBID = re.compile(r"^forbid\s+(.+)$")


def _split_note(line: str) -> tuple[str, str]:
    """Split off a `--` comment, but not at a `--` inside a quoted glob."""
    quoted = False
    for index, char in enumerate(line):
        if char == '"':
            quoted = not quoted
        elif not quoted and line.startswith("--", index):
            return line[:index].strip(), line[index + 2 :].strip()
    return line.strip(), ""


#: Characters that some viewers break a line at, that reorder what is shown, or
#: that nobody can see. A rule must not be able to look like part of a comment.
#: The joiners U+200C and U+200D are not here: some languages are written with them.
_DECEPTIVE = re.compile("[\r\v\f\x1c-\x1e\x85\u200b\u2028\u2029\u202a-\u202e\u2060-\u2069\ufeff]")


def parse(text: str, path: str | None = None) -> Policy:
    policy = Policy(path=path)
    for number, raw in enumerate(text.replace("\r\n", "\n").split("\n"), start=1):
        if hidden := _DECEPTIVE.search(raw):
            raise PolicyError(f"line {number}: contains the invisible character U+{ord(hidden[0]):04X}")
        body, note = _split_note(raw)
        if not body:
            continue
        if m := _POLICY.match(body):
            policy.name = m.group(1)
            continue
        if m := _EXTENDS.match(body):
            policy.extends.append(m.group(1))
            continue
        forbid = False
        until: date | None = None
        if m := _MAY.match(body):
            words, glob = m.group(1).strip(), m.group(2)
            if m.group(3):
                try:
                    until = date.fromisoformat(m.group(3))
                except ValueError as e:
                    raise PolicyError(f"line {number}: bad date {m.group(3)!r}") from e
        elif m := _FORBID.match(body):
            words, glob, forbid = m.group(1).strip(), None, True
        else:
            raise PolicyError(f"line {number}: cannot read {body!r}")
        capability = resolve_capability(words)
        if capability is None:
            raise PolicyError(f"line {number}: unknown capability {words!r}")
        policy.rules.append(Rule(capability, glob, note, number, forbid, until))
    return policy


def _from_disk(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as e:
        raise PolicyError(f"{path}: {e.strerror}") from e


def load(
    path: Path, read: Callable[[Path], bytes] = _from_disk, _seen: frozenset[Path] = frozenset()
) -> Policy:
    """Parse a policy and merge in every base it `extends`.

    A base is resolved relative to the file that names it, so a shared policy
    can live one directory up or in a package. The child's rules come last,
    which matters only for `forbid`: a base that forbids something stays
    forbidden, because an inherited prohibition you can silently drop is not a
    prohibition. `read` is where the files come from, which for `--diff` is git.
    """
    path = path.resolve()
    if path in _seen:
        raise PolicyError(f"{path}: circular extends")
    try:
        text = read(path).decode("utf-8-sig")
    except UnicodeDecodeError as e:
        raise PolicyError(f"{path}: {e}") from e
    try:
        policy = parse(text, str(path))
    except PolicyError as e:
        raise PolicyError(f"{path}: {e}") from e
    if not policy.extends:
        return policy
    merged: list[Rule] = []
    for base in policy.extends:
        parent = load((path.parent / base).resolve(), read, _seen | {path})
        merged.extend(replace(rule, origin=rule.origin or base) for rule in parent.rules)
    merged.extend(policy.rules)
    policy.rules = merged
    return policy
