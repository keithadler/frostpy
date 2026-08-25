"""The policy file: what this project may do, in plain words.

    policy "etl-job"
    may use the network         -- pulls the nightly extract
    may use pickle in "src/legacy/*"   -- old cache format, rewrite by Q4
    forbid shell commands       -- nothing here should shell out

Grammar, one rule per line: `policy "<name>"`, `may use <capability>
[in "<glob>"]`, `forbid <capability>`, `--` starts a comment. Everything not
granted is denied, which is the whole idea.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import date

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

    def applies_to(self, path: str) -> bool:
        return self.glob is None or fnmatch.fnmatch(path, self.glob)

    def expired(self, today: date) -> bool:
        return self.until is not None and today > self.until


@dataclass
class Policy:
    name: str = "unnamed"
    rules: list[Rule] = field(default_factory=list)
    path: str | None = None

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
_MAY = re.compile(r'^may use\s+(.+?)(?:\s+in\s+"([^"]*)")?(?:\s+until\s+(\d{4}-\d{2}-\d{2}))?$')
_FORBID = re.compile(r"^forbid\s+(.+)$")


def parse(text: str, path: str | None = None) -> Policy:
    policy = Policy(path=path)
    for number, raw in enumerate(text.splitlines(), start=1):
        body, _, note = raw.partition("--")
        body, note = body.strip(), note.strip()
        if not body:
            continue
        if m := _POLICY.match(body):
            policy.name = m.group(1)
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
