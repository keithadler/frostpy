"""The command line: check, init, audit, capabilities.

    frostpy src                 check src against the nearest frostpy.policy
    frostpy init src            write a policy granting what the code does today
    frostpy audit path          no policy: report what this code reaches for
    frostpy capabilities        the taxonomy
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from pathlib import Path

from .capabilities import FAMILIES, FAMILY_SUMMARY, MEMBER_CODES
from .extract import Use, extract
from .policy import Policy, PolicyError, parse
from .taint import Flow, taint

SKIP_DIRS = {".git", ".venv", "venv", "__pycache__", ".mypy_cache", ".pytest_cache", "build", "dist", ".tox"}


def discover(paths: list[str]) -> list[Path]:
    """Every .py file under the given paths, skipping the usual noise."""
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_file() and p.suffix == ".py":
            out.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".")]
                out.extend(Path(root) / f for f in sorted(files) if f.endswith(".py"))
    return sorted(set(out))


def analyze(paths: list[str]) -> tuple[list[Use], list[str]]:
    """(uses, errors). A file that does not parse is an error, never silence."""
    uses, errors, _ = analyze_all(paths)
    return uses, errors


def analyze_all(paths: list[str]) -> tuple[list[Use], list[str], list[Flow]]:
    """(uses, errors, taint flows) in one pass over the files."""
    uses: list[Use] = []
    errors: list[str] = []
    flows: list[Flow] = []
    for file in discover(paths):
        try:
            source = file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            errors.append(f"{file}: {e}")
            continue
        try:
            uses.extend(extract(str(file), source))
            flows.extend(taint(str(file), source))
        except SyntaxError as e:
            errors.append(f"{file}:{e.lineno}: syntax error: {e.msg}")
        except RecursionError:  # pragma: no cover - pathological file
            errors.append(f"{file}: too deeply nested to analyze")
    return uses, errors, flows


def find_policy(start: Path) -> Path | None:
    """Nearest frostpy.policy at or above `start`."""
    here = start.resolve()
    for directory in [here, *here.parents]:
        candidate = directory / "frostpy.policy"
        if candidate.is_file():
            return candidate
    return None


def run_check(paths: list[str], out, err) -> int:
    policy_path = find_policy(Path(paths[0] if paths else "."))
    if policy_path is None:
        print("frostpy: no frostpy.policy found; denying everything", file=err)
        policy = Policy()
    else:
        try:
            policy = parse(policy_path.read_text(encoding="utf-8"), str(policy_path))
        except PolicyError as e:
            print(f"frostpy: {policy_path}: {e}", file=err)
            return 2
    uses, errors = analyze(paths)
    for message in errors:
        print(f"frostpy: {message}", file=err)
    denied = 0
    for use in sorted(uses, key=lambda u: (u.file, u.line, u.column)):
        allowed, rule = policy.verdict(use.capability, use.file)
        if allowed:
            continue
        denied += 1
        if rule is not None and rule.forbid:
            reason = f'denied by "forbid {rule.capability}" (line {rule.line})'
            if rule.note:
                reason += f": {rule.note}"
        else:
            reason = "denied by default (no rule grants it)"
        print(f"{use.file}:{use.line}:{use.column}: {use.capability} {reason}: {use.expression}", file=out)
    files = len(discover(paths))
    print(f"\n{files} files, {denied} denied", file=out)
    if errors:
        return 2
    return 1 if denied else 0


def run_init(paths: list[str], out, err) -> int:
    uses, errors = analyze(paths)
    for message in errors:
        print(f"frostpy: {message}", file=err)
    by_capability: dict[str, list[Use]] = {}
    for use in uses:
        by_capability.setdefault(use.capability, []).append(use)
    lines = ['policy "generated"']
    for capability in sorted(by_capability):
        where = by_capability[capability]
        note = f"{where[0].file}:{where[0].line}"
        if len(where) > 1:
            note += f" and {len(where) - 1} more"
        lines.append(f"may use {capability:<24} -- {note}")
    text = "\n".join(lines) + "\n"
    print(text, file=out, end="")
    return 0


def run_audit(paths: list[str], out, err) -> int:
    uses, errors, flows = analyze_all(paths)
    for message in errors:
        print(f"frostpy: {message}", file=err)
    files = len(discover(paths))
    # Alarming things first: a flow is a vulnerability, a capability is a fact.
    if flows:
        print("UNTRUSTED INPUT REACHING A DANGEROUS SINK", file=out)
        for f in flows:
            print(f"  {f.file}:{f.line}:{f.column}  {f.source} -> {f.sink}: {f.expression}", file=out)
        print("", file=out)
    counts = Counter(u.capability for u in uses)
    print(f"{files} files, {len(uses)} capability uses, {len(flows)} taint flows", file=out)
    for capability, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {capability:<24} {count}", file=out)
    for capability in ("codegen.eval", "codegen.exec", "deserialize.pickle", "deserialize.yaml"):
        for use in (u for u in uses if u.capability == capability):
            print(f"  ! {use.file}:{use.line} {use.capability}: {use.expression}", file=out)
    return 0


def run_capabilities(out) -> int:
    for family in FAMILIES:
        print(f"{family:<12} {FAMILY_SUMMARY[family]}", file=out)
        for code in MEMBER_CODES:
            if code.startswith(family + "."):
                print(f"  {code}", file=out)
    return 0


USAGE = """frostpy - a deny-by-default capability linter for Python

  frostpy <paths...>        check against the nearest frostpy.policy
  frostpy init <paths...>   print a policy granting what the code does today
  frostpy audit <paths...>  no policy: report what the code reaches for
  frostpy capabilities      print the taxonomy
"""


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out = out or sys.stdout
    err = err or sys.stderr
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE, file=out, end="")
        return 0
    command, rest = argv[0], argv[1:]
    if command == "capabilities":
        return run_capabilities(out)
    if command == "init":
        return run_init(rest or ["."], out, err)
    if command == "audit":
        return run_audit(rest or ["."], out, err)
    return run_check(argv, out, err)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
