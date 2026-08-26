"""The command line: check, init, audit, capabilities.

frostpy src                       check src against the nearest frostpy.policy
frostpy src --format sarif        for code scanning
frostpy src --baseline b.txt      report only what is new
frostpy init src                  write a policy granting what the code does
frostpy audit path                no policy: what does this code reach for?
frostpy capabilities              the taxonomy
"""

from __future__ import annotations

import os
import sys
from collections import Counter
from datetime import date
from pathlib import Path

from . import baseline as baseline_mod
from .capabilities import FAMILIES, FAMILY_SUMMARY, MEMBER_CODES, explain
from .changed import changed_lines, touches
from .extract import Use, extract
from .policy import Policy, PolicyError, load
from .report import Finding, emit
from .suppress import suppressed, suppressions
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


def analyze_all(paths: list[str]) -> tuple[list[Use], list[str], list[Flow], dict[str, dict]]:
    """(uses, errors, flows, suppression marks by file) in one pass."""
    uses: list[Use] = []
    errors: list[str] = []
    flows: list[Flow] = []
    marks: dict[str, dict] = {}
    files = discover(paths)
    for file in files:
        try:
            source = file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as e:
            errors.append(f"{file}: {e}")
            continue
        try:
            uses.extend(extract(str(file), source))
            marks[str(file)] = suppressions(source)
        except SyntaxError as e:
            errors.append(f"{file}:{e.lineno}: syntax error: {e.msg}")
        except RecursionError:  # pragma: no cover - pathological file
            errors.append(f"{file}: too deeply nested to analyze")
    # Taint runs over the whole set at once, so a helper imported from another
    # file of the same project is followed into it.
    flows = project_flows(files)
    return uses, errors, flows, marks


def project_flows(files: list[Path]) -> list[Flow]:
    """Taint across every file given, resolving imports between them."""
    if not files:
        return []
    from .project import analyze

    root = Path(os.path.commonpath([str(f.resolve().parent) for f in files]))
    try:
        return analyze(root, [f.resolve() for f in files])
    except (ValueError, OSError):  # pragma: no cover - unrelated drives
        out: list[Flow] = []
        for file in files:
            try:
                out.extend(taint(str(file), file.read_text(encoding="utf-8")))
            except (OSError, UnicodeDecodeError, SyntaxError, RecursionError):
                continue
        return out


def analyze(paths: list[str]) -> tuple[list[Use], list[str]]:
    uses, errors, _, _ = analyze_all(paths)
    return uses, errors


def find_policy(start: Path) -> Path | None:
    here = start.resolve()
    for directory in [here, *here.parents]:
        candidate = directory / "frostpy.policy"
        if candidate.is_file():
            return candidate
    return None


def _findings(
    uses: list[Use], flows: list[Flow], policy: Policy, marks: dict[str, dict], today: date
) -> list[Finding]:
    """Denials and taint flows, minus anything explained by a suppression."""
    out: list[Finding] = []
    for use in sorted(uses, key=lambda u: (u.file, u.line, u.column)):
        allowed, rule = policy.verdict(use.capability, use.file, today)
        if allowed or suppressed(marks.get(use.file, {}), use.line, use.capability):
            continue
        if rule is not None and rule.forbid:
            reason = f'denied by "forbid {rule.capability}" (line {rule.line})'
            if rule.note:
                reason += f": {rule.note}"
        elif rule is not None and rule.expired(today):
            reason = f"denied: grant on line {rule.line} expired {rule.until}"
        else:
            reason = "denied by default (no rule grants it)"
        out.append(
            Finding(
                "denied",
                use.capability,
                use.file,
                use.line,
                use.column,
                f"{use.capability} {reason}",
                use.expression,
            )
        )
    for flow in sorted(flows, key=lambda f: (f.file, f.line, f.column)):
        if suppressed(marks.get(flow.file, {}), flow.line, "taint"):
            continue
        out.append(
            Finding(
                "taint",
                "taint",
                flow.file,
                flow.line,
                flow.column,
                f"untrusted input reaches a dangerous sink: {flow.source} -> {flow.sink}",
                flow.expression,
            )
        )
    return out


def run_check(
    paths: list[str],
    out,
    err,
    fmt: str,
    baseline: str | None,
    update: bool,
    today: date,
    diff: str | None = None,
) -> int:
    policy_path = find_policy(Path(paths[0] if paths else "."))
    if policy_path is None:
        print("frostpy: no frostpy.policy found; denying everything", file=err)
        policy = Policy()
    else:
        try:
            policy = load(policy_path)
        except PolicyError as e:
            print(f"frostpy: {e}", file=err)
            return 2
    uses, errors, flows, marks = analyze_all(paths)
    for message in errors:
        print(f"frostpy: {message}", file=err)
    for rule, days in policy.expiring(today):
        if days < 0:
            print(f'frostpy: policy line {rule.line}: "{rule.capability}" expired {rule.until}', file=err)
        else:
            print(f'frostpy: policy line {rule.line}: "{rule.capability}" expires in {days} days', file=err)

    findings = _findings(uses, flows, policy, marks, today)
    if diff:
        changed = changed_lines(diff, Path.cwd())
        if changed is None:
            print(f"frostpy: could not read a diff against {diff!r}; judging every line", file=err)
        else:
            root = Path.cwd()
            before = len(findings)
            findings = [f for f in findings if touches(changed, f.file, f.line, root)]
            held = before - len(findings)
            if held and fmt == "text":
                print(f"frostpy: {held} findings on unchanged lines not shown", file=err)
    if update and baseline:
        baseline_mod.write(Path(baseline), findings)
        print(f"frostpy: wrote {len(findings)} findings to {baseline}", file=err)
        return 0
    silenced = 0
    if baseline:
        findings, silenced = baseline_mod.apply(findings, baseline_mod.read(Path(baseline)))
    emit(fmt, findings, len(discover(paths)), out)
    if silenced and fmt == "text":
        print(f"({silenced} accepted by the baseline)", file=out)
    if errors:
        return 2
    return 1 if findings else 0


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
    print("\n".join(lines) + "\n", file=out, end="")
    return 0


def run_audit(paths: list[str], out, err) -> int:
    uses, errors, flows, _ = analyze_all(paths)
    for message in errors:
        print(f"frostpy: {message}", file=err)
    files = len(discover(paths))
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


def run_deps(paths: list[str], out, err, verbose: bool = False, fmt: str = "text") -> int:
    """What did you install, and what does it do before you call anything?"""
    from .deps import report, scan

    if paths:
        root = Path(paths[0])
    else:
        root = Path(next((p for p in sys.path if p.endswith("site-packages")), "."))
        print(f"frostpy: scanning {root}", file=err)
    if not root.is_dir():
        print(f"frostpy: {root} is not a directory", file=err)
        return 2
    packages = scan(root)
    if fmt == "json":
        import json

        json.dump(
            {
                "packages": [
                    {
                        "name": p.name,
                        "files": p.files,
                        "install_time": len(p.install_time),
                        "at_import": len(p.at_import),
                        "at_call": len(p.at_call),
                        "alarming_on_import": [
                            {"capability": u.capability, "file": u.file, "line": u.line} for u in p.alarming
                        ],
                        "exfiltration": [
                            {"source": f.source, "sink": f.sink, "file": f.file, "line": f.line}
                            for f in p.exfiltration
                        ],
                    }
                    for p in packages
                ]
            },
            out,
            indent=2,
        )
        print("", file=out)
        return 1 if any(p.install_time or p.alarming or p.exfiltration for p in packages) else 0
    flagged = report(packages, out, verbose)
    return 1 if flagged else 0


def run_capabilities(out) -> int:
    for family in FAMILIES:
        print(f"{family:<12} {FAMILY_SUMMARY[family]}", file=out)
        for code in MEMBER_CODES:
            if code.startswith(family + "."):
                print(f"  {code}", file=out)
    return 0


USAGE = """frostpy - a deny-by-default capability linter for Python

  frostpy <paths...>            check against the nearest frostpy.policy
  frostpy init <paths...>       print a policy granting what the code does today
  frostpy audit <paths...>      no policy: report what the code reaches for
  frostpy deps [path]           what an installed tree does at install and import
  frostpy capabilities          print the taxonomy
  frostpy explain <capability>  what one capability means and how to grant it

  --format text|json|sarif|github   output format (default text)
  --baseline <file>                 report only findings not in the baseline
  --update-baseline                 rewrite the baseline from today's findings
  --diff <ref>                      report only findings on lines changed since ref
  --today YYYY-MM-DD                evaluate expiring grants as of this date

exit: 0 clean, 1 findings, 2 error
"""


def main(argv: list[str] | None = None, out=None, err=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out = out or sys.stdout
    err = err or sys.stderr
    if not argv or argv[0] in {"-h", "--help"}:
        print(USAGE, file=out, end="")
        return 0

    fmt = "text"
    baseline: str | None = None
    update = False
    diff: str | None = None
    today = date.today()
    positional: list[str] = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg == "--format":
            i += 1
            fmt = argv[i] if i < len(argv) else "text"
            if fmt not in {"text", "json", "sarif", "github"}:
                print(f"frostpy: unknown format {fmt!r}", file=err)
                return 2
        elif arg == "--baseline":
            i += 1
            baseline = argv[i] if i < len(argv) else None
        elif arg == "--update-baseline":
            update = True
        elif arg == "--diff":
            i += 1
            diff = argv[i] if i < len(argv) else None
            if diff is None:
                print("frostpy: --diff needs a git ref", file=err)
                return 2
        elif arg == "--today":
            i += 1
            try:
                today = date.fromisoformat(argv[i])
            except (ValueError, IndexError):
                print("frostpy: --today needs a YYYY-MM-DD date", file=err)
                return 2
        elif arg.startswith("--"):
            print(f"frostpy: unknown option {arg}", file=err)
            return 2
        else:
            positional.append(arg)
        i += 1

    if not positional:
        print(USAGE, file=out, end="")
        return 0
    command, rest = positional[0], positional[1:]
    if command == "capabilities":
        return run_capabilities(out)
    if command == "init":
        return run_init(rest or ["."], out, err)
    if command == "audit":
        return run_audit(rest or ["."], out, err)
    if command == "explain":
        if not rest:
            print("frostpy: explain needs a capability, e.g. frostpy explain pickle", file=err)
            return 2
        text = explain(" ".join(rest))
        if text is None:
            print(f"frostpy: unknown capability {' '.join(rest)!r}", file=err)
            return 2
        print(text, file=out)
        return 0
    if command == "deps":
        return run_deps(rest, out, err, verbose="--verbose" in argv, fmt=fmt)
    return run_check(positional, out, err, fmt, baseline, update, today, diff)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
