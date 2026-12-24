"""The command line: check, init, audit, deps, capabilities, explain.

frostpy src                       check src against the nearest frostpy.policy
frostpy src --format sarif        for code scanning
frostpy src --baseline b.txt      report only what is new
frostpy init src                  write a policy granting what the code does
frostpy audit path                no policy: what does this code reach for?
frostpy deps                      what does the installed tree do on its own?
frostpy capabilities              the taxonomy

Exit codes are the interface a build depends on: 0 means every file was read
and nothing was found, 1 means findings, 2 means the answer is not known.
"""

from __future__ import annotations

import os
import sys
import threading
import traceback
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import TextIO

from . import __version__
from . import baseline as baseline_mod
from .baseline import BaselineError
from .capabilities import FAMILIES, FAMILY_SUMMARY, MEMBER_CODES, explain
from .changed import Changes, changed_lines
from .discover import SUFFIXES, discover, label, printable, relative_to
from .extract import Use
from .policy import Policy, PolicyError, load
from .project import Project, Result
from .report import FORMATS, Finding, emit
from .source import decode
from .suppress import Marks, suppressed, suppressions
from .taint import Flow


@dataclass
class Analysis:
    """Every file asked about, with what it does and what went wrong."""

    results: list[Result] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    #: file -> the argument it was found under, which decides its policy
    origin: dict[Path, Path] = field(default_factory=dict)
    #: policies further down, which no path argument asked to apply
    unapplied: list[Path] = field(default_factory=list)
    #: the directory imports are resolved from
    root: Path = field(default_factory=Path.cwd)

    @property
    def uses(self) -> list[Use]:
        return [use for r in self.results for use in r.uses]

    @property
    def flows(self) -> list[Flow]:
        return [flow for r in self.results for flow in r.flows]


def analyze(paths: list[str]) -> Analysis:
    """Everything under the given paths, as one project, so that a helper
    imported from another file is followed into it."""
    files = discover(paths)
    if not files.found:
        return Analysis([], files.problems)
    root = Path(os.path.commonpath([str(f.parent) for f in files.found]))
    # `frostpy src` with one package in it starts inside that package, where
    # `from pkg.utils import run` would look like somebody else's `pkg`.
    while (root / "__init__.py").is_file():
        root = root.parent
    results = Project(root, files.found, label).run()
    errors = files.problems + [r.error for r in results if r.error]
    return Analysis(results, errors, files.found, files.policies, root)


def find_policy(start: Path, exists: Callable[[Path], bool] = os.path.lexists) -> Path | None:
    """The nearest policy at or above a path. One that is there and cannot be
    read, such as a broken link, is an error and not a reason to look further."""
    for directory in [start, *start.parents]:
        candidate = directory / "frostpy.policy"
        if exists(candidate):
            return candidate
    return None


@dataclass
class Governed:
    """A policy, and the directory its globs are relative to."""

    policy: Policy
    root: Path

    def name(self, path: Path) -> str:
        return relative_to(path, self.root) or path.as_posix()


def _policies(starts: Iterable[Path], err: TextIO) -> dict[Path, Governed]:
    """The policy that governs each path argument: the nearest one above it."""
    out: dict[Path, Governed] = {}
    loaded: dict[Path | None, Governed] = {}
    for start in starts:
        found = find_policy(start)
        if found not in loaded:
            if found is None:
                print("frostpy: no frostpy.policy found; denying everything", file=err)
                loaded[found] = Governed(Policy(), Path.cwd())
            else:
                loaded[found] = Governed(load(found), found.parent)
        out[start] = loaded[found]
    return out


def _denials(result: Result, governed: Governed, marks: Marks, today: date) -> list[Finding]:
    """Denials and taint flows in one file, minus what a suppression explains."""
    identity = governed.name(result.path)
    out: list[Finding] = []
    for use in sorted(result.uses, key=lambda u: (u.line, u.column)):
        # Asked first, so a suppression the policy made redundant still counts
        # as matching something.
        excused = suppressed(marks, use.line, use.capability)
        allowed, rule = governed.policy.verdict(use.capability, identity, today)
        if allowed or excused:
            continue
        if rule is not None and rule.forbid:
            reason = f'denied by "forbid {rule.capability}" ({rule.where})'
            if rule.note:
                reason += f": {rule.note}"
        elif rule is not None and rule.expired(today):
            reason = f"denied: grant on {rule.where} expired {rule.until}"
        else:
            reason = "denied by default (no rule grants it)"
        message = f"{use.capability} {reason}"
        out.append(
            Finding(
                "denied",
                use.capability,
                result.file,
                use.line,
                use.column,
                message,
                use.expression,
                identity,
                use.end_line,
                use.digest,
                result.path,
            )
        )
    for flow in sorted(result.flows, key=lambda f: (f.line, f.column)):
        if suppressed(marks, flow.line, "taint"):
            continue
        message = f"untrusted input reaches a dangerous sink: {flow.source} -> {flow.sink}"
        out.append(
            Finding(
                "taint",
                "taint",
                result.file,
                flow.line,
                flow.column,
                message,
                flow.expression,
                identity,
                flow.end_line,
                flow.digest,
                result.path,
            )
        )
    return out


class History:
    """The same check at the branch point, to tell inherited from introduced."""

    def __init__(self, changes: Changes, analysis: Analysis) -> None:
        self.changes = changes
        self.analysis = analysis
        self._policies: dict[Path, Governed | None] = {}
        self._results: dict[Path, Result] | None = None

    def _result(self, path: Path) -> Result | None:
        """What this file did then, seen together with the rest of the project
        as it was: a line can come to mean something else through any of them."""
        if self._results is None:
            files = [r.path for r in self.analysis.results]
            deleted = [p for p in self.changes.deleted(self.analysis.root) if p.suffix in SUFFIXES]
            there = [p for p in [*files, *deleted] if self.changes.before(p) is not None]
            project = Project(self.analysis.root, there, label, self._source)
            self._results = {r.path: r for r in project.run()}
        return self._results.get(path)

    def _source(self, path: Path) -> str:
        return decode(self.changes.before(path) or b"")

    def _read(self, path: Path) -> bytes:
        data = self.changes.before(path)
        if data is None:
            raise PolicyError(f"{path}: not there before")
        return data

    def _policy(self, start: Path) -> Governed | None:
        """What governed this path then. No policy denied everything; one that
        did not parse settled nothing, so nothing was inherited from it."""
        if start not in self._policies:
            found = find_policy(start, lambda path: self.changes.before(path) is not None)
            try:
                self._policies[start] = (
                    Governed(load(found, self._read), found.parent) if found else Governed(Policy(), start)
                )
            except PolicyError:
                self._policies[start] = None
        return self._policies[start]

    def introduced(self, findings: list[Finding], result: Result, start: Path, today: date) -> list[Finding]:
        """The findings in one file that this change is responsible for.

        A line that did not change can still mean something new: an import
        above it, a suppression beside it, a grant in the policy or a helper in
        another file may have. So it is held back only if it would have been
        reported before.
        """
        path = result.path
        untouched = [f for f in findings if not self.changes.touch(path, f.line, f.end_line)]
        if not untouched:
            return findings
        policy, before = self._policy(start), self._result(path)
        if policy is None or before is None or before.error:
            return findings
        known: Counter[tuple[str, str, str]] = Counter()
        marks = suppressions(before.source)
        for use in before.uses:
            allowed, _ = policy.policy.verdict(use.capability, policy.name(path), today)
            if not allowed and not suppressed(marks, use.line, use.capability):
                known[use.capability, use.expression, use.digest] += 1
        for flow in before.flows:
            if not suppressed(marks, flow.line, "taint"):
                known["taint", flow.expression, flow.digest] += 1
        held = []
        for f in untouched:
            if known[f.code, f.expression, f.digest] > 0:
                known[f.code, f.expression, f.digest] -= 1
                held.append(f)
        return [f for f in findings if f not in held]


@dataclass
class Options:
    """What the command line asked for."""

    format: str = "text"
    baseline: str | None = None
    update_baseline: bool = False
    diff: str | None = None
    today: date = field(default_factory=date.today)
    verbose: bool = False


def run_check(paths: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    analysis = analyze(paths)
    starts = dict.fromkeys(analysis.origin.values()) or {Path(os.path.abspath(paths[0])): None}
    try:
        governed = _policies(starts, err)
    except PolicyError as e:
        print(f"frostpy: {e}", file=err)
        return 2
    for message in analysis.errors:
        print(f"frostpy: {message}", file=err)
    for policy in {id(g): g.policy for g in governed.values()}.values():
        for rule, days in policy.expiring(opts.today):
            when = f"expired {rule.until}" if days < 0 else f"expires in {days} days"
            print(f'frostpy: policy {rule.where}: "{rule.capability}" {when}', file=err)

    for path in analysis.unapplied:
        if path.parent not in starts:
            print(f"frostpy: {label(path)} is not applied; pass its directory as a path too", file=err)

    changes = changed_lines(opts.diff, Path.cwd()) if opts.diff else None
    history = History(changes, analysis) if changes else None
    if opts.diff and changes is None:
        print(f"frostpy: could not read a diff against {opts.diff!r}; judging every line", file=err)

    findings: list[Finding] = []
    held = 0
    for result in analysis.results:
        marks = suppressions(result.source)
        start = analysis.origin[result.path]
        found = _denials(result, governed[start], marks, opts.today)
        kept = history.introduced(found, result, start, opts.today) if history else found
        findings += kept
        held += len(found) - len(kept)
        for line, problem in marks.problems:
            print(f"frostpy: {result.file}:{line}: suppression ignored: {problem}", file=err)
        for line in marks.unused if result.error is None else []:
            print(f"frostpy: {result.file}:{line}: suppression matches nothing here", file=err)
    if held:
        print(f"frostpy: {held} findings that were there before not shown", file=err)

    silenced = stale = 0
    if opts.baseline:
        baseline = Path(os.path.abspath(opts.baseline))
        if opts.update_baseline:
            baseline_mod.write(baseline, findings)
            print(f"frostpy: wrote {len(findings)} findings to {printable(opts.baseline)}", file=err)
            return 2 if analysis.errors else 0
        if os.path.lexists(baseline):
            before = len(findings)
            findings, stale = baseline_mod.apply(findings, baseline_mod.read(baseline), baseline.parent)
            silenced = before - len(findings)
        else:
            print(f"frostpy: no baseline at {printable(opts.baseline)}; nothing is accepted", file=err)
    emit(opts.format, findings, len(analysis.results), out, analysis.errors)
    if silenced and opts.format == "text":
        print(f"({silenced} accepted by the baseline)", file=out)
    if stale and not opts.diff:
        print(f"frostpy: {stale} baseline entries match nothing here", file=err)
    if analysis.errors:
        return 2
    return 1 if findings else 0


def run_init(paths: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    analysis = analyze(paths)
    for message in analysis.errors:
        print(f"frostpy: {message}", file=err)
    by_capability: dict[str, list[Use]] = {}
    for use in analysis.uses:
        by_capability.setdefault(use.capability, []).append(use)
    lines = ['policy "generated"']
    for capability in sorted(by_capability):
        where = by_capability[capability]
        note = f"{where[0].file}:{where[0].line}"
        if len(where) > 1:
            note += f" and {len(where) - 1} more"
        lines.append(f"may use {capability:<24} -- {note}")
    print("\n".join(lines) + "\n", file=out, end="")
    for flow in analysis.flows:
        print(
            f"frostpy: {flow.file}:{flow.line}: {flow.source} -> {flow.sink}: "
            "no rule can grant a taint flow; fix it or suppress it with a reason",
            file=err,
        )
    return 2 if analysis.errors else 0


def run_audit(paths: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    analysis = analyze(paths)
    uses, flows = analysis.uses, analysis.flows
    for message in analysis.errors:
        print(f"frostpy: {message}", file=err)
    if flows:
        print("UNTRUSTED INPUT REACHING A DANGEROUS SINK", file=out)
        for f in flows:
            print(f"  {f.file}:{f.line}:{f.column}  {f.source} -> {f.sink}: {f.expression}", file=out)
        print("", file=out)
    counts = Counter(u.capability for u in uses)
    print(f"{len(analysis.results)} files, {len(uses)} capability uses, {len(flows)} taint flows", file=out)
    for capability, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {capability:<24} {count}", file=out)
    for capability in ("codegen.eval", "codegen.exec", "deserialize.pickle", "deserialize.yaml"):
        for use in (u for u in uses if u.capability == capability):
            print(f"  ! {use.file}:{use.line} {use.capability}: {use.expression}", file=out)
    return 2 if analysis.errors else 0


def installed_tree() -> Path | None:
    """The site-packages of the environment somebody means when they say "mine".

    Installed with pipx or uv, frostpy has an environment of its own with
    nothing in it, so the active or local one comes first.
    """
    for candidate in (os.environ.get("VIRTUAL_ENV"), ".venv", "venv"):
        if candidate:
            for pattern in ("lib/python*/site-packages", "Lib/site-packages"):
                for found in sorted(Path(candidate).glob(pattern), reverse=True):
                    return found
    return next((Path(p) for p in sys.path if p.endswith("site-packages")), None)


def run_deps(paths: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    """What did you install, and what does it do before you call anything?"""
    from .deps import as_json, report, scan

    if len(paths) > 1:
        print("frostpy: deps takes one directory", file=err)
        return 2
    root = Path(paths[0]) if paths else installed_tree()
    if root is None:
        print("frostpy: no installed packages found; name a directory", file=err)
        return 2
    if not root.is_dir():
        print(f"frostpy: {printable(str(root))} is not a directory", file=err)
        return 2
    if not paths:
        print(f"frostpy: scanning {root}", file=err)
    packages = scan(root)
    if not packages:
        print(f"frostpy: no Python packages in {printable(str(root))}", file=err)
        return 2
    if opts.format == "json":
        as_json(packages, out)
    else:
        report(packages, out, opts.verbose)
    for package in packages:
        for message in package.errors:
            print(f"frostpy: {message}", file=err)
    if any(p.errors for p in packages):
        return 2
    return 1 if any(p.flagged for p in packages) else 0


def run_capabilities(paths: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    for family in FAMILIES:
        print(f"{family:<12} {FAMILY_SUMMARY[family]}", file=out)
        for code in MEMBER_CODES:
            if code.startswith(family + "."):
                print(f"  {code}", file=out)
    return 0


def run_explain(words: list[str], opts: Options, out: TextIO, err: TextIO) -> int:
    if not words:
        print("frostpy: explain needs a capability, e.g. frostpy explain pickle", file=err)
        return 2
    text = explain(" ".join(words))
    if text is None:
        print(f"frostpy: unknown capability {' '.join(words)!r}", file=err)
        return 2
    print(text, file=out)
    return 0


USAGE = """frostpy - a deny-by-default capability linter for Python

  frostpy <paths...>            check against the nearest frostpy.policy
  frostpy init <paths...>       print a policy granting what the code does today
  frostpy audit <paths...>      no policy: report what the code reaches for
  frostpy deps [path]           what an installed tree does at install and import
  frostpy capabilities          print the taxonomy
  frostpy explain <capability>  what one capability means and how to grant it

  --format text|json|sarif|github   output format (default text; deps: text|json)
  --baseline <file>                 report only findings not in the baseline
  --update-baseline                 rewrite the baseline from today's findings
  --diff <ref>                      report only what changed since the branch left ref
  --today YYYY-MM-DD                evaluate expiring grants as of this date
  --verbose                         deps: list every package and capability
  --version                         print the version

exit: 0 clean, 1 findings, 2 error
"""

COMMANDS = {
    "check": run_check,
    "init": run_init,
    "audit": run_audit,
    "deps": run_deps,
    "capabilities": run_capabilities,
    "explain": run_explain,
}
#: option -> (the commands it means something to, does it take a value)
OPTIONS = {
    "--format": (("check", "deps"), True),
    "--baseline": (("check",), True),
    "--update-baseline": (("check",), False),
    "--diff": (("check",), True),
    "--today": (("check",), True),
    "--verbose": (("deps",), False),
}
_ALONE = frozenset({"-h", "--help", "-V", "--version"})
_WANTS = {
    "--baseline": "a file",
    "--diff": "a git ref",
    "--format": "one of " + ", ".join(FORMATS),
    "--today": "a YYYY-MM-DD date",
}


class UsageError(Exception):
    """A command line that does not mean anything."""


def parse_args(argv: list[str]) -> tuple[str, list[str], Options]:
    """(command, its arguments, options). Anything unclear is an error: an
    option that was silently ignored is a check that silently did not run."""
    given: dict[str, str] = {}
    positional: list[str] = []
    names: list[str] = []
    rest = iter(argv)
    for arg in rest:
        if arg == "--":
            names.extend(rest)
            break
        # Handed a list of file names, as pre-commit does, a file called
        # `--diff=HEAD` must not get to say how it is checked.
        if arg.startswith("-") and os.path.lexists(arg):
            shown = printable(arg)
            raise UsageError(f"{shown} is a file here; write ./{shown}, or put -- before it")
        if not arg.startswith("-") or arg == "-":
            positional.append(arg)
            continue
        name, inline, value = arg.partition("=")
        if name in _ALONE:
            raise UsageError(f"{name} goes first, on its own")
        if name not in OPTIONS:
            raise UsageError(f"unknown option {printable(name)}")
        if OPTIONS[name][1]:
            value = value if inline else next(rest, "")
            if not value or (not inline and value.startswith("--")):
                raise UsageError(f"{name} needs {_WANTS[name]}")
        elif inline:
            raise UsageError(f"{name} takes no value")
        given[name] = value

    command = "check"
    if positional and positional[0] in COMMANDS and positional[0] != "check":
        command = positional.pop(0)
    # After `--` everything is a file name, even one called `audit`.
    positional += names
    for name in given:
        if command not in OPTIONS[name][0]:
            raise UsageError(f"{name} does not apply to frostpy {command}")

    opts = Options(
        format=given.get("--format", "text"),
        baseline=given.get("--baseline"),
        update_baseline="--update-baseline" in given,
        diff=given.get("--diff"),
        verbose="--verbose" in given,
    )
    formats = ("text", "json") if command == "deps" else tuple(FORMATS)
    if opts.format not in formats:
        raise UsageError(f"unknown format {opts.format!r}; use one of {', '.join(formats)}")
    if "--today" in given:
        try:
            opts.today = date.fromisoformat(given["--today"])
        except ValueError as e:
            raise UsageError("--today needs a YYYY-MM-DD date") from e
    if opts.update_baseline and not opts.baseline:
        raise UsageError("--update-baseline needs --baseline <file> to say which file")
    if opts.update_baseline and opts.diff:
        raise UsageError("--update-baseline with --diff would forget every finding on an unchanged line")
    if command == "check" and not positional:
        raise UsageError("name the paths to check, e.g. frostpy src")
    if command in ("init", "audit"):
        positional = positional or ["."]
    return command, positional, opts


def _with_room(run: Callable[[], int]) -> int:
    """Run with a deep stack. An `elif` chain or a long sum is one level of
    nesting per link, and generated code has hundreds."""
    outcome: list[int | BaseException] = []

    def target() -> None:
        try:
            outcome.append(run())
        except BaseException as e:
            outcome.append(e)

    limit, size = sys.getrecursionlimit(), threading.stack_size()
    try:
        threading.stack_size(255 * 1024 * 1024)  # Windows refuses 256
        thread = threading.Thread(target=target, daemon=True)
        sys.setrecursionlimit(max(limit, 20_000))
        thread.start()
        thread.join()
    except (ValueError, RuntimeError):  # no such stack to be had here
        sys.setrecursionlimit(limit)
        return run()
    finally:
        sys.setrecursionlimit(limit)
        threading.stack_size(size)
    if isinstance(outcome[0], BaseException):
        raise outcome[0]
    return outcome[0]


def main(argv: list[str] | None = None, out: TextIO | None = None, err: TextIO | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if out is None:
        out = sys.stdout
        # A file name or a string constant can hold characters the console
        # cannot show. That is no reason to crash halfway through a report.
        if hasattr(out, "reconfigure"):
            out.reconfigure(errors="backslashreplace")
    err = err or sys.stderr
    if not argv:
        # `frostpy $FILES` with nothing in it has not checked anything.
        print(USAGE, file=err, end="")
        return 2
    if len(argv) == 1 and argv[0] in _ALONE and not os.path.lexists(argv[0]):
        text = USAGE if argv[0] in {"-h", "--help"} else f"frostpy {__version__}\n"
        print(text, file=out, end="")
        return 0
    try:
        command, arguments, opts = parse_args(argv)
        code = _with_room(lambda: COMMANDS[command](arguments, opts, out, err))
        out.flush()
        return code
    except (UsageError, BaselineError) as e:
        print(f"frostpy: {e}", file=err)
        return 2
    except BrokenPipeError:
        # The reader went away (`| head`). Say so with the exit code, and keep
        # the interpreter from complaining about it a second time.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return 2
    except Exception:
        # Python exits 1 on an exception, and here 1 means "found something".
        # A crash found nothing out.
        traceback.print_exc(file=err)
        print("frostpy: this is a bug in frostpy; nothing is claimed about this code", file=err)
        print("frostpy: please report it: https://github.com/keithadler/frostpy/issues", file=err)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
