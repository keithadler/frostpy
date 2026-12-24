# Changelog

All notable changes to frostpy. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
change the policy grammar or the output schema; the changelog will say so.

## [Unreleased]

## [0.5.0] - 2026-12-24

The gate could be walked past, mostly by accident. This release closes every
way found by attacking it: by hand, by scanning 16,143 files from 177 popular
packages, and by importing real packages under an audit hook to see what they
actually do.

### Changed, and may fail a build that passed

- **Exit 2 when something was not checked.** A path that does not exist, a
  directory with no Python in it, `--baseline` without a file name, an option
  the command would have ignored, no paths at all: all of these used to exit 0.
  A crash inside the tool is exit 2 as well, not 1, and so is `frostpy deps`
  when a file that runs on import cannot be read. `--help` and `--version` answer
  only on their own, so neither can turn a check into a green one, and everything
  after `--` is a file name.
- **`pathlib` is the file system.** `Path("x").write_text(...)`, `.unlink()`
  and friends are reported like `open` and `os.remove`. So are `http.client`,
  `urllib3`, `smtplib`, `ftplib` (`network.protocol`, "mail and file
  transfer"), `os.exec*`, `pty.spawn`, `runpy` and `builtins.eval`, `gzip.open`
  and its siblings, extracting an archive, `torch.load` without
  `weights_only=True`, and `pexpect`.
- **`may use eval` no longer grants `exec`.** The phrase meant the whole
  `codegen` family. Say `code generation` for that.
- **`shell=True` is a shell command.** `forbid shell commands` now refuses
  `subprocess.run(..., shell=True)`, which is what whoever wrote it meant, and
  a grant of `process.subprocess` alone no longer covers it. `may use
  subprocesses` names the whole family and still does. Any `shell=` that is not
  plainly false counts, and so does `["bash", "-c", text]`.
- **A trailing suppression covers its own line**, not the line below. One on a
  line of its own covers the statement below it.
- **Suppressions must name something.** `allow *` and unknown words are
  ignored, with a warning.
- **A baseline counts.** Accepting one `eval(x)` no longer accepts every later
  copy of it. Existing baseline files keep working; those with findings that
  were renamed (`os.environ[...] = ...` is now `env.write`) need
  `--update-baseline`. A baseline written from now on also remembers which file
  a finding is in, so accepting one in `a.py` does not accept its twin in `b.py`.
- **Globs are relative to the policy file**, so `in "src/*"` means the same
  from every directory. In a policy that others extend they are relative to the
  project that extends it.
- **A policy cannot hide anything from its reader.** Invisible characters,
  bidirectional overrides and line separators that only some editors show are
  an error, with the line number.
- **Route parameters are untrusted input.** `/ping/<host>` in Flask and a text
  parameter of a FastAPI route are followed like `request.args`.

### Fixed: what the gate did not see

- One name resolver, scope by scope, for capabilities and taint alike. It
  follows assignments (`run = subprocess.run`), functions handed over as
  values (`map(os.system, xs)`), star imports, `try: import x except: x = None`,
  re-exports through another file, `getattr(os, "system")`, and imports
  that come after the function using them.
- Import-time is transitive: a function called at module level runs on import,
  and so does everything it calls, hands to a `Thread` or registers with
  `atexit`. Hiding a payload one call deep worked. `frostpy deps` follows such
  calls from file to file, along the path that always runs.
- Paths kept in lists, tuples and dictionaries, annotated `Path | None` or
  `list[Path]`, or returned by a function that says so are still paths.
- `--diff` missed files git does not track yet, everything when run from a
  subdirectory or with `diff.noprefix` set, and lines whose meaning changed
  because an import above them did. It now compares with the merge base, so
  what `main` gained since is not blamed on the branch, and holds a finding back
  only if the same check would have reported it there: removing a suppression, a
  grant or a shadowing definition brings it out, and so does making a helper in
  another file dangerous. Files that git ignores, or
  reaches through a symlink or a submodule, are judged in full.
- `# frostpy: allow` inside a *string* suppressed the line. So did a comment on
  a neighboring line. `allow taint` never worked with a relative path.
- A package directory named `build`, scripts without an extension, and files
  with a byte order mark or an encoding declaration were skipped or misread.
- `frostpy deps` reads `.pth` files, whose `import` lines run at every start of
  Python (how LiteLLM 1.82.8 was compromised in March 2026), vendored code,
  namespace packages, build backends a package brings along, `setup.py` in an
  unpacked `name-1.0/`, and helpers `setup.py` imports. Installed with pipx, it
  now scans the active environment rather than its own.
- A nested `global` leaked into the enclosing function, and an `@overload` stub
  hid the function it belongs to. Two modules that could share a name, such as
  `_core.py` and `.core.py`, no longer hide each other.
- `try`/`except*` blocks were not analyzed for taint.

### Fixed: what it reported and should not have

- A function, class, loop variable, `with` target or pattern capture named
  `open` or `eval`; an import inside another function; an annotation or
  `except subprocess.CalledProcessError`.
- `if sys.platform != "win32" and __name__ == "__main__":` is a guard. A branch
  that only Python 2 takes does not run on import.
- `req.url` on a package requirement is not a web request, a response's
  `status_code` is not its body, and `execute` on something that has nothing to
  do with a database is not SQL.
- A value the code has checked is not untrusted any more: membership in
  something fixed, equality, `fullmatch`, `isdigit`, `int(x)`, `type=int`,
  `assert`, `match` on constants, `all(... for ...)`, a loop that asks again, and
  a one-line helper that does any of these. That goes for `sys.argv[1]` and
  `self.cmd` as well as for plain names.
- `os.environ["A"] = "1"` is `env.write`, once, and not also a read.
- `if __name__ == "__main__":` is no longer counted as import-time. Its body is
  module level and so looked like it ran on import, but it only executes when
  the file is run as a script. Found by scanning the top 200 packages, where it
  accounted for two of nine flags: fonttools' `eval` under a CLI guard and
  joblib's `pickle.load` in loky's spawned-child bootstrap. The `else` branch
  and the `!=` inverse still count, because those do run on import.
- `frostpy deps` no longer treats everything in an sdist as importable. Dev
  scripts at the archive root, a `scripts/` directory and project templates
  ship with a package but are never reached by `import thepackage`, so their
  module-level code is recorded as `shipped` rather than reported as
  import-time behavior.
- Install-time alarming is narrowed to payload-delivery capabilities: network,
  process, codegen and deserialization. Every `setup.py` imports setuptools and
  reads a README, so flagging that flagged the whole index.
- Both found by sweeping 124 freshly published PyPI packages with
  `scripts/hunt.py`: four packages fired, all four were noise of exactly these
  two kinds, and after the fix the same sweep is silent.

### Fixed: reports, the Action and the tool itself

- `python -m frostpy` works, and a `json.py` in the repository being checked is
  no longer imported by the tool checking it.
- Reports escape file names and source text, which could add workflow commands
  to a GitHub log or drive a terminal. SARIF locations are valid URIs, and
  every machine format lists what could not be read. A file name that is not
  valid UTF-8 no longer stops the report.
- Deeply nested code is analyzed; it used to crash the tool, with exit 1.
- The Action crashed on macOS runners when `args` was empty, checked only the
  first line of a multi-line `paths`, and replaced the job's Python. It now
  installs nothing and leaves the environment alone, and only the literal
  `fail-on-findings: false` turns the gate off.
- `scripts/compare.py` blamed bandit for a crash that was its own: bandit
  prints a progress bar in front of its JSON.

### Added

- `--version`, `--verbose` for `deps`, `python -m frostpy`, type information
  (`py.typed`), and an `output` input for the Action.
- A policy per path: each path answers to the nearest `frostpy.policy`, so a
  monorepo can have many. Warnings for suppressions that match nothing and for
  baseline entries whose finding is gone.
- A release workflow that publishes to PyPI from a tag through trusted
  publishing, with no token to steal. CI covers Python 3.14, checks types with
  `mypy --strict`, and pins every action to a commit.
- `scripts/hunt.py`: pulls recent uploads from PyPI and looks for the
  malicious-package signature (exfiltration, an alarming capability on import,
  payload delivery in `setup.py`). It downloads and analyzes statically and
  never installs or executes anything, and extracts archives with the tar
  `data` filter because a package built to attack a scanner would put `..` in
  its member names.
- The project files an open source repository is expected to have:
  CONTRIBUTING, CODE_OF_CONDUCT, SECURITY (including what the tool cannot see
  and how to report a bypass privately), ARCHITECTURE, AGENTS, llms.txt, issue
  and pull request templates, dependabot, and a composite GitHub Action.
- `docs/CAPABILITIES.md`, generated from the taxonomy by `scripts/gen_docs.py`.
  CI fails if it drifts from the code.
- A deliberate ruff configuration, and lint, docs-drift and action jobs in CI.
- Tests that guard the project files themselves, including a house-style check
  for em dashes that reads every markdown and source file rather than a list.

### Corpus

177 findings, from 167. 54 lines added and 44 removed, every addition checked
against the source; every removal is the same line under a better name or
merged with its duplicate. Two claims in the tests turned out to be wrong and
are now exact instead: importing `urllib3` *does* open a socket, and importing
`attrs` *does* call `eval`. Four taint flows joined click's `$PAGER`: click's
`$EDITOR`, Flask's `$PYTHONSTARTUP` and settings file, and Werkzeug's reloader.

## [0.4.0] - 2026-08-25

Taint stops being per-file. A helper is followed into the module that
defines it, which is where real projects keep them.

### Added

- Whole-project taint. A helper is followed into the file that defines it, so
  `from .utils import run_command` then `run_command(request.args["x"])` is
  one flow instead of two blind spots. Two passes: summarize every function in
  every file, then re-analyze each file knowing what it imports. Resolution is
  literal - relative imports, absolute imports of modules that are in the
  tree, and nothing else - so a third-party function is never confused with a
  local one of the same name. On 5,404 files across 60 installed packages it
  reports the same five flows as the per-file pass and no new ones.
- `frostpy explain <capability>`: what a capability means, what fires it, and
  every phrase that grants or forbids it.
- `frostpy deps --format json`, so a dependency audit can be consumed by
  something other than a person.

## [0.3.0] - 2026-08-25

Taint gets substantially better at ordinary application code: classes,
branches and containers. Measured on 5,404 files across 60 installed
packages it reports five flows, every one verified true and none false.

### Added

- Taint follows class methods. `self.helper(tainted)` is resolved against the
  sibling methods of the enclosing class, with the `self` parameter offset
  handled, and a method that returns untrusted input taints its caller.
  Instance attributes carry taint between methods: `self.cmd = sys.argv[1]` in
  `__init__` and `os.system(self.cmd)` elsewhere is one flow. Python is
  class-heavy and analyzing methods in isolation missed all of it. Rescanning
  60 installed packages found one more true flow: pip's `pip config edit`
  interpolates `$EDITOR` into a `shell=True` command string, which frostpy
  labels `(shell=True)` where click's argv-list `$PAGER` use is not.
- A cheap pre-filter keeps the interprocedural pass affordable: a function
  that never mentions any sink name is not probed at all.

### Fixed

- Branches merge instead of overwriting. `try: c = argv[1] except: c = "ls"`
  left `c` clean because the handler's assignment won; now each branch runs
  from the entry state and the results are unioned, so a variable tainted on
  any path stays tainted. Straight-line reassignment still clears, because `c
  = x; c = "safe"` really is safe. The fix immediately found a real flow that
  was previously invisible: Django's interactive migration questioner passes
  `input()` to `eval` across an if/elif/else.
- Taint survives a container. `d = {"c": tainted}` then `d["c"]` is tainted,
  nested dicts included; a clean container stays clean.
- The walrus operator binds taint: `if (c := sys.argv[1])`.

## [0.2.0] - 2026-08-25

The supply-chain release. frostpy now answers three questions no other
Python linter answers: when does this run, do secrets leave, and did this
project ever agree to any of it.

### Added

- **Import-time analysis.** Every capability use records whether it runs on
  import. Module level, class bodies, decorators and default arguments execute
  when a module is imported; function and lambda bodies do not. A package that
  opens a socket in its `__init__.py` has done it before your first line runs,
  and no caller chose that.
- **`frostpy deps`.** Audits an installed tree and reports what happens at
  install time (`setup.py`), what happens on import, and what is only
  reachable if you call it. On a 60-package environment it flags exactly one
  thing: Django loading GDAL and `kernel32` through `ctypes` at import.
- **Exfiltration detection.** Secrets reaching the network, the direction
  opposite to injection and the shape of the published PyPI attacks. Only bulk
  secrets count - `os.environ` itself, `dict(os.environ)`, `.copy()`, or a
  read of a credential store - never one indexed key, because
  `headers={"Authorization": os.environ["TOKEN"]}` is how every API client
  works.
- **Network responses are untrusted input**, which closes
  download-and-execute, including base64-wrapped payloads.
- **Interprocedural taint**, one hop: a tainted argument into a helper that
  sinks it, and a helper that returns untrusted input. Only the parameter that
  reaches the sink counts.
- **Async sinks**: `asyncio.create_subprocess_shell`/`_exec`, anyio and trio.
- **Shared policies** via `extends`, with cycles refused. An inherited
  `forbid` cannot be granted away by a child.
- **`--diff <ref>`**, judging only the lines a branch changed.
- **Framework sinks**: SQL injection (a tainted query string, never a
  parameterized value), SSTI, `mark_safe` XSS, `send_file` traversal.
- **Output formats** `text|json|sarif|github`, baselines with stable
  fingerprints, inline suppressions that must name a capability and give a
  reason, and grants that expire.
- **A pinned, hash-verified corpus** of eight real packages. Every engine
  change runs against it and the findings must not move.
- **`COMPARISON.md`**, frostpy against bandit over that corpus, reproducible
  via `scripts/compare.py`, fair about what bandit does better.
- **`tests/test_supply_chain.py`**, the shapes of published attacks kept as
  inert regression fixtures, including a test that states the limit: a
  compiled extension is invisible to source analysis.

## [0.1.0] - 2026-08-25

First release. Eight capability families, the frost policy dialect,
`check`/`init`/`audit`/`capabilities`, import-alias and scope resolution so
a finding is a fact, and taint from untrusted input to a dangerous sink.
