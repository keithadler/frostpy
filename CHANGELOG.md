# Changelog

All notable changes to frostpy. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, minor versions may
change the policy grammar or the output schema; the changelog will say so.

## [Unreleased]

### Added

- The project files an open source repository is expected to have:
  CONTRIBUTING, CODE_OF_CONDUCT, SECURITY (including what the tool cannot see
  and how to report a bypass privately), ARCHITECTURE, AGENTS, llms.txt, issue
  and pull request templates, dependabot, and a composite GitHub Action.
- `docs/CAPABILITIES.md`, generated from the taxonomy by `scripts/gen_docs.py`.
  CI fails if it drifts from the code.
- A deliberate ruff configuration, and lint, docs-drift and action jobs in CI.
- Tests that guard the project files themselves, including a house-style check
  for em dashes that reads every markdown and source file rather than a list.

### Fixed

- `if __name__ == "__main__":` is no longer counted as import-time. Its body is
  module level and so looked like it ran on import, but it only executes when
  the file is run as a script. Found by scanning the top 200 packages, where it
  accounted for two of nine flags: fonttools' `eval` under a CLI guard and
  joblib's `pickle.load` in loky's spawned-child bootstrap. The `else` branch
  and the `!=` inverse still count, because those do run on import. - `frostpy
  deps` no longer treats everything in an sdist as importable. Dev
  scripts at the archive root, a `scripts/` directory and project templates
  ship with a package but are never reached by `import thepackage`, so their
  module-level code is recorded as `shipped` rather than reported as
  import-time behaviour. - Install-time alarming is narrowed to payload-
  delivery capabilities: network,
  process, codegen and deserialization. Every `setup.py` imports setuptools and
  reads a README, so flagging that flagged the whole index. - Both found by
  sweeping 124 freshly published PyPI packages with
  `scripts/hunt.py`: four packages fired, all four were noise of exactly these
  two kinds, and after the fix the same sweep is silent.

### Added

- `scripts/hunt.py`: pulls recent uploads from PyPI and looks for the
  malicious-package signature (exfiltration, an alarming capability on import,
  payload delivery in `setup.py`). It downloads and analyses statically and
  never installs or executes anything, and extracts archives with the tar
  `data` filter because a package built to attack a scanner would put `..` in
  its member names.

## [0.4.0] - 2026-08-25

Taint stops being per-file. A helper is followed into the module that
defines it, which is where real projects keep them.

### Added

- Whole-project taint. A helper is followed into the file that defines it, so
  `from .utils import run_command` then `run_command(request.args["x"])` is one
  flow instead of two blind spots. Two passes: summarise every function in
  every file, then re-analyse each file knowing what it imports. Resolution is
  literal - relative imports, absolute imports of modules that are in the tree,
  and nothing else - so a third-party function is never confused with a local
  one of the same name. On 5,404 files across 60 installed packages it reports
  the same five flows as the per-file pass and no new ones. - `frostpy explain
  <capability>`: what a capability means, what fires it, and
  every phrase that grants or forbids it. - `frostpy deps --format json`, so a
  dependency audit can be consumed by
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
  class-heavy and analysing methods in isolation missed all of it. Rescanning
  60 installed packages found one more true flow: pip's `pip config edit`
  interpolates `$EDITOR` into a `shell=True` command string, which frostpy
  labels `(shell=True)` where click's argv-list `$PAGER` use is not. - A cheap
  pre-filter keeps the interprocedural pass affordable: a function that
  never mentions any sink name is not probed at all.

### Fixed

- Branches merge instead of overwriting. `try: c = argv[1] except: c = "ls"`
  left `c` clean because the handler's assignment won; now each branch runs
  from the entry state and the results are unioned, so a variable tainted on
  any path stays tainted. Straight-line reassignment still clears, because
  `c = x; c = "safe"` really is safe. The fix immediately found a real flow
  that was previously invisible: Django's interactive migration questioner
  passes `input()` to `eval` across an if/elif/else. - Taint survives a
  container. `d = {"c": tainted}` then `d["c"]` is tainted,
  nested dicts included; a clean container stays clean. - The walrus operator
  binds taint: `if (c := sys.argv[1])`.

## [0.2.0] - 2026-08-25

The supply-chain release. frostpy now answers three questions no other
Python linter answers: when does this run, do secrets leave, and did this
project ever agree to any of it.

### Added

- **Import-time analysis.** Every capability use records whether it runs on
  import. Module level, class bodies, decorators and default arguments
  execute when a module is imported; function and lambda bodies do not. A
  package that opens a socket in its `__init__.py` has done it before your
  first line runs, and no caller chose that. - **`frostpy deps`.** Audits an
  installed tree and reports what happens at
  install time (`setup.py`), what happens on import, and what is only
  reachable if you call it. On a 60-package environment it flags exactly one
  thing: Django loading GDAL and `kernel32` through `ctypes` at import. -
  **Exfiltration detection.** Secrets reaching the network, the direction
  opposite to injection and the shape of the published PyPI attacks. Only
  bulk secrets count - `os.environ` itself, `dict(os.environ)`, `.copy()`,
  or a read of a credential store - never one indexed key, because
  `headers={"Authorization": os.environ["TOKEN"]}` is how every API client
  works. - **Network responses are untrusted input**, which closes download-and-
  execute, including base64-wrapped payloads. - **Interprocedural taint**, one
  hop: a tainted argument into a helper that
  sinks it, and a helper that returns untrusted input. Only the parameter
  that reaches the sink counts. - **Async sinks**:
  `asyncio.create_subprocess_shell`/`_exec`, anyio and trio. - **Shared
  policies** via `extends`, with cycles refused. An inherited
  `forbid` cannot be granted away by a child. - **`--diff <ref>`**, judging
  only the lines a branch changed. - **Framework sinks**: SQL injection (a
  tainted query string, never a
  parameterised value), SSTI, `mark_safe` XSS, `send_file` traversal. -
  **Output formats** `text|json|sarif|github`, baselines with stable
  fingerprints, inline suppressions that must name a capability and give a
  reason, and grants that expire. - **A pinned, hash-verified corpus** of eight
  real packages. Every engine
  change runs against it and the findings must not move. - **`COMPARISON.md`**,
  frostpy against bandit over that corpus,
  reproducible via `scripts/compare.py`, fair about what bandit does better. -
  **`tests/test_supply_chain.py`**, the shapes of published attacks kept as
  inert regression fixtures, including a test that states the limit: a
  compiled extension is invisible to source analysis.

## [0.1.0] - 2026-08-25

First release. Eight capability families, the frost policy dialect,
`check`/`init`/`audit`/`capabilities`, import-alias and scope resolution so
a finding is a fact, and taint from untrusted input to a dangerous sink.
