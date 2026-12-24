# Instructions for AI coding agents working in this repository

frostpy is a deny-by-default capability linter for Python, and this
repository is its own code. If you are an assistant making changes here,
these are the rules that matter.

## The product rule

Zero false positives is the product. Before you finish any change under
`src/frostpy/names.py`, `extract.py`, `taint.py` or `project.py`, run:

```bash
python scripts/corpus.py
```

The diff must be empty. If your change is meant to move it, run
`python scripts/corpus.py --update`, read every added and removed line,
confirm each addition is a true positive by opening the file in
`corpus/.cache/`, and say what changed and why in your summary. A finding you
cannot show to be real is a bug in your rule, not a judgment call.

Do this honestly. When interprocedural taint landed it added one corpus line,
and the right move was to open click's `_termui_impl.py`, confirm `$PAGER`
really does reach `subprocess.Popen`, and record that reasoning in the test.
Accepting it because the tests were green would have been the wrong move even
though the answer turned out the same.

## Before you finish

```bash
ruff check . && ruff format --check . && mypy
pytest
python scripts/corpus.py       # the false-positive guard
frostpy src                    # frostpy on itself, must be clean
```

All four must pass. Do not mark a task done with a failing test, and do not
weaken a test to make it pass.

## How the code is laid out

Read [ARCHITECTURE.md](ARCHITECTURE.md) first. The short version: `discover`
finds files, `names` says what each expression refers to, `extract` turns that
into `Use` records, `taint` asks whether untrusted input reaches a sink,
`policy` decides, `report` prints. Never match on a bare name in `extract` or
`taint`; ask `names`.

Two distinctions in the design are load-bearing, and flattening either one
breaks the tool:

- **Capability is not vulnerability.** `subprocess.run(["ls"])` is a
  capability; `subprocess.run(user_input, shell=True)` is a vulnerability.
- **Import-time is not call-time.** A socket in `__init__.py` has already
  been opened; the same call in a function has not.

And one rule about the exit code: **not checked is not clean**. If a file, path
or option cannot be honored, say so and exit 2.

## Conventions that are checked or reviewed

- Tests first or alongside, in `tests/test_<area>.py`. A capability or sink
  change needs positives *and* a `must stay quiet` block with the look-alikes.
- Every new CLI flag gets help text in `src/frostpy/cli.py`, a usage line in
  the README, and a test.
- The policy dialect is frost's. Before adding a form, use frost's words.
- No em dashes in prose, docs or comments; use " - ". American spelling.
- No dependencies. Standard library only.
- Commits are authored as `keithadler`, with the repository's configured email.

## What not to do

- Do not edit `corpus/expected.txt` by hand.
- Do not add a dependency without making the case in your summary first.
- Do not put `# frostpy: allow` or a blanket grant in this repository to make
  a check pass. The one suppression in `src/` names its capability, gives a
  reason, and sits at the call site; the grants in `frostpy.policy` name one
  file each.
- Do not change the wording of a denial line without updating README.md and
  COMPARISON.md, which quote real output.
- Do not run `scripts/hunt.py` in a way that installs anything. It downloads
  and statically analyzes; installing runs `setup.py`, which is the attack it
  exists to find.
