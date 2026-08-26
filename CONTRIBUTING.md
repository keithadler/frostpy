# Contributing to frostpy

Thanks for looking. frostpy is small on purpose, and the rules below are
what keep it small and keep it trusted.

## The one rule that matters

**Zero false positives is the product.** A linter that cries wolf gets
disabled, and a disabled capability gate protects nobody. Every change to
`src/frostpy/extract.py` or `src/frostpy/taint.py` is judged first by
whether it adds noise on real code.

That is enforced, not hoped for:

```bash
python scripts/corpus.py
```

fetches eight pinned, hash-verified wheels (requests, Flask, Jinja2,
Werkzeug, click, urllib3, packaging, attrs; 214 files, about 3.3 MB of real
Python), runs the extractor and the taint analysis over them, and diffs the
findings against `corpus/expected.txt`. The diff must be empty.

If your change is *meant* to move it, run `python scripts/corpus.py --update`,
read every added and removed line, confirm each addition is a true positive
by opening the file in `corpus/.cache/`, and explain it in your pull request.
A finding you cannot show to be real is a bug in your rule, not a judgment
call.

That process has already paid for itself. When interprocedural taint landed,
the corpus grew one line: click reading `$PAGER` into `subprocess.Popen`.
Reading the source showed it was true and safe, and the reasoning is now in
the test that guards it.

## Setting up

```bash
git clone https://github.com/keithadler/frostpy
cd frostpy
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
pytest                        # about half a second
ruff check . && ruff format --check .
python scripts/corpus.py      # needs network the first time
python -m frostpy src         # frostpy on itself, must be clean
```

Python 3.10 or later. No runtime dependencies.

## How the code is laid out

See [ARCHITECTURE.md](ARCHITECTURE.md). The short version: `discover` finds
files, `extract` turns them into `Use` records, `taint` asks whether
untrusted input reaches a sink, `policy` decides, `report` prints.

## Adding a capability

1. Write the tests first, in `tests/test_<family>.py`. Two blocks: the
   positives, and a `must stay quiet` block with every look-alike you can
   think of - the same name on another object, a dict key, a local that
   shadows the module, a string, an attribute of an unrelated class.
2. Add the mapping in `src/frostpy/extract.py`. Resolution goes through the
   import table, so `import os as _o; _o.system(...)` is found and
   `from mymod import system` is not.
3. Add the code to `MEMBER_CODES` in `src/frostpy/capabilities.py`, with a
   phrase if one reads naturally, and a line in `TRIGGERS` so
   `frostpy explain` can describe it.
4. `python scripts/corpus.py`. Read the diff. Every new finding must be a
   verified true positive.
5. Document it in the README table.

## Adding a taint source or sink

The same, plus one thing: say in the pull request what the *direction* is.
Injection is untrusted input reaching code. Exfiltration is secrets reaching
the network. They need different precision rules, and conflating them is how
`headers={"Authorization": os.environ["TOKEN"]}` gets flagged, which would be
wrong. Only bulk secrets count for exfiltration; never one indexed key.

## Conventions

- **Tests first or alongside.** Never after the commit.
- **One step, one commit.** A commit message says what changed and why; if
  it moved the corpus, it says what was added and that it was verified.
- **Every new CLI flag** gets help text in `src/frostpy/cli.py`, a usage line
  in the README, and a test.
- **No em dashes** in prose, docs or comments. Use " - " instead.
- **American spelling.** License, behavior, color, honor.
- **`ruff` formats and lints everything.**
- **No dependencies.** The tool installs into other people's CI. If you think
  one is unavoidable, make the case in the pull request first.

## Reporting a false positive

Open an issue with the smallest file that reproduces it and the frostpy
output. A false positive is the highest-priority bug this project has. If you
can, add the case to the relevant `must stay quiet` block in the same pull
request as the fix.

## Conduct

See [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Short version: be
straightforward and be kind.

## Security

See [SECURITY.md](SECURITY.md). Security reports go through GitHub's private
report form, not public issues.
