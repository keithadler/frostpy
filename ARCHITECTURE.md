# Architecture

frostpy answers two questions about a Python file, and keeps them separate
because conflating them is how a security tool becomes noise:

1. **What can this code do?** - capability extraction.
2. **Does untrusted input reach somewhere dangerous?** - taint analysis.

The first is a fact about the code. The second is a claim about a bug. A
policy is written against the first; the second fails a build on its own.

## The pipeline

```
discover -> names -> extract -> taint -> policy -> suppress -> diff -> baseline -> report
 files      paths    Use[]      Flow[]   verdict                                  text/json/sarif/github
```

- **`discover.py`** walks the given paths: `.py`, `.pyw`, scripts with a Python
  `#!` line. Anything it was asked for and could not find is a problem, and a
  problem is exit 2.
- **`source.py`** decodes the way Python does and parses with `ast`.
- **`names.py`** answers what an expression refers to, scope by scope.
- **`extract.py`** returns `Use` records: a capability code, a position, the
  source expression, and whether it runs at import.
- **`taint.py`** returns `Flow` records: a source, a sink, and where.
- **`project.py`** runs all of that over a set of files that import each other.
- **`policy.py`** parses `frostpy.policy` and decides. Deny by default.
- **`suppress.py`, `changed.py`, `baseline.py`** take findings away: accepted
  at the call site, inherited rather than introduced, or already known.
- **`report.py`** prints. Exit 1 on a finding, 2 when something was not checked.

## A finding is a fact

`names.py` is the only place that decides what a name means. Capabilities and
taint both ask it, so they cannot disagree about whether `system` is
`os.system`. An expression resolves to a set of dotted paths, because after

```python
try:
    import yaml
except ImportError:
    yaml = None
```

`yaml` may be either. Paths into the project itself start with `:`, so
`:app.utils.run` is ours and can be followed into its file, and an instance is
written `pathlib.Path()`, so its methods can be told from the class. Every
binding counts, in the scope Python would look in:

- `import os as _o; _o.system(x)` is found: the alias is resolved.
- `run = subprocess.run; run(x)` is found: so is an assignment.
- `from mymod import system; system(x)` is not, unless `mymod` is in the
  project and got it from `os`.
- `class C: def system(self): ...; c.system()` is not: the receiver is not the
  `os` module.
- `def f(eval): eval(x)` is not: the parameter is what Python would call.

What cannot be resolved is not reported. That is the difference between a
linter people keep and one they turn off.

## When code runs

Every `Use` carries `at_import`. Module level, class bodies, decorators and
default arguments all execute when a module is imported; function and lambda
bodies do not, *unless something at module level calls them*, or hands them to
a `Thread`, a `map` or `atexit`. That is followed as far as it goes within a
file, because moving a payload into a function and calling it on the next line
is the first thing anybody would try. The body of `if __name__ == "__main__":`
and a branch only Python 2 takes do not run.

`deps.py` follows such calls into the other files of a package as well, but only
along the path that always runs. Importing Django calls a function that calls a
function that runs `git` *if* this is a pre-release, and saying that importing
Django runs `git` would be wrong. A use behind a condition in another file is
listed as call-time.

The distinction matters because a package that opens a socket
in its `__init__.py` has already done it by the time the caller's first line
runs, and no caller chose that. `deps.py` is built on this: it separates what
happens whenever Python starts (`.pth` files), at install (`setup.py` and build
backends), on import, and what is merely reachable.

## Taint, and its two directions

**Injection** is untrusted input reaching code: `request.args["c"]` into
`os.system`. **Exfiltration** is the opposite: secrets reaching the network,
which is what the published PyPI attacks did.

Exfiltration needs a sharper rule to stay usable. Sending one named variable
to a service is how every API client works:

```python
requests.get(url, headers={"Authorization": os.environ["TOKEN"]})  # not flagged
requests.post(url, data=dict(os.environ))  # flagged
```

So only *bulk* secrets count - `os.environ` itself, `dict(os.environ)`,
`.copy()`, an f-string of it, or a read of a credential store - and never one
indexed key.

The analysis is bounded on purpose:

- **Branches merge, they do not overwrite.** `c = x; c = "safe"` really is
  safe and clears. But in `try: c = argv[1] except: c = "ls"`, `c` is tainted
  on one path, so it is tainted afterwards. Getting this wrong hides real
  flows; it is what hid Django's `input()` reaching `eval`.
- **One hop, not many.** A tainted argument into a helper that sinks it, and
  a helper that returns untrusted input. Chaining arbitrarily deep needs a
  call graph and costs precision.
- **Classes are followed.** `self.run(tainted)` where `run` sinks its
  parameter, and `self.cmd = tainted` used in another method. Python is
  class-heavy and analyzing methods in isolation misses most real code.
- **Across files, literally.** `from .utils import run` is the sibling
  module; `from pkg.utils import run` is the same file when `pkg` is in the
  tree; anything that cannot be tied to a file in the project is left alone,
  so a third-party `run` is never mistaken for a local one.
- **Three passes, one tree at a time.** The first pass reads every file and
  finishes those that import nothing from the project. The second summarizes
  and finishes the rest. The third revisits only files that call a helper which
  turned out to matter. Syntax trees are dropped in between: keeping them all
  took 2.2 GB on 16,143 files, and this takes about a sixth of that for exactly
  the same findings.
- **An unknown call ends the chain.** `sanitize(x)` stops taint rather than
  guessing.
- **A check clears what it checked.** `_proves` in `taint.py` says what a test
  leaves known on either side of it: membership in something fixed, equality, a
  regex that has to match all of it. That goes for whatever is written the same
  way again, `sys.argv[1]` included, until something it is part of changes. A
  flow cannot be granted, so a false one here is the most expensive mistake
  this tool can make.

## The policy

The dialect is frost's, and it is meant to be read by someone who does not
write Python:

```
policy "billing"
may use the network in "src/clients/*"   -- vendor SDKs
forbid pickle                            -- use JSON
may use shell commands until 2026-09-01  -- migration script
```

`extends` merges a shared base. An inherited `forbid` cannot be granted away
by a child, because a prohibition you can silently drop is not a prohibition.

## The invariants

1. **Zero false positives.** Enforced by `scripts/corpus.py` against pinned,
   hash-verified real packages. The finding count may not move by accident.
2. **Deny by default.** No policy means nothing is allowed.
3. **Not checked is not clean.** A path, file or option that could not be
   honored is exit 2, in every output format.
4. **A denial names the rule.** Every line says which policy line refused it,
   or that nothing granted it.
5. **No runtime dependencies.** Standard library only.
6. **Nothing under review runs.** Files are parsed, never imported, and the
   directory being checked is not on the import path of the `frostpy` command
   or the Action. With `python -m frostpy` Python itself looks there first, so
   on code you do not trust that needs `python -I -m frostpy`.
7. **The floor is tested.** What frostpy cannot see - runtime-constructed
   names, compiled extensions - is asserted in `tests/test_supply_chain.py`
   so the limit cannot quietly move.

## Where things live

| Path | What it does |
| --- | --- |
| `src/frostpy/cli.py` | commands, options, exit codes |
| `src/frostpy/discover.py` | which files, and what could not be found |
| `src/frostpy/source.py` | decoding and parsing |
| `src/frostpy/names.py` | what a name refers to; scopes, imports, instances |
| `src/frostpy/extract.py` | AST to `Use` records; the capability map |
| `src/frostpy/taint.py` | sources, sinks, propagation, both directions |
| `src/frostpy/project.py` | whole-project passes; resolves imports to files |
| `src/frostpy/policy.py` | the frost dialect; `extends`; verdicts |
| `src/frostpy/suppress.py` | `# frostpy: allow` comments |
| `src/frostpy/changed.py` | what a branch changed, from git |
| `src/frostpy/baseline.py` | accepted findings |
| `src/frostpy/deps.py` | startup, install-time and import-time audit of a tree |
| `src/frostpy/capabilities.py` | the taxonomy, phrases, `explain` |
| `src/frostpy/report.py` | text, json, sarif, github |
| `scripts/corpus.py` | the false-positive guard |
| `scripts/action.sh` | what the GitHub Action runs |
| `scripts/compare.py` | frostpy against bandit, reproducibly |
| `scripts/hunt.py` | sweeps PyPI; downloads, never installs |
