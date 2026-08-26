# Architecture

frostpy answers two questions about a Python file, and keeps them separate
because conflating them is how a security tool becomes noise:

1. **What can this code do?** - capability extraction.
2. **Does untrusted input reach somewhere dangerous?** - taint analysis.

The first is a fact about the code. The second is a claim about a bug. A
policy is written against the first; the second fails a build on its own.

## The pipeline

```
discover  ->  extract  ->  taint  ->  policy  ->  report
 files        Use[]        Flow[]     verdict    text/json/sarif/github
```

- **`cli.discover`** walks the given paths for `.py` files, skipping the
  usual noise (`.venv`, `__pycache__`, `build`, `dist`, dotted directories).
- **`extract.py`** parses with `ast` and returns `Use` records: a capability
  code, a position, the source expression, and whether it runs at import.
- **`taint.py`** returns `Flow` records: a source, a sink, and where.
- **`policy.py`** parses `frostpy.policy` and decides. Deny by default.
- **`report.py`** prints. Exit 1 on a finding, 2 on an error.

## A finding is a fact

The extractor resolves names through the import table rather than matching
text, so:

- `import os as _o; _o.system(x)` is found - the alias is resolved.
- `from mymod import system; system(x)` is not - it is not `os.system`.
- `class C: def system(self): ...; c.system()` is not - the receiver is not
  the `os` module.

That is the difference between a linter people keep and one they turn off.

## When code runs

Every `Use` carries `at_import`. Module level, class bodies, decorators and
default arguments all execute when a module is imported; function and lambda
bodies do not. The distinction matters because a package that opens a socket
in its `__init__.py` has already done it by the time the caller's first line
runs, and no caller chose that. `deps.py` is built on this: it separates what
happens at install (`setup.py`), what happens on import, and what is merely
reachable.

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
  class-heavy and analysing methods in isolation misses most real code.
- **Across files, literally.** `from .utils import run` is the sibling
  module; `from pkg.utils import run` is the same file when `pkg` is in the
  tree; anything that cannot be tied to a file in the project is left alone,
  so a third-party `run` is never mistaken for a local one.
- **An unknown call ends the chain.** `sanitize(x)` stops taint rather than
  guessing.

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
3. **A denial names the rule.** Every line says which policy line refused it,
   or that nothing granted it.
4. **No runtime dependencies.** Standard library only.
5. **The floor is tested.** What frostpy cannot see - runtime-constructed
   names, compiled extensions - is asserted in `tests/test_supply_chain.py`
   so the limit cannot quietly move.

## Where things live

| Path | What it does |
| --- | --- |
| `src/frostpy/extract.py` | AST to `Use` records; the capability map |
| `src/frostpy/taint.py` | sources, sinks, propagation, both directions |
| `src/frostpy/project.py` | whole-project pass; resolves imports to files |
| `src/frostpy/policy.py` | the frost dialect; `extends`; verdicts |
| `src/frostpy/deps.py` | install-time and import-time audit of a tree |
| `src/frostpy/capabilities.py` | the taxonomy, phrases, `explain` |
| `src/frostpy/report.py` | text, json, sarif, github |
| `scripts/corpus.py` | the false-positive guard |
| `scripts/compare.py` | frostpy against bandit, reproducibly |
| `scripts/hunt.py` | sweeps PyPI; downloads, never installs |
