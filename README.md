# frostpy

**The model wrote it. Did anyone decide it could do that?**

frostpy is a deny-by-default capability linter for Python — the sibling of
[frostjs](https://github.com/keithadler/frostjs). You write a policy that
fits on one screen, in plain words:

```
policy "etl-job"
may use the network                 -- pulls the nightly extract
may use pickle in "src/legacy/*"    -- old cache format, rewrite by Q4
forbid shell commands               -- nothing here should shell out
```

and the check fails on anything the code reaches for that the policy does not
grant: running a subprocess, opening a socket, unpickling bytes, `exec`ing a
string, loading a C library. The report names the file, the line, the
expression, and the policy line that said no.

```
$ frostpy src
src/loader.py:14:4: deserialize.pickle denied by default (no rule grants it): pickle.loads(blob)
src/deploy.py:31:0: process.system denied by "forbid shell commands" (line 4): nothing here should shell out

2 files, 2 denied
$ echo $?
1
```

## Why

A test suite does not catch this: the code works. A formatter does not catch
it: the code is well formed. A reviewer skims it, because the diff is long and
the code looks fine, which it is. An assistant writes a hundred lines in the
time it takes to read ten, and none of them arrive with an intent attached. A
prompt says "cache that between runs" and the model reaches for `pickle`; a
prompt says "call the deploy script" and it reaches for `os.system`. Each is a
reasonable reading of the words. None of them was a decision.

The only thing that catches a new capability is a rule that says what this
project may do, written down before the code was, and a check that enforces
it.

## What it is, and what it is not

frostpy is a build-time gate for code you own and dependencies you vet. It is
**not** a scanner that promises novel vulnerabilities in popular packages. Run
it across mature libraries and it will mostly report their advertised jobs —
pip really does use `subprocess`, pygments really does `exec` a user's lexer
file. A quiet result on maintained code is the tool working. Where it earns
its keep is the deny-by-default gate on first-party code, and the moment
before you adopt a dependency you have not read.

## Install

```bash
pip install frostpy
```

## Use

```bash
frostpy init src > frostpy.policy   # grant what the code does today
frostpy src                         # check; exit 1 on a denial, 2 on an error
frostpy audit path/to/dep           # no policy: what does this reach for?
frostpy capabilities                # the taxonomy
```

`frostpy init` writes a policy that grants exactly what the code does today,
one line per capability, with a note saying where. The first check passes.
Then read the file and delete what should not be allowed; the check starts
refusing it.

## Capabilities

Eight families. `frostpy capabilities` prints the full taxonomy.

| family | what it means |
| --- | --- |
| `codegen` | turns data into code: `eval`, `exec`, `compile` |
| `process` | runs another program: `subprocess`, `os.system`, `os.spawn*` |
| `network` | reaches off the machine: sockets, `requests`/`httpx`, `urlopen` |
| `filesystem` | opens, writes or removes files |
| `deserialize` | builds objects from bytes: `pickle`, `marshal`, `yaml.load`, `shelve` |
| `importing` | chooses code at runtime: `importlib`, `__import__` |
| `native` | leaves the interpreter: `ctypes` |
| `env` | reads or writes environment variables |

A policy may name a family (`may use the network`) or one member
(`may use http requests`). A family grant covers its members; a member grant
does not cover the family.

## A finding is a fact

Accuracy is the product. A name only counts when it really refers to the
thing, so the analysis follows imports and respects scope:

```python
import subprocess as sp
sp.run(["ls"])          # process.subprocess - the alias is followed

def f(eval):
    return eval(1)      # not reported - the parameter shadows the builtin

os = Thing()
os.system("ls")         # not reported - this os is not the module

self.request.get("k")   # not reported - a method, not requests
```

Anything the analysis cannot resolve is not reported. A file that does not
parse is an error (exit 2), never silence.

## Policy grammar

One rule per line; `--` starts a comment.

```
policy "<name>"
may use <capability> [in "<glob>"]
forbid <capability>
```

Everything not granted is denied. A `forbid` beats a `may use`, so you can
grant a family and carve one member out of it.

## Status

Early (0.1.0), but real: the extractor resolves import aliases, `from`
imports, submodules and shadowing; the checker supports scoped grants and
`forbid`. Run over pip's 389 files it reports 301 capability uses and every
one checked by hand was a true positive.

## License

MIT
