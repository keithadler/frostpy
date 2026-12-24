# frostpy and bandit over the same code

[bandit](https://github.com/PyCQA/bandit) is the incumbent Python security
linter and the honest reference point. This is both tools over the same pinned
corpus - requests, Jinja2, click, Flask, Werkzeug, urllib3, packaging, attrs -
so the comparison is reproducible rather than asserted:

```bash
python scripts/corpus.py     # fetch and hash-verify the packages
pip install bandit
python scripts/compare.py
```

| package | frostpy capability uses | frostpy taint flows | bandit findings |
| --- | ---: | ---: | ---: |
| requests | 16 | 0 | 16 |
| jinja2 | 23 | 0 | 62 |
| click | 52 | 2 | 37 |
| flask | 28 | 2 | 13 |
| werkzeug | 37 | 1 | 28 |
| urllib3 | 7 | 0 | 10 |
| packaging | 7 | 0 | 19 |
| attrs | 2 | 0 | 2 |
| **total** | **172** | **5** | **187** |

(bandit 1.9.4. An earlier version of this page left Werkzeug empty and said
bandit had errored on it. It had not: our script misread its output.)

## The numbers are close. What they mean is not.

These are mature, widely-audited libraries with no known vulnerabilities. A
tool's output on safe code is the fairest test of its signal, because
everything it says is either a fact worth knowing or noise.

**bandit's 187, by rule:**

```
 severity: {'LOW': 148, 'MEDIUM': 32, 'HIGH': 7}
   77x B101 Use of assert detected
   21x B704 Potential XSS with markupsafe.Markup detected
   19x B110 Try, Except, Pass detected
   17x B105 Possible hardcoded password
   12x B603 subprocess call - check for execution of untrusted input
   10x B404 Consider possible security implications associated with subprocess
    8x B311 Standard pseudo-random generators are not suitable for security
    7x B324 Use of weak SHA1 hash for security
    5x B102 Use of exec detected
```

Half are `assert` and `try/except/pass`, which are style, not security, in a
library. Ten are "you imported `subprocess`" - the import itself, not a call.
And none of the seventeen passwords is one: `'lparen'`, `'None'`, `'with'` and
the rest are token names in a parser. Nothing here is wrong about bandit's
design, which is a catalog of patterns worth a second look. It is that
pattern-matching on safe code mostly produces things nobody will act on, and a
signal nobody acts on is one people learn to skip.

**frostpy's 172** are capability facts, each checked against the source: Flask
really does `exec` a config file, Jinja2 really does `exec` a compiled template
and cache it with `pickle` and `marshal`, Werkzeug's debug console really does
`exec`, attrs really does `eval` the `__init__` it generates, packaging really
opens libc through `ctypes`. None of them is a bug, and frostpy does not call
them bugs. They are the answer to "what can this code do", which is the
question a policy is written against.

The **taint flows** are the interesting column. Across 214 files there are
five: click runs `$PAGER` and `$EDITOR`, Flask runs the file `$PYTHONSTARTUP`
names and the settings file an environment variable names, and Werkzeug's
reloader runs its own command line again. That is what each of those is for.
The three that start a program pass an argv list with no shell, and frostpy
says so by labeling them `subprocess.Popen` and `subprocess.call` rather than
`injection`. bandit's `B603` fires twelve times on subprocess calls without
being able to say whether anything untrusted reaches them.

That is the difference in one line: **bandit asks whether a dangerous pattern
is present; frostpy asks whether a dangerous pattern is reachable from
untrusted input, and separately, whether your project ever agreed to it.**

## What bandit does better

Being fair about this matters more than winning the table.

- **A wider catalog.** Weak hashes (MD5, SHA1), insecure SSL/TLS defaults,
  hardcoded temporary directories, Jinja2 autoescape being off, Django
  `mark_safe` patterns, `paramiko` host-key policy. frostpy models almost none
  of those; they are not capabilities, they are misconfigurations.
- **Real hardcoded secrets.** When `B105` is right it is genuinely useful.
- **Maturity.** Years of rules, plugins and integrations.

Use both. They overlap far less than the totals suggest.

## What frostpy does that nothing else does

- **A policy your project writes down.** Everything is denied until a line in
  `frostpy.policy` allows it, in words a non-engineer can read and sign off. No
  other Python tool we know of makes "may this project shell out at all" a
  reviewable decision that fails the build.
- **Capability separated from vulnerability.** `subprocess.run(["ls"])` is a
  capability. `subprocess.run(user_input, shell=True)` is a vulnerability.
  Reporting them the same way is how alert fatigue starts.
- **Import-time separated from call-time.** A package that opens a socket in
  its `__init__.py` has done it by the time your first line runs, and no caller
  chose that. `frostpy deps` reports what an installed tree does when Python
  starts, when it is installed and when it is imported.
- **Exfiltration as its own direction.** Injection is untrusted input reaching
  code. Exfiltration is secrets reaching the network, and it is what the real
  PyPI attacks did. frostpy reports `dict(os.environ)` sent to a URL and stays
  silent on `headers={"Authorization": os.environ["TOKEN"]}`, which is the
  difference between a hijacked package and every API client ever written. On
  16,143 files from 177 popular packages it finds zero of the former.
- **Accuracy enforced, not claimed.** Every engine change runs against the
  pinned, hash-verified corpus and the findings must not move. Loosen a rule by
  accident and the diff fails the build.
