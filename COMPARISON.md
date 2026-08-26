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
| requests | 18 | 0 | 16 |
| jinja2 | 18 | 0 | 62 |
| click | 52 | 1 | 37 |
| flask | 32 | 0 | 13 |
| werkzeug | 31 | 0 | - |
| urllib3 | 6 | 0 | 10 |
| packaging | 7 | 0 | 19 |
| attrs | 2 | 0 | 2 |
| **total** | **166** | **1** | **159** |

(bandit errored on Werkzeug in this run; its column is left empty rather than
counted as zero.)

## The numbers are close. What they mean is not.

These are mature, widely-audited libraries with no known vulnerabilities. A
tool's output on safe code is the fairest test of its signal, because
everything it says is either a fact worth knowing or noise.

**bandit's 159, by rule:**

```
 severity: {'LOW': 127, 'MEDIUM': 28, 'HIGH': 4}
   69x B101 Use of assert detected
   21x B704 Potential XSS with markupsafe.Markup detected
   13x B110 Try, Except, Pass detected
   10x B603 subprocess call - check for execution of untrusted input
    7x B311 Standard pseudo-random generators are not suitable for security
    7x B404 Consider possible security implications associated with subprocess
    4x B324 Use of weak SHA1 hash for security
    3x B102 Use of exec detected
    2x B105 Possible hardcoded password: 'lparen'
    2x B105 Possible hardcoded password: 'None'
    2x B105 Possible hardcoded password: 'with'
```

Two thirds are `assert` and `try/except/pass`, which are style, not security,
in a library. Seven are "you imported `subprocess`" - the import itself, not a
call. And `'lparen'`, `'None'` and `'with'` are not passwords; they are token
names in a parser. Nothing here is wrong about bandit's design, which is a
catalogue of patterns worth a second look. It is that pattern-matching on safe
code mostly produces things nobody will act on, and a signal nobody acts on is
one people learn to skip.

**frostpy's 166** are capability facts, each hand-checked: Flask really does
`eval` a config file, Jinja2 really does `exec` a compiled template and cache
it with `pickle` and `marshal`, Werkzeug's debug console really does `exec`,
attrs really does `eval` the `__init__` it generates, packaging really opens
libc through `ctypes`. None of them is a bug, and frostpy does not call them
bugs. They are the answer to "what can this code do", which is the question a
policy is written against.

The one **taint flow** is the interesting column. Across 214 files there is
exactly one: click reads `$PAGER` and passes it to `subprocess.Popen`. That is
what `$PAGER` is for, click does it safely (`shlex.split` into an argv list, no
shell), and frostpy says so by labelling it `subprocess.Popen` rather than
`injection`. bandit's `B603` fires ten times on subprocess calls without being
able to say whether anything untrusted reaches them.

That is the difference in one line: **bandit asks whether a dangerous pattern
is present; frostpy asks whether a dangerous pattern is reachable from
untrusted input, and separately, whether your project ever agreed to it.**

## What bandit does better

Being fair about this matters more than winning the table.

- **A wider catalogue.** Weak hashes (MD5, SHA1), insecure SSL/TLS defaults,
  hardcoded temporary directories, Jinja2 autoescape being off, Django `mark_safe`
  patterns, `paramiko` host-key policy. frostpy models none of those; they are
  not capabilities, they are misconfigurations. - **Real hardcoded secrets.**
  When `B105` is right it is genuinely useful. - **Maturity.** Years of rules,
  plugins and integrations.

Use both. They overlap far less than the totals suggest.

## What frostpy does that nothing else does

- **A policy your project writes down.** Everything is denied until a line in
  `frostpy.policy` allows it, in words a non-engineer can read and sign off. No
  other Python tool makes "may this project shell out at all" a reviewable
  decision that fails the build. - **Capability separated from vulnerability.**
  `subprocess.run(["ls"])` is a
  capability. `subprocess.run(user_input, shell=True)` is a vulnerability.
  Reporting them the same way is how alert fatigue starts. - **Import-time
  separated from call-time.** A package that opens a socket in
  its `__init__.py` has done it by the time your first line runs, and no caller
  chose that. `frostpy deps` reports what an installed tree does merely on
  import, and what its `setup.py` does at install. On a 60-package environment
  it flagged exactly one thing - Django loading GDAL and `kernel32` through
  `ctypes` at import - which is true, and which nothing else surfaces. -
  **Exfiltration as its own direction.** Injection is untrusted input reaching
  code. Exfiltration is secrets reaching the network, and it is what the real
  PyPI attacks did. frostpy reports `dict(os.environ)` sent to a URL and stays
  silent on `headers={"Authorization": os.environ["TOKEN"]}`, which is the
  difference between a hijacked package and every API client ever written. On
  5,404 files across 60 popular packages it finds zero of the former. -
  **Accuracy enforced, not claimed.** Every engine change runs against the
  pinned, hash-verified corpus and the findings must not move. Loosen a rule by
  accident and the diff fails the build.
