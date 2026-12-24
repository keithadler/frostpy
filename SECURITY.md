# Security

## What frostpy promises, and what it does not

frostpy is a build-time gate, not a sandbox. It catches first-party, tenant
or model-generated code that reaches for a capability the policy did not
grant, and it catches a dependency that quietly adds one. It does not catch
deliberately obfuscated code, names constructed at runtime, or anything that
only exists after the interpreter has already run something.

The floor is written down and tested. `getattr(__import__("o" + "s"),
"sys" + "tem")` is not resolved, on purpose: guessing there would cost the
precision the rest of the tool depends on. A compiled extension is invisible,
because frostpy reads Python source with `ast` and a `.so` is not source.
`tests/test_supply_chain.py` asserts both, so the limit cannot quietly move.

Some narrower limits are worth knowing. `frostpy deps` lists something behind a condition in a function of another file
as call-time, even if that condition holds on import. `python -m frostpy` lets
Python look for modules in the current directory before frostpy has a say, so on
code you do not trust run the `frostpy` command or `python -I -m frostpy`. And
a policy, a baseline or a suppression is a file in the repository: a branch
that edits one can grant itself anything, so review those the way you review
code, or put them under CODEOWNERS.

A green frostpy run means "nothing we could see asked for more than it was
granted," not "this code is safe."

## Reporting a vulnerability

If you find a way to make frostpy pass code it should refuse - a recognizer
that misses an ordinary spelling of a capability, a scope hole that lets a
shadowed name through, a policy parser quirk that grants more than the author
wrote, a way to make the exit code say "clean" about something that was not
checked, code under review being executed, a path traversal in policy discovery
or in `extends`, an archive that escapes extraction in `scripts/hunt.py` -
please use GitHub's private report form rather than opening a public issue:

**https://github.com/keithadler/frostpy/security/advisories/new**

Only the maintainer can read it. Include the smallest reproduction you can.
You will get an acknowledgment within a few days and a fix or an explanation
as soon as one exists; credit in the changelog and the advisory is yours if
you want it.

Bypasses that rely on the documented floor above are not vulnerabilities;
they are the threat model. A missed *ordinary* spelling is a bug, and a
normal issue.

## A note on the scanners

`scripts/hunt.py` downloads packages from PyPI to analyze them. It never
installs them and never executes them, because installing a package runs its
`setup.py`, which is the attack it exists to find. Archives are extracted
with the tar `data` filter and zip members that resolve outside the target
directory are skipped, because a package built to attack a scanner would put
`..` in its member names.

## Supply chain

frostpy has no runtime dependencies. It uses the standard library and
nothing else, which is deliberate: the tool installs into other people's CI,
and every dependency would be their problem too. The Action installs nothing and
runs in Python's isolated mode; CI pins every third-party action to a commit;
releases are built by a workflow and published through PyPI trusted publishing,
so there is no token to steal. The corpus packages used for
testing are pinned by sha256 in `corpus/manifest.json` and verified on
download; a mismatch is a hard error.
