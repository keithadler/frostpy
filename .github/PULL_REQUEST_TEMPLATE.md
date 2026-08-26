## What this changes

<!-- One or two sentences. What, and why. -->

## Checklist

- [ ] Tests added or updated alongside the change, not after.
- [ ] `ruff check .` and `pytest` pass.
- [ ] `python scripts/corpus.py` is unchanged, **or** it moved on purpose and
      the commit message says what was added or removed and that each
      addition was verified by opening the file.
- [ ] `python -m frostpy src` is still clean.
- [ ] A new CLI flag has help text, a README usage line, and a test.
- [ ] A capability or sink change has a `must stay quiet` block with the
      look-alikes.
- [ ] No em dashes; American spelling.
