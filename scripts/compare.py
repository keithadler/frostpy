"""Reproduce COMPARISON.md: frostpy and bandit over the same pinned corpus.

Run `python scripts/corpus.py` first so the packages are fetched and verified.
bandit is optional; install it with `pip install bandit` to see both columns.

    python scripts/compare.py
"""

from __future__ import annotations

import collections
import glob
import json
import subprocess  # frostpy: allow process.subprocess -- fixed argv, no shell, runs bandit
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from frostpy.extract import extract  # noqa: E402
from frostpy.taint import taint  # noqa: E402

PACKAGES = ["requests", "jinja2", "click", "flask", "werkzeug", "urllib3", "packaging", "attr"]


def frostpy_counts(directory: str) -> tuple[int, int]:
    uses = flows = 0
    for path in Path(directory).rglob("*.py"):
        try:
            source = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        try:
            uses += len(extract(str(path), source))
            flows += len(taint(str(path), source))
        except (SyntaxError, RecursionError):
            continue
    return uses, flows


def bandit_results(directory: str) -> list[dict] | None:
    try:
        out = subprocess.run(  # frostpy: allow process.subprocess -- fixed argv, no shell, runs bandit
            [sys.executable, "-m", "bandit", "-r", directory, "-f", "json"],
            capture_output=True,
            text=True,
            check=False,
        )
        return json.loads(out.stdout)["results"]
    except Exception:
        return None


def main() -> int:
    tests: collections.Counter = collections.Counter()
    severity: collections.Counter = collections.Counter()
    total_uses = total_flows = total_bandit = 0
    have_bandit = False

    print(f"{'package':<12} {'frostpy uses':>13} {'flows':>6} {'bandit':>8}")
    for name in PACKAGES:
        found = glob.glob(str(ROOT / "corpus" / ".cache" / "*" / name))
        if not found:
            continue
        uses, flows = frostpy_counts(found[0])
        results = bandit_results(found[0])
        total_uses += uses
        total_flows += flows
        if results is None:
            print(f"{name:<12} {uses:>13} {flows:>6} {'-':>8}")
            continue
        have_bandit = True
        total_bandit += len(results)
        for r in results:
            tests[(r["test_id"], r["issue_text"][:55])] += 1
            severity[r["issue_severity"]] += 1
        print(f"{name:<12} {uses:>13} {flows:>6} {len(results):>8}")

    print(f"\n{'TOTAL':<12} {total_uses:>13} {total_flows:>6} {total_bandit if have_bandit else '-':>8}")
    if have_bandit:
        print("\nbandit findings by rule:")
        print(" severity:", dict(severity))
        for (test_id, text), count in tests.most_common(12):
            print(f"  {count:>3}x {test_id} {text}")
    else:
        print("\n(bandit not installed: pip install bandit)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
