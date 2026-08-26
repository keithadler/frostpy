"""Corpus scan: run the analysis over pinned, hash-verified real packages and
diff the findings against corpus/expected.txt.

Zero false positives is the product, so it has to be enforced by something
that fails, not by a claim in a README. Every engine change runs against real
code and the finding count must not move unless somebody decided it should.

    python scripts/corpus.py             fail if the findings changed
    python scripts/corpus.py --update    rewrite expected.txt (when intended)

Packages are downloaded as wheels from PyPI, verified against the sha256 in
corpus/manifest.json, and cached. A wheel that does not match its hash is a
hard error, because a corpus you cannot trust proves nothing.
"""

from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from frostpy.extract import extract
from frostpy.taint import taint

CORPUS = ROOT / "corpus"
CACHE = CORPUS / ".cache"
EXPECTED = CORPUS / "expected.txt"
SKIP_DIRS = {"__pycache__", "tests", "test"}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(pkg: dict) -> Path:
    """Download and verify one wheel, returning its extracted directory."""
    name, version = pkg["name"], pkg["version"]
    target = CACHE / f"{name}-{version}"
    if (target / ".ok").is_file():
        return target
    CACHE.mkdir(parents=True, exist_ok=True)
    url = pkg["url"]
    sys.stderr.write(f"fetching {name} {version}\n")
    with urllib.request.urlopen(url, timeout=60) as response:
        blob = response.read()
    digest = sha256(blob)
    if digest != pkg["sha256"]:
        raise SystemExit(f"integrity mismatch for {name} {version}:\n  want {pkg['sha256']}\n  got  {digest}")
    wheel = CACHE / f"{name}-{version}.whl"
    wheel.write_bytes(blob)
    if target.exists():
        for p in sorted(target.rglob("*"), reverse=True):
            p.unlink() if p.is_file() else p.rmdir()
        target.rmdir()
    with zipfile.ZipFile(wheel) as z:
        z.extractall(target)
    wheel.unlink()
    (target / ".ok").write_text(digest)
    return target


def python_files(root: Path) -> list[Path]:
    out = []
    for path in sorted(root.rglob("*.py")):
        if any(part in SKIP_DIRS or part.startswith(".") for part in path.relative_to(root).parts):
            continue
        out.append(path)
    return out


def main() -> int:
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    lines: list[str] = []
    files = 0
    total_bytes = 0
    start = time.perf_counter()
    for pkg in manifest["packages"]:
        directory = fetch(pkg)
        label = f"{pkg['name']}@{pkg['version']}"
        for file in python_files(directory):
            files += 1
            relative = file.relative_to(directory)
            try:
                source = file.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError):
                continue
            total_bytes += len(source)
            try:
                for use in extract(str(relative), source):
                    expression = " ".join(use.expression.split())[:80]
                    # Pin when it runs, not just that it happens: a regression
                    # in the import-time analysis must fail here too.
                    when = "@import" if use.at_import else "@call"
                    lines.append(
                        f"{label}/{relative}:{use.line}:{use.column} {use.capability} {when} {expression}"
                    )
                for flow in taint(str(relative), source):
                    expression = " ".join(flow.expression.split())[:80]
                    lines.append(
                        f"{label}/{relative}:{flow.line}:{flow.column}"
                        f" TAINT {flow.source}->{flow.sink} {expression}"
                    )
            except SyntaxError as e:
                # Real packages ship Python 2 files and templates; record it so
                # a change in what parses is visible rather than silent.
                lines.append(f"{label}/{relative}: PARSE ERROR {e.msg}")
            except RecursionError:
                lines.append(f"{label}/{relative}: TOO DEEP")
    lines.sort()
    seconds = time.perf_counter() - start
    actual = "\n".join(lines) + ("\n" if lines else "")
    summary = f"{files} files, {total_bytes / 1e6:.1f} MB, {len(lines)} findings, {seconds:.2f}s"

    if "--update" in sys.argv:
        EXPECTED.write_text(actual)
        sys.stderr.write(f"wrote {len(lines)} findings to {EXPECTED.relative_to(ROOT)} ({summary})\n")
        return 0

    expected = EXPECTED.read_text() if EXPECTED.is_file() else ""
    have = {line for line in expected.splitlines() if line}
    got = set(lines)
    added = [line for line in lines if line not in have]
    removed = sorted(have - got)
    for line in added:
        print(f"+ {line}")
    for line in removed:
        print(f"- {line}")
    sys.stderr.write(summary)
    if added or removed:
        sys.stderr.write(
            f": {len(added)} new, {len(removed)} gone."
            " If the change is intended, run: python scripts/corpus.py --update\n"
        )
        return 1
    sys.stderr.write(": unchanged\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
