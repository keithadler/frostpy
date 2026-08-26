"""Sweep freshly-published PyPI packages for the malicious-package signature.

The long tail is where malicious packages live, not in django and requests.
This pulls recent uploads from PyPI, downloads the archive WITHOUT INSTALLING
IT, and looks for the three things a hijacked package does:

  * exfiltration - secrets reaching the network
  * an alarming capability at import time - a socket, a subprocess, an eval
    that fires merely because you imported the module
  * anything at all in setup.py, which runs during `pip install`

Nothing here executes downloaded code. Archives are extracted with the tar
"data" filter, because a package built to attack a scanner would put `..` in
its member names.

    python scripts/hunt.py [count]
"""

from __future__ import annotations

import io
import json
import re
import sys
import tarfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from frostpy.deps import scan

WORK = ROOT / "corpus" / ".hunt"
UA = {"User-Agent": "frostpy-research/0.4 (+static analysis, no execution)"}


def recent_packages(limit: int) -> list[str]:
    """Names from PyPI's newest-packages and latest-updates feeds."""
    names: list[str] = []
    for feed in ("https://pypi.org/rss/packages.xml", "https://pypi.org/rss/updates.xml"):
        try:
            request = urllib.request.Request(feed, headers=UA)
            with urllib.request.urlopen(request, timeout=30) as response:
                body = response.read().decode("utf-8", "replace")
        except Exception as e:  # pragma: no cover - network
            print(f"  (feed {feed} failed: {e})", file=sys.stderr)
            continue
        for link in re.findall(r"<link>https://pypi\.org/project/([^/]+)/", body):
            if link not in names:
                names.append(link)
    return names[:limit]


def top_packages(limit: int, skip: int = 0) -> list[str]:
    """The most-downloaded packages on PyPI, from the public download stats.

    `skip` walks further down the ranking, so a later sweep can pick up where
    an earlier one stopped instead of re-checking the same names.
    """
    url = "https://hugovk.github.io/top-pypi-packages/top-pypi-packages.min.json"
    request = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(request, timeout=60) as response:
        data = json.load(response)
    rows = data.get("rows") or data.get("data") or []
    return [row["project"] for row in rows[skip : skip + limit]]


def download(name: str, prefer: str = "sdist") -> Path | None:
    """Fetch one release archive and extract it. Never installs, never runs."""
    target = WORK / name
    if (target / ".ok").exists():
        return target
    try:
        request = urllib.request.Request(f"https://pypi.org/pypi/{name}/json", headers=UA)
        with urllib.request.urlopen(request, timeout=30) as response:
            meta = json.load(response)
    except Exception:
        return None
    urls = meta.get("urls") or []
    # An sdist carries setup.py, the install-time payload. A wheel is what
    # actually lands in site-packages and gets imported. Which matters depends
    # on the question being asked.
    chosen = next((u for u in urls if u["packagetype"] == prefer), None)
    if chosen is None and prefer == "bdist_wheel":
        chosen = next((u for u in urls if u["packagetype"] == "sdist"), None)
    chosen = chosen or next(iter(urls), None)
    if not chosen or chosen["size"] > 25_000_000:
        return None
    try:
        request = urllib.request.Request(chosen["url"], headers=UA)
        with urllib.request.urlopen(request, timeout=60) as response:
            blob = response.read()
    except Exception:
        return None
    target.mkdir(parents=True, exist_ok=True)
    try:
        if chosen["filename"].endswith((".tar.gz", ".tgz", ".tar.bz2", ".tar.xz")):
            with tarfile.open(fileobj=io.BytesIO(blob)) as archive:
                # `data` refuses absolute paths, `..`, links and devices.
                archive.extractall(target, filter="data")
        else:
            with zipfile.ZipFile(io.BytesIO(blob)) as archive:
                for member in archive.namelist():
                    resolved = (target / member).resolve()
                    if not str(resolved).startswith(str(target.resolve())):
                        continue  # path traversal attempt: skip it
                    archive.extract(member, target)
    except Exception:
        return None
    (target / ".ok").write_text(chosen["filename"])
    return target


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    top = "--top" in sys.argv
    limit = int(args[0]) if args else 200
    skip = int(args[1]) if len(args) > 1 else 0
    WORK.mkdir(parents=True, exist_ok=True)
    if top:
        names = top_packages(limit, skip)
        prefer = "bdist_wheel"  # what actually gets installed and imported
        print(f"most-downloaded packages {skip + 1}-{skip + len(names)}", file=sys.stderr)
    else:
        names = recent_packages(limit)
        prefer = "sdist"
        print(f"{len(names)} recently published packages to check", file=sys.stderr)

    checked = 0
    suspicious: list[tuple[str, list, list, list]] = []
    for index, name in enumerate(names, 1):
        directory = download(name, prefer)
        if directory is None:
            continue
        checked += 1
        if index % 25 == 0:
            print(f"  ...{index}/{len(names)}", file=sys.stderr)
        try:
            packages = scan(directory)
        except Exception:
            continue
        exfil = [f for p in packages for f in p.exfiltration]
        alarming = [u for p in packages for u in p.alarming]
        install = [u for p in packages for u in p.dangerous_install]
        if exfil or alarming or install:
            suspicious.append((name, exfil, alarming, install))

    print(f"\nchecked {checked} packages", file=sys.stderr)
    if not suspicious:
        print("nothing fired.")
        return 0
    # Exfiltration first, then install-time code, then import-time alarm.
    suspicious.sort(key=lambda s: (len(s[1]), len(s[3]), len(s[2])), reverse=True)
    for name, exfil, alarming, install in suspicious:
        print(f"\n## {name}  https://pypi.org/project/{name}/")
        for flow in exfil[:5]:
            print(f"  EXFILTRATION {flow.file}:{flow.line}  {flow.source} -> {flow.sink}")
            print(f"    {flow.expression[:100]}")
        for use in install[:5]:
            print(f"  INSTALL-TIME {use.file}:{use.line} {use.capability}: {use.expression[:80]}")
        for use in alarming[:5]:
            print(f"  ON-IMPORT    {use.file}:{use.line} {use.capability}: {use.expression[:80]}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
