"""Generate docs/CAPABILITIES.md from the taxonomy, so it cannot drift.

python scripts/gen_docs.py            write the file
python scripts/gen_docs.py --check    fail if it is out of date
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from frostpy.capabilities import (
    CAPABILITY_PHRASES,
    FAMILIES,
    FAMILY_SUMMARY,
    MEMBER_CODES,
    TRIGGERS,
)

TARGET = ROOT / "docs" / "CAPABILITIES.md"


def render() -> str:
    out = [
        "# Capabilities",
        "",
        "Generated from `src/frostpy/capabilities.py` by `scripts/gen_docs.py`.",
        "Do not edit by hand; CI checks that this file matches the code.",
        "",
        "A policy may name a family (`may use the network`) or one member",
        "(`may use network.socket`). A family grant covers every member under it.",
        "",
    ]
    for family in FAMILIES:
        out.append(f"## `{family}`")
        out.append("")
        out.append(FAMILY_SUMMARY.get(family, ""))
        out.append("")
        out.append("| code | fires on | policy phrases |")
        out.append("| --- | --- | --- |")
        for code in [c for c in MEMBER_CODES if c.startswith(family + ".")]:
            phrases = sorted(p for p, c in CAPABILITY_PHRASES.items() if c == code)
            words = ", ".join(f"`{p}`" for p in phrases) or "-"
            out.append(f"| `{code}` | {TRIGGERS.get(code, '')} | {words} |")
        family_phrases = sorted(p for p, c in CAPABILITY_PHRASES.items() if c == family)
        if family_phrases:
            out.append("")
            out.append("Family phrases: " + ", ".join(f"`{p}`" for p in family_phrases))
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def main() -> int:
    text = render()
    if "--check" in sys.argv:
        current = TARGET.read_text() if TARGET.is_file() else ""
        if current != text:
            print("docs/CAPABILITIES.md is out of date; run python scripts/gen_docs.py", file=sys.stderr)
            return 1
        print("docs/CAPABILITIES.md is up to date")
        return 0
    TARGET.parent.mkdir(exist_ok=True)
    TARGET.write_text(text)
    print(f"wrote {TARGET.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
