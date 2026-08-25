"""The corpus is the zero-false-positive guarantee, so guard its plumbing.

The scan itself needs network access and lives in scripts/corpus.py; these
tests cover the parts that can go quietly wrong: the manifest must be pinned
to hashes, and the expected findings must stay hand-auditable.
"""

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "corpus" / "manifest.json"
EXPECTED = ROOT / "corpus" / "expected.txt"


class TestManifest:
    def test_every_package_is_pinned_to_a_hash(self):
        packages = json.loads(MANIFEST.read_text())["packages"]
        assert packages, "an empty corpus proves nothing"
        for pkg in packages:
            assert re.fullmatch(r"[0-9a-f]{64}", pkg["sha256"]), pkg["name"]
            assert pkg["version"], pkg["name"]

    def test_downloads_are_https_from_pypi(self):
        for pkg in json.loads(MANIFEST.read_text())["packages"]:
            assert pkg["url"].startswith("https://files.pythonhosted.org/"), pkg["url"]

    def test_wheels_are_platform_independent(self):
        """A platform wheel would make the corpus differ between machines."""
        for pkg in json.loads(MANIFEST.read_text())["packages"]:
            assert "none-any" in pkg["url"].rsplit("/", 1)[-1], pkg["name"]


class TestExpected:
    def test_expected_exists_and_is_sorted(self):
        lines = [line for line in EXPECTED.read_text().splitlines() if line]
        assert lines, "expected.txt should not be empty"
        assert lines == sorted(lines), "expected.txt must be sorted so a diff is readable"

    def test_no_parse_errors(self):
        """Real packages must all parse; a new failure should be visible."""
        assert "PARSE ERROR" not in EXPECTED.read_text()

    def test_no_taint_flows_in_maintained_packages(self):
        """These libraries do not pipe untrusted input into a sink. If this
        ever fires, it is either a real find or a false positive - both worth
        stopping for."""
        assert "TAINT" not in EXPECTED.read_text()

    def test_every_finding_names_a_known_capability(self):
        from frostpy.capabilities import MEMBER_CODES

        codes = set(MEMBER_CODES)
        for line in EXPECTED.read_text().splitlines():
            if not line:
                continue
            found = [word for word in line.split() if word in codes]
            assert found, f"no known capability in: {line[:90]}"
