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

    def test_taint_flows_stay_accounted_for(self):
        """Every taint flow in mature libraries must be one somebody looked at.

        There is exactly one: click reads $PAGER and hands it to Popen, which
        is what $PAGER is for. It is safe (shlex.split into an argv list, no
        shell=True) and the label says so by not saying "injection". A new
        flow here is either a real find or a false positive; both are worth
        stopping for.
        """
        flows = [line for line in EXPECTED.read_text().splitlines() if "TAINT" in line]
        assert len(flows) == 1, flows
        assert "click" in flows[0] and "os.environ->subprocess.Popen" in flows[0]
        assert "injection" not in flows[0]

    def test_no_mature_package_reaches_an_alarming_capability_on_import(self):
        """Importing these libraries must not open a socket, spawn a process
        or eval anything. The three import-time uses that do exist are
        `__import__` of an optional dependency, which is ordinary."""
        from frostpy.deps import ALARMING_AT_IMPORT

        for line in EXPECTED.read_text().splitlines():
            if "@import" not in line:
                continue
            for capability in ALARMING_AT_IMPORT:
                assert f" {capability} @import" not in line, line[:100]

    def test_import_time_is_recorded_for_every_capability_use(self):
        """A finding that lost its @import/@call marker means the analysis
        stopped answering when the code runs."""
        for line in EXPECTED.read_text().splitlines():
            if not line or "TAINT" in line or "PARSE ERROR" in line or "TOO DEEP" in line:
                continue
            assert "@import" in line or "@call" in line, line[:100]

    def test_every_finding_names_a_known_capability_or_a_flow(self):
        from frostpy.capabilities import MEMBER_CODES

        codes = set(MEMBER_CODES)
        for line in EXPECTED.read_text().splitlines():
            if not line:
                continue
            if "TAINT" in line:
                # a flow line names source->sink, not a capability code
                assert "->" in line, f"malformed taint line: {line[:90]}"
                continue
            found = [word for word in line.split() if word in codes]
            assert found, f"no known capability in: {line[:90]}"
