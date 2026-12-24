"""The corpus is the zero-false-positive guarantee, so guard its plumbing.

The scan itself needs network access and lives in scripts/corpus.py; these
tests cover the parts that can go quietly wrong: the manifest must be pinned
to hashes, and the expected findings must stay hand-auditable.
"""

import json
import re
from collections import Counter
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

    #: file -> source->sink. Each one was checked against the source, and
    #: each is the documented purpose of the code: the user's own editor, pager,
    #: startup script and settings file, and a reloader re-running its command.
    FLOWS = {
        ("click", "_termui_impl.py", "os.environ->subprocess.Popen"): 2,
        ("Flask", "cli.py", "os.environ->compile"): 1,
        ("Flask", "config.py", "os.environ->compile"): 1,
        ("Werkzeug", "_reloader.py", "sys.argv->subprocess.call"): 1,
    }

    def test_taint_flows_stay_accounted_for(self):
        """Every taint flow in mature libraries must be one somebody looked at.

        None of them may say "injection": they all pass an argv list, with no
        shell. A new flow here is either a real find or a false positive; both
        are worth stopping for.
        """
        found = Counter()
        for line in EXPECTED.read_text().splitlines():
            if "TAINT" not in line:
                continue
            assert "injection" not in line, line[:120]
            where, _, rest = line.partition(": ")[0].partition(" TAINT ")
            path = where.split(":")[0]
            found[path.partition("@")[0], path.rpartition("/")[2], rest.split()[0]] += 1
        assert found == self.FLOWS

    #: What importing these eight packages really does, confirmed by importing
    #: them under `sys.addaudithook`. This test used to say the list was empty.
    #: It was not: the analysis missed a socket opened one call below module
    #: level, and an `eval` reached the same way.
    ON_IMPORT = {
        # _has_ipv6() binds a socket to ::1 to see whether it can.
        ("urllib3", "network.socket"),
        # attrs writes __init__ as source text, and uses itself to define itself.
        ("attrs", "codegen.eval"),
        # _winconsole.py, which is only imported on Windows.
        ("click", "native.ctypes"),
    }

    def test_what_mature_packages_do_on_import_is_known(self):
        """Every alarming capability reached by importing the corpus, exactly."""
        from frostpy.deps import ALARMING_AT_IMPORT

        found = set()
        for line in EXPECTED.read_text().splitlines():
            for capability in ALARMING_AT_IMPORT:
                if f" {capability} @import" in line:
                    found.add((line.partition("@")[0], capability))
        assert found == self.ON_IMPORT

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


#: Spelled as an escape so this file does not trip its own check below.
EM_DASH = "\u2014"


class TestDocsAndProjectFiles:
    """A first-class open source project keeps its promises discoverable, and
    keeps generated docs from drifting away from the code."""

    ROOT = Path(__file__).resolve().parent.parent

    def test_generated_capability_docs_match_the_code(self):
        import subprocess
        import sys

        result = subprocess.run(
            [sys.executable, str(self.ROOT / "scripts" / "gen_docs.py"), "--check"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr

    def test_the_project_files_exist(self):
        for name in (
            "README.md",
            "LICENSE",
            "CHANGELOG.md",
            "CONTRIBUTING.md",
            "CODE_OF_CONDUCT.md",
            "SECURITY.md",
            "ARCHITECTURE.md",
            "AGENTS.md",
            "COMPARISON.md",
            "llms.txt",
            "action.yml",
            "frostpy.policy",
        ):
            assert (self.ROOT / name).is_file(), name

    def test_no_em_dashes_anywhere(self):
        """A house convention, and easy to break by accident. Checked over
        every markdown file and every source file, not a hand-kept list.
        """
        offenders = []
        candidates = [
            *self.ROOT.glob("*.md"),
            *(self.ROOT / "src").rglob("*.py"),
            *(self.ROOT / "tests").rglob("*.py"),
            *(self.ROOT / "scripts").rglob("*.py"),
        ]
        for path in candidates:
            if EM_DASH in path.read_text(encoding="utf-8"):
                offenders.append(path.relative_to(self.ROOT).as_posix())
        assert not offenders, f"em dash in: {offenders}"

    def test_issue_templates_are_present(self):
        templates = self.ROOT / ".github" / "ISSUE_TEMPLATE"
        names = {p.name for p in templates.iterdir()}
        assert {"bug.yml", "false-positive.yml", "missed-use.yml", "config.yml"} <= names
