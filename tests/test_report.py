import json
from datetime import date

import pytest

from frostpy.cli import main
from frostpy.policy import PolicyError, parse
from frostpy.suppress import suppressed, suppressions


@pytest.fixture
def project(tmp_path):
    def build(code: str, policy: str | None = None):
        (tmp_path / "app.py").write_text(code)
        if policy is not None:
            (tmp_path / "frostpy.policy").write_text(policy)
        return tmp_path

    return build


class TestFormats:
    def test_json_is_machine_readable(self, project, capsys):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        assert main([str(d), "--format", "json"]) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["findings"][0]["rule"] == "frostpy/process.system"
        assert payload["findings"][0]["line"] == 2
        assert len(payload["findings"][0]["fingerprint"]) == 16

    def test_sarif_shape(self, project, capsys):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        assert main([str(d), "--format", "sarif"]) == 1
        doc = json.loads(capsys.readouterr().out)
        assert doc["version"] == "2.1.0"
        run = doc["runs"][0]
        assert run["tool"]["driver"]["name"] == "frostpy"
        assert run["results"][0]["partialFingerprints"]["frostpy/v1"]

    def test_github_annotations(self, project, capsys):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        assert main([str(d), "--format", "github"]) == 1
        assert "::warning file=" in capsys.readouterr().out

    def test_taint_is_an_error_level_finding(self, project, capsys):
        d = project("import sys\nexec(sys.argv[1])\n", 'policy "p"\nmay use code generation\n')
        assert main([str(d), "--format", "sarif"]) == 1
        doc = json.loads(capsys.readouterr().out)
        assert doc["runs"][0]["results"][0]["level"] == "error"

    def test_unknown_format_is_an_error(self, project, capsys):
        d = project("x = 1\n", 'policy "p"\n')
        assert main([str(d), "--format", "xml"]) == 2


class TestSuppressions:
    def test_parses_capability_and_reason(self):
        marks = suppressions("os.system(c)  # frostpy: allow process.system -- vetted, fixed argv")
        assert marks[1] == ("process.system", "vetted, fixed argv")

    def test_requires_a_reason(self):
        assert suppressions("os.system(c)  # frostpy: allow process.system") == {}

    def test_family_covers_member(self):
        marks = {3: ("process", "reason")}
        assert suppressed(marks, 3, "process.system")
        assert not suppressed(marks, 3, "network.http")

    def test_applies_to_the_line_above_too(self):
        marks = {2: ("process.system", "reason")}
        assert suppressed(marks, 3, "process.system")

    def test_end_to_end(self, project, capsys):
        code = "import os\nos.system('ls')  # frostpy: allow process.system -- vetted\n"
        d = project(code, 'policy "p"\n')
        assert main([str(d)]) == 0


class TestExpiringGrants:
    def test_grant_holds_before_the_date(self, project):
        d = project("import os\nos.system('ls')\n", 'may use shell commands until 2026-12-01\n')
        assert main([str(d), "--today", "2026-08-25"]) == 0

    def test_grant_stops_after_the_date(self, project, capsys):
        d = project("import os\nos.system('ls')\n", 'may use shell commands until 2026-12-01\n')
        assert main([str(d), "--today", "2026-12-02"]) == 1
        assert "expired" in capsys.readouterr().out

    def test_warns_before_expiry(self, project, capsys):
        d = project("import os\nos.system('ls')\n", 'may use shell commands until 2026-09-01\n')
        main([str(d), "--today", "2026-08-25"])
        assert "expires in 7 days" in capsys.readouterr().err

    def test_bad_date_is_a_policy_error(self):
        with pytest.raises(PolicyError, match="bad date"):
            parse("may use the network until 2026-13-40")

    def test_expiry_parses(self):
        p = parse("may use the network until 2026-12-01")
        assert p.rules[0].until == date(2026, 12, 1)


class TestBaseline:
    def test_update_then_clean(self, project, tmp_path, capsys):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        b = tmp_path / "baseline.txt"
        assert main([str(d), "--baseline", str(b), "--update-baseline"]) == 0
        assert b.is_file()
        # the same finding is now accepted
        assert main([str(d), "--baseline", str(b)]) == 0

    def test_new_finding_still_fails(self, project, tmp_path):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        b = tmp_path / "baseline.txt"
        main([str(d), "--baseline", str(b), "--update-baseline"])
        (d / "app.py").write_text("import os\nos.system('ls')\nimport pickle\npickle.loads(b)\n")
        assert main([str(d), "--baseline", str(b)]) == 1

    def test_baseline_survives_a_line_move(self, project, tmp_path):
        d = project("import os\nos.system('ls')\n", 'policy "p"\n')
        b = tmp_path / "baseline.txt"
        main([str(d), "--baseline", str(b), "--update-baseline"])
        # same call, pushed down by a comment: fingerprint is stable
        (d / "app.py").write_text("import os\n# a new comment\n# and another\nos.system('ls')\n")
        assert main([str(d), "--baseline", str(b)]) == 0
