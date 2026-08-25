import pytest

from frostpy.cli import main
from frostpy.policy import PolicyError, parse


class TestParse:
    def test_grant_and_note(self):
        p = parse('policy "etl"\nmay use the network   -- nightly extract')
        assert p.name == "etl"
        assert p.rules[0].capability == "network"
        assert p.rules[0].note == "nightly extract"

    def test_scoped_grant(self):
        p = parse('may use pickle in "src/legacy/*"')
        assert p.rules[0].glob == "src/legacy/*"
        assert p.rules[0].applies_to("src/legacy/old.py")
        assert not p.rules[0].applies_to("src/new.py")

    def test_unknown_capability_is_an_error(self):
        with pytest.raises(PolicyError, match="unknown capability"):
            parse("may use telepathy")

    def test_unreadable_line_is_an_error(self):
        with pytest.raises(PolicyError, match="cannot read"):
            parse("please allow the network")


class TestVerdict:
    def test_deny_by_default(self):
        assert parse("").verdict("codegen.eval", "a.py") == (False, None)

    def test_family_covers_member(self):
        allowed, _ = parse("may use the network").verdict("network.http", "a.py")
        assert allowed

    def test_member_does_not_cover_family(self):
        allowed, _ = parse("may use http requests").verdict("network.socket", "a.py")
        assert not allowed

    def test_forbid_beats_grant(self):
        p = parse('may use the network\nforbid shell commands')
        assert p.verdict("process.system", "a.py")[0] is False

    def test_scope_limits_the_grant(self):
        p = parse('may use pickle in "legacy/*"')
        assert p.verdict("deserialize.pickle", "legacy/a.py")[0] is True
        assert p.verdict("deserialize.pickle", "src/a.py")[0] is False


class TestCli:
    def _write(self, tmp_path, code, policy=None):
        (tmp_path / "app.py").write_text(code)
        if policy is not None:
            (tmp_path / "frostpy.policy").write_text(policy)
        return tmp_path

    def test_denies_and_exits_1(self, tmp_path, capsys):
        d = self._write(tmp_path, "import os\nos.system('ls')\n", 'policy "p"\n')
        assert main([str(d)]) == 1
        assert "process.system denied by default" in capsys.readouterr().out

    def test_grant_makes_it_pass(self, tmp_path, capsys):
        d = self._write(tmp_path, "import os\nos.system('ls')\n", 'policy "p"\nmay use shell commands\n')
        assert main([str(d)]) == 0

    def test_forbid_names_the_rule(self, tmp_path, capsys):
        d = self._write(tmp_path, "import pickle\npickle.loads(b)\n", 'forbid pickle  -- untrusted input\n')
        assert main([str(d)]) == 1
        out = capsys.readouterr().out
        assert 'denied by "forbid deserialize.pickle"' in out
        assert "untrusted input" in out

    def test_syntax_error_fails_closed(self, tmp_path, capsys):
        d = self._write(tmp_path, "def (:\n", 'policy "p"\n')
        assert main([str(d)]) == 2
        assert "syntax error" in capsys.readouterr().err

    def test_init_grants_what_the_code_does(self, tmp_path, capsys):
        d = self._write(tmp_path, "import os\nos.system('ls')\n")
        assert main(["init", str(d)]) == 0
        assert "may use process.system" in capsys.readouterr().out

    def test_audit_reports_without_a_policy(self, tmp_path, capsys):
        d = self._write(tmp_path, "import pickle\npickle.loads(b)\n")
        assert main(["audit", str(d)]) == 0
        out = capsys.readouterr().out
        assert "deserialize.pickle" in out and "!" in out

    def test_capabilities_lists_the_taxonomy(self, capsys):
        assert main(["capabilities"]) == 0
        assert "codegen.eval" in capsys.readouterr().out
