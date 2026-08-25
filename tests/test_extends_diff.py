"""Shared policies (`extends`), changed-lines mode, and async sinks."""

import subprocess

import pytest

from frostpy.cli import main
from frostpy.extract import extract
from frostpy.policy import PolicyError, load
from frostpy.taint import taint


def flows(source: str) -> list[str]:
    return [f"{f.source}->{f.sink}" for f in taint("t.py", source)]


class TestAsyncSinks:
    def test_create_subprocess_shell_is_injection(self):
        src = "import asyncio, sys\nasync def f():\n    await asyncio.create_subprocess_shell(sys.argv[1])\n"
        assert flows(src) == ["sys.argv->asyncio.create_subprocess_shell (injection)"]

    def test_create_subprocess_exec_is_not_labelled_injection(self):
        src = "import asyncio, sys\nasync def f():\n    await asyncio.create_subprocess_exec(sys.argv[1])\n"
        assert flows(src) == ["sys.argv->asyncio.create_subprocess_exec"]

    def test_anyio_and_trio(self):
        src = "import anyio, sys\nasync def f():\n    await anyio.run_process(sys.argv[1], shell=True)\n"
        assert flows(src) == ["sys.argv->anyio.run_process (injection)"]

    def test_constant_command_is_safe(self):
        src = "import asyncio\nasync def f():\n    await asyncio.create_subprocess_shell('ls')\n"
        assert flows(src) == []

    def test_async_spawn_is_a_capability(self):
        src = "import asyncio\nasync def f():\n    await asyncio.create_subprocess_exec('ls')\n"
        assert [u.capability for u in extract("t.py", src)] == ["process.subprocess"]


class TestExtends:
    def test_base_rules_are_inherited(self, tmp_path):
        (tmp_path / "base.policy").write_text("may use the network  -- shared\n")
        child = tmp_path / "frostpy.policy"
        child.write_text('extends "base.policy"\nmay use pickle\n')
        p = load(child)
        assert p.verdict("network.http", "a.py")[0] is True
        assert p.verdict("deserialize.pickle", "a.py")[0] is True

    def test_inherited_forbid_still_forbids(self, tmp_path):
        (tmp_path / "base.policy").write_text("forbid pickle  -- never here\n")
        child = tmp_path / "frostpy.policy"
        child.write_text('extends "base.policy"\nmay use pickle\n')
        allowed, rule = load(child).verdict("deserialize.pickle", "a.py")
        assert allowed is False and rule.forbid

    def test_base_resolved_relative_to_the_file(self, tmp_path):
        (tmp_path / "shared").mkdir()
        (tmp_path / "shared" / "base.policy").write_text("may use the network\n")
        child = tmp_path / "frostpy.policy"
        child.write_text('extends "shared/base.policy"\n')
        assert load(child).verdict("network.http", "a.py")[0] is True

    def test_circular_extends_is_an_error(self, tmp_path):
        a = tmp_path / "frostpy.policy"
        b = tmp_path / "b.policy"
        a.write_text('extends "b.policy"\n')
        b.write_text('extends "frostpy.policy"\n')
        with pytest.raises(PolicyError, match="circular"):
            load(a)

    def test_missing_base_is_an_error(self, tmp_path):
        child = tmp_path / "frostpy.policy"
        child.write_text('extends "nope.policy"\n')
        with pytest.raises(PolicyError):
            load(child)

    def test_end_to_end_through_the_cli(self, tmp_path, capsys):
        (tmp_path / "base.policy").write_text("may use shell commands\n")
        (tmp_path / "frostpy.policy").write_text('extends "base.policy"\n')
        (tmp_path / "app.py").write_text("import os\nos.system('ls')\n")
        assert main([str(tmp_path)]) == 0


def _git(*args, cwd):
    subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, check=True)


class TestChangedLines:
    @pytest.fixture
    def repo(self, tmp_path):
        _git("init", "-q", cwd=tmp_path)
        _git("config", "user.email", "t@example.com", cwd=tmp_path)
        _git("config", "user.name", "t", cwd=tmp_path)
        (tmp_path / "frostpy.policy").write_text('policy "p"\n')
        (tmp_path / "app.py").write_text("import os\nos.system('old')\n")
        _git("add", "-A", cwd=tmp_path)
        _git("commit", "-qm", "base", cwd=tmp_path)
        return tmp_path

    def test_only_new_lines_are_judged(self, repo, capsys, monkeypatch):
        monkeypatch.chdir(repo)
        # add a second violation; the pre-existing one must be held back
        (repo / "app.py").write_text("import os\nos.system('old')\nos.system('new')\n")
        assert main([".", "--diff", "HEAD"]) == 1
        out = capsys.readouterr().out
        assert "os.system('new')" in out
        assert "os.system('old')" not in out

    def test_no_changes_means_clean(self, repo, capsys, monkeypatch):
        monkeypatch.chdir(repo)
        assert main([".", "--diff", "HEAD"]) == 0

    def test_bad_ref_falls_back_to_everything(self, repo, capsys, monkeypatch):
        monkeypatch.chdir(repo)
        assert main([".", "--diff", "nope-not-a-ref"]) == 1
        assert "could not read a diff" in capsys.readouterr().err
