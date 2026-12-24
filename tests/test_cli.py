"""The command line as a build sees it: exit codes, paths, options.

Exit 0 means every file was read and nothing was found. Each test in
TestNothingCheckedIsNotClean used to exit 0 without having looked at anything.
"""

import io
import json
import os
import subprocess
import sys
import threading
from pathlib import Path

import pytest

import frostpy
from frostpy import __version__
from frostpy.cli import main
from frostpy.discover import label
from frostpy.report import Finding, emit


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """Write files, and work from the directory they are in."""
    monkeypatch.chdir(tmp_path)

    def build(files: dict[str, str | bytes]):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(text if isinstance(text, bytes) else text.encode())
        return tmp_path

    return build


SHELL = "import os\nos.system('ls')\n"


class TestNothingCheckedIsNotClean:
    def test_a_path_that_does_not_exist(self, repo, capsys):
        repo({"frostpy.policy": ""})
        assert main(["scr"]) == 2
        assert "scr: no such file or directory" in capsys.readouterr().err

    def test_a_directory_without_any_python(self, repo, capsys):
        repo({"docs/index.md": "", "frostpy.policy": ""})
        assert main(["docs"]) == 2
        assert "no Python files here" in capsys.readouterr().err

    def test_one_good_path_does_not_excuse_a_bad_one(self, repo):
        repo({"src/a.py": "x = 1\n", "frostpy.policy": ""})
        assert main(["src"]) == 0
        assert main(["src", "lib"]) == 2

    def test_a_file_nested_too_deeply_to_parse(self, repo, capsys):
        repo({"a.py": "x = " + "(" * 5000 + ")" * 5000, "frostpy.policy": ""})
        assert main(["a.py"]) == 2

    def test_options_without_a_path(self, repo, capsys):
        assert main(["--format", "json"]) == 2
        assert "name the paths" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "argv",
        [
            ["src", "--baseline"],
            ["src", "--diff", "--format", "json"],
            ["src", "--update-baseline"],
            ["src", "--baseline", "b", "--update-baseline", "--diff", "main"],
            ["src", "--frobnicate"],
            ["src", "-x"],
            ["init", "src", "--diff", "main"],
            ["deps", ".", "--baseline", "b"],
            ["deps", ".", "--format", "sarif"],
            ["src", "--today", "tomorrow"],
        ],
    )
    def test_an_option_that_would_be_ignored_is_an_error(self, repo, argv, capsys):
        repo({"src/a.py": "x = 1\n", "frostpy.policy": ""})
        assert main(argv) == 2
        assert capsys.readouterr().err.startswith("frostpy: ")

    def test_no_arguments_at_all(self, repo, capsys):
        """`frostpy $FILES` with an empty variable checked nothing."""
        assert main([]) == 2
        assert "frostpy <paths...>" in capsys.readouterr().err

    @pytest.mark.parametrize("option", ["--help", "-h", "--version", "-V"])
    def test_help_does_not_excuse_a_path(self, repo, option):
        repo({"a.py": SHELL, "frostpy.policy": ""})
        assert main([option]) == 0
        assert main([option, "a.py"]) == 2
        assert main(["a.py", option]) == 2

    def test_after_two_dashes_everything_is_a_file(self, repo, capsys):
        """pre-commit passes file names, and a repository may choose them."""
        repo({"--help": SHELL, "audit": SHELL, "frostpy.policy": ""})
        assert main(["--", "--help"]) == 1
        assert main(["--", "audit"]) == 1

    def test_a_file_that_looks_like_an_option(self, repo, capsys):
        repo({"--verbose.py": SHELL, "a.py": "", "frostpy.policy": ""})
        assert main(["a.py", "--verbose.py"]) == 2

    def test_a_crash_is_not_a_finding(self, repo, monkeypatch, capsys):
        """An uncaught exception ends Python with 1, which means "denied"."""
        repo({"a.py": "", "frostpy.policy": ""})
        monkeypatch.setattr("frostpy.cli.analyze", lambda paths: 1 / 0)
        assert main(["a.py"]) == 2
        assert "ZeroDivisionError" in capsys.readouterr().err

    @pytest.mark.parametrize(
        "source",
        [
            "x = " + "+".join(["1"] * 3000) + "\n",
            "x = a" + ".b()" * 1500 + "\n",
            "".join(f"{'el' if i else ''}if x == {i}:\n    pass\n" for i in range(1200)),
        ],
        ids=["a sum", "a chain", "elif"],
    )
    def test_long_code_is_not_deep_code(self, repo, source, capsys):
        repo({"a.py": source + SHELL, "frostpy.policy": ""})
        assert main(["a.py"]) == 1
        assert "process.system" in capsys.readouterr().out

    def test_windows_has_no_stack_of_256_mib(self, repo, monkeypatch, capsys):
        """It takes anything below that. Refused, the tool fell back to the
        stack it had, and long code was "too deeply nested" there only."""
        real = threading.stack_size

        def windows(*size):
            if size and size[0] >= 256 * 1024 * 1024:
                raise ValueError(f"size not valid: {size[0]} bytes")
            return real(*size)

        monkeypatch.setattr(threading, "stack_size", windows)
        chain = "".join(f"{'el' if i else ''}if x == {i}:\n    pass\n" for i in range(1200))
        repo({"a.py": chain + SHELL, "frostpy.policy": ""})
        assert main(["a.py"]) == 1

    def test_init_and_audit_say_so_too(self, repo):
        repo({"a.py": "def (:\n"})
        assert main(["init", "a.py"]) == 2
        assert main(["audit", "nope"]) == 2


class TestWhichFiles:
    def test_a_package_called_build_is_checked(self, repo):
        repo({"src/app/build/__init__.py": "", "src/app/build/a.py": SHELL, "frostpy.policy": ""})
        assert main(["src"]) == 1

    def test_build_output_is_not(self, repo):
        repo({"build/lib/a.py": SHELL, "a.py": "", "frostpy.policy": ""})
        assert main(["."]) == 0

    def test_a_virtual_environment_by_any_name(self, repo):
        repo({"env/pyvenv.cfg": "", "env/lib/a.py": SHELL, "a.py": "", "frostpy.policy": ""})
        assert main(["."]) == 0

    def test_a_script_without_an_extension(self, repo):
        repo(
            {"bin/deploy": "#!/usr/bin/env python3\n" + SHELL, "bin/notes": "os.system", "frostpy.policy": ""}
        )
        assert main(["bin"]) == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege there")
    def test_a_linked_directory_is_followed_and_a_loop_is_not(self, repo):
        """`import` follows links, so code behind one is code that runs."""
        root = repo({"shared/a.py": SHELL, "src/ok.py": "", "src/frostpy.policy": ""})
        (root / "src" / "plugins").symlink_to(root / "shared", target_is_directory=True)
        (root / "shared" / "back").symlink_to(root / "src", target_is_directory=True)
        (root / "src" / "self").symlink_to(root / "src", target_is_directory=True)
        assert main(["src"]) == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege there")
    def test_an_editor_lock_is_not_a_file(self, repo):
        root = repo({"a.py": "x = 1\n", "frostpy.policy": ""})
        (root / ".#a.py").symlink_to("someone@host.123")
        assert main(["."]) == 0

    def test_a_file_named_outright_is_always_checked(self, repo):
        repo({"build/a.txt": SHELL, "frostpy.policy": ""})
        assert main(["build/a.txt"]) == 1

    def test_a_package_may_be_called_anything(self, repo):
        """An `__init__.py` makes it code, whatever else is in there."""
        repo({"src/venv/__init__.py": SHELL, "src/venv/pyvenv.cfg": "", "frostpy.policy": ""})
        assert main(["src"]) == 1

    def test_an_upper_case_suffix(self, repo):
        repo({"src/A.PY": SHELL, "frostpy.policy": ""})
        assert main(["src"]) == 1

    @pytest.mark.parametrize(
        "line, code",
        [
            ("#!/usr/bin/env -S uv run --script", 1),
            ("#! /usr/bin/python3.12 -u", 1),
            ("#!/opt/pypy/bin/pypy3", 1),
            ("#!/bin/sh", 0),
            ("#!/usr/bin/env node", 0),
        ],
    )
    def test_scripts_by_their_first_line(self, repo, line, code):
        repo({"bin/ok.py": "", "bin/tool": f"{line}\n{SHELL}", "frostpy.policy": ""})
        assert main(["bin"]) == code

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
    def test_a_named_pipe_is_not_waited_for(self, repo, tmp_path):
        repo({"src/a.py": "", "frostpy.policy": ""})
        os.mkfifo(tmp_path / "src" / "pipe")
        assert main(["src"]) == 0

    @pytest.mark.parametrize("paths", [[".", "svc"], ["svc", "."]])
    def test_the_nearest_argument_decides_the_policy(self, repo, paths):
        """In either order: it used to be whichever came first."""
        repo({"svc/a.py": SHELL, "frostpy.policy": "may use shell commands\n", "svc/frostpy.policy": ""})
        assert main(paths) == 1

    def test_a_policy_nobody_asked_for_is_pointed_out(self, repo, capsys):
        repo({"svc/a.py": "", "frostpy.policy": "", "svc/frostpy.policy": ""})
        assert main(["."]) == 0
        assert "svc/frostpy.policy is not applied" in capsys.readouterr().err
        assert main([".", "svc"]) == 0
        assert "not applied" not in capsys.readouterr().err


class TestEncodings:
    @pytest.mark.parametrize(
        "source",
        [
            b"\xef\xbb\xbfimport os\nos.system('ls')\n",
            b"# -*- coding: latin-1 -*-\nimport os\nx = '\xe9'\nos.system('ls')\n",
            b"import os\r\nos.system('ls')\r\n",
        ],
        ids=["byte order mark", "latin-1", "crlf"],
    )
    def test_read_the_way_python_reads_it(self, repo, source):
        repo({"a.py": source, "frostpy.policy": ""})
        assert main(["a.py"]) == 1

    def test_undecodable_bytes_are_an_error(self, repo, capsys):
        repo({"a.py": b"x = '\xff'\n", "frostpy.policy": ""})
        assert main(["a.py"]) == 2
        assert "a.py" in capsys.readouterr().err

    def test_a_policy_with_a_byte_order_mark(self, repo):
        repo({"a.py": SHELL, "frostpy.policy": b"\xef\xbb\xbfmay use shell commands\n"})
        assert main(["a.py"]) == 0


class TestPathsMeanTheSameFromAnywhere:
    FILES = {"src/legacy/a.py": "import pickle\npickle.loads(b)\n"}

    def test_a_scoped_grant(self, repo, monkeypatch):
        root = repo({**self.FILES, "frostpy.policy": 'may use pickle in "src/legacy/*"\n'})
        assert main(["src"]) == 0
        assert main([str(root / "src")]) == 0
        monkeypatch.chdir(root / "src" / "legacy")
        assert main(["."]) == 0
        assert main(["a.py"]) == 0

    def test_a_fingerprint(self, repo, monkeypatch, capsys):
        root = repo({**self.FILES, "frostpy.policy": ""})
        seen = set()
        for directory, path in ((root, "src"), (root, str(root)), (root / "src", ".")):
            monkeypatch.chdir(directory)
            main([path, "--format", "json"])
            seen.add(json.loads(capsys.readouterr().out)["findings"][0]["fingerprint"])
        assert len(seen) == 1

    def test_each_path_answers_to_its_own_policy(self, repo, capsys):
        """A monorepo, or a pre-commit hook handing over a list of files."""
        repo(
            {
                "a/frostpy.policy": "may use shell commands\n",
                "a/app.py": SHELL,
                "b/frostpy.policy": "",
                "b/app.py": SHELL,
            }
        )
        assert main(["a", "b"]) == 1
        out = capsys.readouterr().out
        assert "b/app.py:2" in out.replace("\\", "/") and "a/app.py" not in out.replace("\\", "/")


class TestSuppressions:
    def test_taint_from_a_relative_path(self, repo):
        repo(
            {
                "src/a.py": "import os, sys\nos.system(sys.argv[1])  # frostpy: allow taint -- operator tool\n",
                "frostpy.policy": "may use shell commands\n",
            }
        )
        assert main(["src"]) == 0

    def test_a_trailing_one_covers_its_own_line_only(self, repo, capsys):
        repo(
            {
                "a.py": "import os\nos.system('a')  # frostpy: allow process.system -- ok\nos.system('b')\n",
                "frostpy.policy": "",
            }
        )
        assert main(["a.py"]) == 1
        assert "a.py:3" in capsys.readouterr().out

    def test_one_on_its_own_line_covers_the_statement_below(self, repo):
        source = "import os\n# frostpy: allow shell commands -- vetted\n# more words\n\nos.system('a')\n"
        repo({"a.py": source, "frostpy.policy": ""})
        assert main(["a.py"]) == 0

    def test_the_whole_statement_below(self, repo, capsys):
        source = (
            "import subprocess\n# frostpy: allow process.subprocess -- vetted\n"
            "subprocess.run(\n    ['a',\n     subprocess.check_output(['b'])],\n)\n"
        )
        repo({"a.py": source, "frostpy.policy": ""})
        assert main(["a.py"]) == 0

    def test_but_not_the_block_it_opens(self, repo, capsys):
        source = "import os\n# frostpy: allow process.system -- the test only\nif os.system('a'):\n    os.system('b')\n"
        repo({"a.py": source, "frostpy.policy": ""})
        assert main(["a.py"]) == 1
        assert "a.py:4" in capsys.readouterr().out

    def test_words_in_a_string_are_not_a_comment(self, repo):
        source = "import os\nx = '# frostpy: allow process.system -- hi'; os.system('bad')\n"
        repo({"a.py": source, "frostpy.policy": ""})
        assert main(["a.py"]) == 1

    @pytest.mark.parametrize("words", ["*", "everything", "nonsense"])
    def test_it_must_name_a_capability(self, repo, words, capsys):
        repo({"a.py": f"import os\nos.system('a')  # frostpy: allow {words} -- why\n", "frostpy.policy": ""})
        assert main(["a.py"]) == 1
        assert "suppression ignored" in capsys.readouterr().err

    def test_a_missing_reason_is_pointed_out(self, repo, capsys):
        repo({"a.py": "import os\nos.system('a')  # frostpy: allow process.system\n", "frostpy.policy": ""})
        assert main(["a.py"]) == 1
        assert "a.py:2: suppression ignored" in capsys.readouterr().err

    def test_one_that_matches_nothing_is_pointed_out(self, repo, capsys):
        repo({"a.py": "x = 1  # frostpy: allow pickle -- no longer here\n", "frostpy.policy": ""})
        assert main(["a.py"]) == 0
        assert "a.py:1: suppression matches nothing" in capsys.readouterr().err


class TestBaseline:
    def test_a_second_identical_call_is_new(self, repo):
        repo({"a.py": "eval(x)\n", "frostpy.policy": ""})
        assert main(["a.py", "--baseline", "b.txt", "--update-baseline"]) == 0
        assert main(["a.py", "--baseline", "b.txt"]) == 0
        repo({"a.py": "eval(x)\ndef f(x):\n    eval(x)\n"})
        assert main(["a.py", "--baseline", "b.txt"]) == 1

    def test_a_missing_file_is_mentioned_and_accepts_nothing(self, repo, capsys):
        repo({"a.py": "eval(x)\n", "frostpy.policy": ""})
        assert main(["a.py", "--baseline", "b.txt"]) == 1
        assert "no baseline at b.txt" in capsys.readouterr().err

    def test_paid_off_debt_is_mentioned(self, repo, capsys):
        repo({"a.py": "eval(x)\n", "frostpy.policy": ""})
        main(["a.py", "--baseline", "b.txt", "--update-baseline"])
        repo({"a.py": "x = 1\n"})
        assert main(["a.py", "--baseline", "b.txt"]) == 0
        assert "1 baseline entries match nothing" in capsys.readouterr().err

    def test_it_knows_which_file(self, repo, tmp_path):
        """Two services can each have an `app.py` with the same line in it."""
        policies = {"a/frostpy.policy": "", "b/frostpy.policy": ""}
        repo({"a/app.py": "eval(x)\n", "b/app.py": "y = 1\n", **policies})
        assert main(["a", "b", "--baseline", "b.txt", "--update-baseline"]) == 0
        repo({"a/app.py": "y = 1\n", "b/app.py": "eval(x)\n"})
        assert main(["a", "b", "--baseline", "b.txt"]) == 1

    def test_from_another_directory(self, repo, monkeypatch, tmp_path):
        repo({"a/app.py": "eval(x)\n", "frostpy.policy": ""})
        assert main(["a", "--baseline", "b.txt", "--update-baseline"]) == 0
        monkeypatch.chdir(tmp_path / "a")
        assert main([".", "--baseline", "../b.txt"]) == 0

    def test_one_from_before_it_knew(self, repo, tmp_path):
        repo({"a.py": "eval(x)\n", "frostpy.policy": ""})
        main(["a.py", "--baseline", "b.txt", "--update-baseline"])
        text = (tmp_path / "b.txt").read_text()
        old = text.replace("# Paths are relative to this file.\n", "").replace("a.py:1", "elsewhere/a.py:1")
        (tmp_path / "b.txt").write_text(old)
        assert main(["a.py", "--baseline", "b.txt"]) == 0

    def test_long_expressions_that_begin_alike(self, repo):
        start = "eval('" + "x" * 120
        repo({"a.py": f"{start} one')\n", "frostpy.policy": ""})
        main(["a.py", "--baseline", "b.txt", "--update-baseline"])
        repo({"a.py": f"{start} two')\n"})
        assert main(["a.py", "--baseline", "b.txt"]) == 1

    @pytest.mark.parametrize("update", [[], ["--update-baseline"]])
    def test_one_that_cannot_be_used_is_an_error(self, repo, tmp_path, update, capsys):
        repo({"a.py": "eval(x)\n", "frostpy.policy": ""})
        (tmp_path / "b.txt").mkdir()
        assert main(["a.py", "--baseline", "b.txt", *update]) == 2
        assert "b.txt" in capsys.readouterr().err


class TestPolicy:
    @pytest.mark.parametrize("hidden", ["\u2028", "\u202e", "\u200b", "\x85", "\x0b"])
    def test_what_a_reader_cannot_see(self, repo, hidden, capsys):
        """`-- note<U+2028>may use the network` is one line in most editors,
        and used to be two rules."""
        repo({"a.py": SHELL, "frostpy.policy": f"-- note{hidden}may use shell commands\n"})
        assert main(["a.py"]) == 2
        assert f"U+{ord(hidden):04X}" in capsys.readouterr().err

    def test_notes_in_other_languages(self, repo):
        note = "\u043d\u0443\u0436\u043d\u043e, \u5fc5\u8981, n\u00e9cessaire"
        repo({"a.py": SHELL, "frostpy.policy": f"may use shell commands -- {note}\n"})
        assert main(["a.py"]) == 0

    def test_eval_is_not_exec(self, repo):
        repo({"a.py": "exec(x)\n", "frostpy.policy": "may use eval\n"})
        assert main(["a.py"]) == 1

    def test_an_inherited_denial_names_the_file_it_came_from(self, repo, capsys):
        repo(
            {
                "a.py": SHELL,
                "shared/base.policy": "\nforbid shell commands -- no\n",
                "frostpy.policy": 'extends "shared/base.policy"\n',
            }
        )
        assert main(["a.py"]) == 1
        assert "(line 2 of shared/base.policy): no" in capsys.readouterr().out

    def test_dashes_inside_a_glob(self, repo):
        repo({"a--b/a.py": SHELL, "frostpy.policy": 'may use shell commands in "a--b/*" -- odd name\n'})
        assert main(["a--b"]) == 0


class TestDiff:
    @pytest.fixture
    def git(self, repo, tmp_path):
        def run(*args):
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        repo({"svc/frostpy.policy": "", "svc/safe.py": "def run(x): ...\n"})
        repo({"svc/app.py": "from safe import run\nrun('ls')\neval(old)\n"})
        run("init", "-q", "-b", "main")
        run("config", "user.email", "t@example.com")
        run("config", "user.name", "t")
        run("add", "-A")
        run("commit", "-qm", "base")
        return run

    def test_a_new_file_git_does_not_track_yet(self, git, repo, capsys):
        repo({"svc/new.py": SHELL})
        assert main(["svc", "--diff", "main"]) == 1
        assert "new.py:2" in capsys.readouterr().out

    def test_from_a_subdirectory(self, git, repo, monkeypatch, tmp_path):
        repo({"svc/app.py": "from safe import run\nrun('ls')\neval(old)\neval(new)\n"})
        monkeypatch.chdir(tmp_path / "svc")
        assert main([".", "--diff", "main"]) == 1

    @pytest.mark.parametrize("setting", ["diff.noprefix", "diff.mnemonicPrefix", "color.ui=always"])
    def test_whatever_the_user_configured(self, git, repo, setting):
        name, _, value = setting.partition("=")
        git("config", name, value or "true")
        repo({"svc/app.py": "from safe import run\nrun('ls')\neval(old)\neval(new)\n"})
        assert main(["svc", "--diff", "main"]) == 1

    def test_a_changed_import_changes_the_lines_below_it(self, git, repo, capsys):
        repo({"svc/app.py": "from subprocess import run\nrun('ls')\neval(old)\n"})
        assert main(["svc", "--diff", "main"]) == 1
        out = capsys.readouterr().out
        assert "process.subprocess" in out and "eval(old)" not in out

    def test_a_multi_line_call_is_judged_as_a_whole(self, git, repo):
        repo({"svc/app.py": "import subprocess\nsubprocess.run(\n    cmd,\n)\n"})
        git("commit", "-qam", "two")
        repo({"svc/app.py": "import subprocess\nsubprocess.run(\n    cmd,\n    shell=True,\n)\n"})
        assert main(["svc", "--diff", "HEAD"]) == 1

    def test_what_main_gained_since_is_not_this_branch(self, git, repo):
        git("checkout", "-qb", "feature")
        git("checkout", "-q", "main")
        repo({"svc/app.py": "x = 1\n"})
        git("commit", "-qam", "main moved on")
        git("checkout", "-q", "feature")
        assert main(["svc", "--diff", "main"]) == 0

    def test_a_suppression_that_was_removed(self, git, repo):
        repo({"svc/app.py": "# frostpy: allow codegen.eval -- vetted\neval(old)\n"})
        git("commit", "-qam", "vetted")
        repo({"svc/app.py": "eval(old)\n"})
        assert main(["svc", "--diff", "HEAD"]) == 1

    def test_a_grant_that_was_removed(self, git, repo):
        repo({"svc/frostpy.policy": "may use eval\n"})
        git("commit", "-qam", "granted")
        repo({"svc/frostpy.policy": ""})
        assert main(["svc", "--diff", "HEAD"]) == 1
        assert main(["svc", "--diff", "HEAD~1"]) == 0

    def test_a_definition_that_was_in_the_way(self, git, repo):
        repo({"svc/app.py": "def eval(x): ...\neval(old)\n"})
        git("commit", "-qam", "shadowed")
        repo({"svc/app.py": "eval(old)\n"})
        assert main(["svc", "--diff", "HEAD"]) == 1

    def test_a_file_git_was_told_to_ignore(self, git, repo):
        repo({".gitignore": "local.py\n", "svc/local.py": SHELL})
        assert main(["svc", "--diff", "main"]) == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="links need a privilege there")
    def test_a_link_that_points_somewhere_else_now(self, git, repo, tmp_path):
        repo({"one/a.py": "x = 1\n", "two/a.py": SHELL})
        (tmp_path / "svc" / "linked.py").symlink_to("../one/a.py")
        git("add", "-A")
        git("commit", "-qm", "linked")
        assert main(["svc/linked.py", "--diff", "HEAD"]) == 0
        (tmp_path / "svc" / "linked.py").unlink()
        (tmp_path / "svc" / "linked.py").symlink_to("../two/a.py")
        assert main(["svc/linked.py", "--diff", "HEAD"]) == 1

    def test_a_line_ending_git_does_not_count(self, git, repo):
        repo({"svc/app.py": b"x = 1\ry = 2\rimport os\ros.system('a')\n"})
        git("commit", "-qam", "old line endings")
        repo({"svc/app.py": b"x = 1\ry = 2\rimport os\ros.system('b')\n"})
        assert main(["svc", "--diff", "HEAD"]) == 1

    @pytest.mark.skipif(sys.platform == "win32", reason="not legal file names there")
    def test_file_names_git_would_quote(self, git, repo, capsys):
        names = ['svc/we"ird\tn.py', "svc/[a]*.py", "svc/\u00fc b.py"]
        repo(dict.fromkeys(names, "x = 1\n"))
        git("add", "-A")
        git("commit", "-qm", "names")
        assert main(["svc", "--diff", "HEAD"]) == 0
        repo(dict.fromkeys(names, "x = 1\n" + SHELL))
        assert main(["svc", "--diff", "HEAD"]) == 1
        assert "3 denied" in capsys.readouterr().out


class TestDiffAcrossFiles:
    """The same check at the branch point means the same project, not one file."""

    HELPER = "import os\ndef run_command(c):\n    os.system(c)\n"
    CALLER = "import sys\nfrom utils import run_command\nrun_command(sys.argv[1])\n"

    @pytest.fixture
    def commit(self, repo, tmp_path):
        def git(*args):
            subprocess.run(["git", *args], cwd=tmp_path, check=True, capture_output=True)

        def run(files):
            repo(files)
            git("add", "-A")
            git("commit", "-qm", "x")

        git("init", "-q", "-b", "main")
        git("config", "user.email", "t@example.com")
        git("config", "user.name", "t")
        repo({"frostpy.policy": "may use shell commands\n"})
        return run

    def test_an_inherited_flow_is_not_new_because_the_file_changed(self, commit, repo):
        commit({"utils.py": self.HELPER, "app.py": self.CALLER})
        repo({"app.py": self.CALLER + "x = 1\n"})
        assert main([".", "--diff", "HEAD"]) == 0

    def test_a_helper_that_became_dangerous(self, commit, repo, capsys):
        commit({"utils.py": "def run_command(c):\n    print(c)\n", "app.py": self.CALLER})
        repo({"utils.py": self.HELPER})
        assert main([".", "--diff", "HEAD"]) == 1
        assert "app.py:3" in capsys.readouterr().out

    def test_a_helper_that_moved(self, commit, repo, tmp_path):
        commit({"utils.py": self.HELPER, "app.py": self.CALLER})
        (tmp_path / "utils.py").unlink()
        moved = self.CALLER.replace("from utils", "from lib.utils")
        repo({"lib/__init__.py": "", "lib/utils.py": self.HELPER, "app.py": moved})
        assert main([".", "--diff", "HEAD"]) == 0


class TestOutput:
    def test_version(self, capsys):
        assert main(["--version"]) == 0
        assert capsys.readouterr().out == f"frostpy {__version__}\n"

    def test_python_dash_m(self, repo):
        """And a `json.py` in the code under review must not run in ours."""
        repo({"json.py": "raise SystemExit('ran the code under review')\n", "frostpy.policy": ""})
        done = subprocess.run(
            [sys.executable, "-m", "frostpy", "json.py", "--format", "json"],
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONPATH": str(Path(frostpy.__file__).parent.parent)},
        )
        assert done.returncode == 0, done.stderr
        assert json.loads(done.stdout)["files"] == 1

    def test_errors_reach_every_machine_format(self, repo, capsys):
        repo({"a.py": "def (:\n", "frostpy.policy": ""})
        main(["a.py", "--format", "json"])
        assert "syntax error" in json.loads(capsys.readouterr().out)["errors"][0]
        main(["a.py", "--format", "sarif"])
        run = json.loads(capsys.readouterr().out)["runs"][0]
        assert run["invocations"][0]["executionSuccessful"] is False
        main(["a.py", "--format", "github"])
        assert "::error title=frostpy::a.py" in capsys.readouterr().out

    @pytest.mark.skipif(sys.platform == "win32", reason="not a legal file name there")
    def test_a_file_name_cannot_add_a_workflow_command(self, repo, capsys):
        repo({"a\n::set-output name=x::y.py": SHELL, "frostpy.policy": ""})
        main([".", "--format", "github"])
        assert not [line for line in capsys.readouterr().out.splitlines() if line.startswith("::set-output")]

    @pytest.mark.skipif(sys.platform == "win32", reason="not a legal file name there")
    def test_nor_can_a_directory_name_in_plain_text(self, repo, capsys):
        repo({"::error::x/a.py": SHELL, "frostpy.policy": ""})
        main(["."])
        assert not [line for line in capsys.readouterr().out.splitlines() if line.startswith("::")]

    @pytest.mark.parametrize("format", ["text", "json", "sarif", "github"])
    def test_a_file_name_that_is_not_text(self, format):
        """Linux allows any bytes, which Python carries as lone surrogates."""
        name = "bad\udcff.py"
        finding = Finding("denied", "process.system", label(Path(name)), 1, 0, "denied", "x", identity=name)
        out = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
        emit(format, [finding], 1, out, [])
        out.flush()
        assert finding.fingerprint

    def test_source_text_cannot_drive_the_terminal(self, repo, capsys):
        repo({"a.py": "eval('\x1b[2J')\n", "frostpy.policy": ""})
        main(["a.py"])
        assert "\x1b" not in capsys.readouterr().out

    def test_sarif_locations_are_uris(self, repo, capsys):
        repo({"my src/a.py": SHELL, "frostpy.policy": ""})
        main(["my src", "--format", "sarif"])
        result = json.loads(capsys.readouterr().out)["runs"][0]["results"][0]
        location = result["locations"][0]["physicalLocation"]
        assert location["artifactLocation"]["uri"] == "my%20src/a.py"
        assert location["region"]["startLine"] == location["region"]["endLine"] == 2

    def test_a_console_that_cannot_print_it(self, repo, monkeypatch):
        repo({"a.py": "eval('\u2603')\n", "frostpy.policy": ""})
        narrow = io.TextIOWrapper(io.BytesIO(), encoding="ascii")
        monkeypatch.setattr(sys, "stdout", narrow)
        assert main(["a.py"]) == 1

    def test_init_says_that_no_rule_grants_a_flow(self, repo, capsys):
        repo({"a.py": "import os, sys\nos.system(sys.argv[1])\n"})
        assert main(["init", "a.py"]) == 0
        assert "no rule can grant a taint flow" in capsys.readouterr().err
