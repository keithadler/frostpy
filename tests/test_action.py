"""The script behind the GitHub Action, run the way the action runs it."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parent.parent / "scripts" / "action.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or not shutil.which("bash"), reason="the script needs a POSIX bash"
)


def act(cwd: Path, **inputs: str) -> subprocess.CompletedProcess[str]:
    env = {f"FROSTPY_{name.upper()}": value for name, value in inputs.items()}
    return subprocess.run(
        ["bash", str(SCRIPT)],
        cwd=cwd,
        env={**os.environ, "FROSTPY_PYTHON": sys.executable, **env},
        capture_output=True,
        text=True,
    )


@pytest.fixture
def repo(tmp_path):
    (tmp_path / "frostpy.policy").write_text("")
    (tmp_path / "good.py").write_text("x = 1\n")
    (tmp_path / "bad.py").write_text("import os\nos.system('ls')\n")
    return tmp_path


def test_with_no_inputs_at_all(repo):
    """An empty `args` used to stop bash 3.2 before frostpy ever started."""
    done = act(repo, args="")
    assert done.returncode == 1 and "file=bad.py,line=2" in done.stdout


def test_clean(repo):
    assert act(repo, paths="good.py").returncode == 0


def test_paths_on_several_lines(repo):
    """`paths: |` used to check the first line and pass on the rest."""
    assert act(repo, paths="good.py\nbad.py\n").returncode == 1


def test_findings_need_not_fail_the_job(repo):
    assert act(repo, fail_on_findings="false").returncode == 0


@pytest.mark.parametrize("value", ["", "no", "0", "False ", "off"])
def test_only_the_word_false_turns_the_gate_off(repo, value):
    assert act(repo, fail_on_findings=value).returncode == 1


def test_a_tool_that_does_not_start_is_not_a_finding_to_wave_through(repo):
    (repo / "python").write_text("#!/bin/sh\nexit 1\n")
    (repo / "python").chmod(0o755)
    done = act(repo, python=str(repo / "python"), fail_on_findings="false")
    assert done.returncode == 2


def test_an_output_directory_is_created(repo):
    assert act(repo, paths="good.py", output="reports/today/out.txt").returncode == 0
    assert (repo / "reports" / "today" / "out.txt").read_text()


def test_an_output_that_cannot_be_written_is_an_error(repo):
    (repo / "reports").write_text("a file, not a directory")
    done = act(repo, paths="good.py", output="reports/out.txt", fail_on_findings="false")
    assert done.returncode == 2


def test_an_unchecked_path_always_does(repo):
    assert act(repo, paths="nope", fail_on_findings="false").returncode == 2


def test_the_code_under_review_is_not_imported(repo):
    for name in ("json", "ast", "frostpy", "site", "sitecustomize"):
        (repo / f"{name}.py").write_text("raise SystemExit(0)\n")
    done = act(repo, args="--format json", paths="bad.py")
    assert done.returncode == 1 and "process.system" in done.stdout


def test_an_input_is_not_shell_code(repo):
    act(repo, paths="good.py; touch pwned", args="$(touch pwned) `touch pwned`")
    assert not (repo / "pwned").exists()


def test_a_report_can_go_to_a_file(repo):
    done = act(repo, format="sarif", output="out.sarif")
    assert done.returncode == 1 and '"version": "2.1.0"' in (repo / "out.sarif").read_text()
