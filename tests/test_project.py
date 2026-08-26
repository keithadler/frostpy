"""Whole-project analysis: following a helper into the file that defines it.

Per-file taint stops at the import, and real projects put `run_command` in
`utils.py`. Resolution is deliberately literal: anything that cannot be tied to
a file in the project is left alone, so a third-party `run` is never mistaken
for a local one.
"""

from pathlib import Path

from frostpy.cli import main
from frostpy.project import analyze, module_name, resolve
from frostpy.taint import taint


def build(root: Path, files: dict[str, str]) -> list[Path]:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return sorted(root.rglob("*.py"))


UTILS = "import os\ndef run_command(cmd):\n    os.system(cmd)\ndef shout(s):\n    return s.upper()\ndef ask():\n    return input()\n"


class TestModuleNaming:
    def test_plain_module(self, tmp_path):
        assert module_name(tmp_path, tmp_path / "pkg" / "utils.py") == "pkg.utils"

    def test_package_init(self, tmp_path):
        assert module_name(tmp_path, tmp_path / "pkg" / "__init__.py") == "pkg"

    def test_top_level(self, tmp_path):
        assert module_name(tmp_path, tmp_path / "app.py") == "app"


class TestResolve:
    AVAILABLE = {"pkg", "pkg.utils", "pkg.views", "pkg.sub.deep", "app"}

    def test_relative_sibling(self):
        assert resolve("pkg.views", 1, "utils", self.AVAILABLE) == "pkg.utils"

    def test_relative_parent(self):
        assert resolve("pkg.sub.deep", 2, "utils", self.AVAILABLE) == "pkg.utils"

    def test_absolute_inside_the_project(self):
        assert resolve("pkg.views", 0, "pkg.utils", self.AVAILABLE) == "pkg.utils"

    def test_third_party_is_left_alone(self):
        """The important one: `from requests import get` is not our `get`."""
        assert resolve("pkg.views", 0, "requests", self.AVAILABLE) is None

    def test_unknown_relative_is_left_alone(self):
        assert resolve("pkg.views", 1, "nope", self.AVAILABLE) is None


class TestCrossFileFlows:
    def test_relative_import_of_a_sinking_helper(self, tmp_path):
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        flows = analyze(tmp_path, files)
        assert [f"{f.source}->{f.sink}" for f in flows] == ["sys.argv->os.system (via run_command())"]

    def test_per_file_analysis_misses_it(self, tmp_path):
        """The gap this closes, stated as a test."""
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        per_file = [f for path in files for f in taint(str(path), path.read_text())]
        assert per_file == []

    def test_absolute_import_inside_the_project(self, tmp_path):
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/other.py": "from pkg.utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        assert len(analyze(tmp_path, files)) == 1

    def test_imported_helper_returning_untrusted_input(self, tmp_path):
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import ask\nimport os\ndef go():\n    os.system(ask())\n",
            },
        )
        assert [f"{f.source}->{f.sink}" for f in analyze(tmp_path, files)] == ["input()->os.system"]

    def test_a_helper_that_does_not_sink(self, tmp_path):
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import shout\nimport sys\ndef go():\n    print(shout(sys.argv[1]))\n",
            },
        )
        assert analyze(tmp_path, files) == []

    def test_a_third_party_name_is_not_a_local_helper(self, tmp_path):
        """A same-named function in a package we do not own must not be used."""
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/views.py": "from vendor.utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        assert analyze(tmp_path, files) == []

    def test_constant_argument_is_clean(self, tmp_path):
        files = build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import run_command\ndef go():\n    run_command('ls')\n",
            },
        )
        assert analyze(tmp_path, files) == []


class TestThroughTheCli:
    def test_audit_reports_a_cross_file_flow(self, tmp_path, capsys):
        build(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        assert main(["audit", str(tmp_path)]) == 0
        assert "via run_command()" in capsys.readouterr().out

    def test_check_fails_on_a_cross_file_flow(self, tmp_path):
        build(
            tmp_path,
            {
                "frostpy.policy": 'policy "p"\nmay use shell commands\n',
                "pkg/__init__.py": "",
                "pkg/utils.py": UTILS,
                "pkg/views.py": "from .utils import run_command\nimport sys\ndef go():\n    run_command(sys.argv[1])\n",
            },
        )
        # the capability is granted, so only the taint flow can fail it
        assert main([str(tmp_path)]) == 1
