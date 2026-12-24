"""Whole-project analysis: following a helper into the file that defines it.

Per-file taint stops at the import, and real projects put `run_command` in
`utils.py`. Resolution is deliberately literal: anything that cannot be tied to
a file in the project is left alone, so a third-party `run` is never mistaken
for a local one.
"""

from pathlib import Path

from frostpy.cli import main
from frostpy.project import Project, analyze, module_name, resolve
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

    def test_dots_in_a_file_name_are_not_a_package(self, tmp_path):
        assert module_name(tmp_path, tmp_path / "a.b.py") != module_name(tmp_path, tmp_path / "a" / "b.py")


class TestWhereAProjectStarts:
    def test_inside_a_package(self, tmp_path, monkeypatch, capsys):
        """`frostpy src` with one package in it, whose files import it by name."""
        views = "import sys\nfrom pkg.utils import run_command\nrun_command(sys.argv[1])\n"
        build(tmp_path, {"src/pkg/__init__.py": "", "src/pkg/utils.py": UTILS, "src/pkg/views.py": views})
        monkeypatch.chdir(tmp_path)
        assert main(["audit", "src"]) == 0
        assert "via run_command()" in capsys.readouterr().out

    def test_a_package_beside_a_module_of_the_same_name(self, tmp_path):
        """Python finds the package, and neither may go missing."""
        files = build(
            tmp_path,
            {
                "core/__init__.py": "import os\ndef run(c):\n    os.system(c)\n",
                "core.py": "def run(c): ...\neval(x)\n",
                "app.py": "import sys\nfrom core import run\nrun(sys.argv[1])\n",
            },
        )
        results = Project(tmp_path, files).run()
        assert len(results) == 3 and any(r.uses for r in results if r.path.name == "core.py")
        assert [f.sink for r in results for f in r.flows] == ["os.system (via run())"]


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


class TestReExports:
    """`compat.py` exists to rename things, and must not launder them."""

    def uses(self, tmp_path, files):
        paths = build(tmp_path, files)
        results = Project(tmp_path, paths, lambda p: p.relative_to(tmp_path).as_posix()).run()
        return {(r.file, u.line, u.capability) for r in results for u in r.uses}

    def test_a_function_imported_through_another_file(self, tmp_path):
        found = self.uses(
            tmp_path,
            {
                "pkg/__init__.py": "",
                "pkg/compat.py": "from subprocess import run as launch\n",
                "pkg/app.py": "from .compat import launch\nlaunch(['ls'])\n",
            },
        )
        assert ("pkg/app.py", 2, "process.subprocess") in found

    def test_through_a_package_and_a_star(self, tmp_path):
        found = self.uses(
            tmp_path,
            {
                "pkg/__init__.py": "from .compat import *\n",
                "pkg/compat.py": "from os import system\n",
                "app.py": "import pkg\npkg.system('ls')\n",
            },
        )
        assert ("app.py", 2, "process.system") in found

    def test_a_local_file_named_like_a_third_party_module_hides_nothing(self, tmp_path):
        """An empty `yaml.py` would otherwise switch off every yaml finding."""
        found = self.uses(tmp_path, {"yaml.py": "", "app.py": "import yaml\nyaml.load(x)\n"})
        assert ("app.py", 2, "deserialize.yaml") in found

    def test_a_package_that_exports_its_own_submodule_name(self, tmp_path):
        """uvicorn: `from uvicorn.main import main` inside `uvicorn`. The name
        and the module are spelled the same, and following it used to go on
        as main.main.main until the machine gave up."""
        found = self.uses(
            tmp_path,
            {
                "pkg/__init__.py": "from pkg.main import main\n",
                "pkg/main.py": "import os\ndef main():\n    os.system('ls')\n",
                "pkg/a.py": "import pkg\npkg.main.main.main()\n",
            },
        )
        assert found == {("pkg/main.py", 3, "process.system")}

    def test_two_modules_defined_in_terms_of_each_other(self, tmp_path):
        files = {"a.py": "import b\nX = b.Y.next\n", "b.py": "import a\nY = a.X.next\n"}
        assert self.uses(tmp_path, files) == set()


class TestSecondLook:
    """A file is finished before the next is read, and revisited only if it
    calls something in another file that turned out to matter."""

    def test_the_helper_may_come_later_in_the_tree(self, tmp_path):
        files = build(
            tmp_path,
            {
                "a.py": "import sys\nfrom z import run\nrun(sys.argv[1])\n",
                "z.py": "import os\ndef run(c):\n    os.system(c)\n",
            },
        )
        (flow,) = analyze(tmp_path, files)
        assert (Path(flow.file).name, flow.sink) == ("a.py", "os.system (via run())")

    def test_a_helper_that_returns_input(self, tmp_path):
        files = build(
            tmp_path,
            {
                "a.py": "import os\nfrom z import ask\nos.system(ask())\n",
                "z.py": "def ask():\n    return input()\n",
            },
        )
        assert [f.source for f in analyze(tmp_path, files)] == ["input()"]

    def test_an_overload_stub_does_not_hide_the_body(self, tmp_path):
        source = (
            "import os, sys\nfrom typing import overload\n"
            "@overload\ndef run(c: str) -> None: ...\n"
            "def run(c):\n    os.system(c)\n"
            "run(sys.argv[1])\n"
        )
        assert [f.sink for f in analyze(tmp_path, build(tmp_path, {"a.py": source}))] == [
            "os.system (via run())"
        ]

    def test_the_only_file_with_an_error_is_the_broken_one(self, tmp_path):
        paths = build(tmp_path, {"good.py": "from bad import x\neval(x)\n", "bad.py": "def (:\n"})
        bad, good = Project(tmp_path, paths).run()
        assert bad.error and not good.error and len(good.uses) == 1
