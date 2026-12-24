"""What does a name refer to? Every rule here was a hole or a false alarm once.

A gate that only knows the usual spelling is a gate with an instruction manual
for getting past it, and one that matches on names alone reports a function
somebody happened to call `open`. Both halves matter, so they sit together.
"""

import pytest

from frostpy.extract import extract


def caps(source: str) -> list[str]:
    return [u.capability for u in extract("t.py", source)]


def at_import(source: str) -> dict[str, bool]:
    return {u.capability: u.at_import for u in extract("t.py", source)}


FOUND = {
    "an optional import": (
        "try:\n    import yaml\nexcept ImportError:\n    yaml = None\nyaml.load(t)",
        "deserialize.yaml",
    ),
    "a function under another name": (
        "import subprocess\nrun = subprocess.run\nrun(['ls'])",
        "process.subprocess",
    ),
    "a function passed as a value": ("import os\nlist(map(os.system, cmds))", "process.system"),
    "a builtin passed as a value": ("list(map(eval, xs))", "codegen.eval"),
    "a star import": ("from os import *\nsystem('ls')", "process.system"),
    "environ imported by name": ("from os import environ\nx = environ['HOME']", "env.read"),
    "builtins.eval": ("import builtins\nbuiltins.eval('1')", "codegen.eval"),
    "io.open": ("import io\nio.open('f')", "filesystem.open"),
    "os.open": ("import os\nos.open('f', 0)", "filesystem.open"),
    "Path.write_text": ("from pathlib import Path\nPath('f').write_text('x')", "filesystem.write"),
    "a Path in a variable": ("from pathlib import Path\np = Path('f')\np.read_text()", "filesystem.open"),
    "a Path from the slash operator": (
        "from pathlib import Path\n(Path('a') / 'b').unlink()",
        "filesystem.remove",
    ),
    "a Path parameter": ("from pathlib import Path\ndef f(p: Path):\n    p.unlink()", "filesystem.remove"),
    "http.client": ("import http.client\nhttp.client.HTTPSConnection('x')", "network.http"),
    "smtplib": ("import smtplib\nsmtplib.SMTP('x')", "network.protocol"),
    "ftplib": ("import ftplib\nftplib.FTP('x')", "network.protocol"),
    "urllib3": ("import urllib3\nurllib3.PoolManager()", "network.http"),
    "os.execlp": ("import os\nos.execlp('sh', 'sh')", "process.spawn"),
    "os.posix_spawn": ("import os\nos.posix_spawn('/bin/sh', [], {})", "process.spawn"),
    "pty.spawn": ("import pty\npty.spawn('/bin/sh')", "process.spawn"),
    "runpy": ("import runpy\nrunpy.run_path('x.py')", "importing.dynamic"),
    "getattr with a constant": ("import os\ngetattr(os, 'system')('ls')", "process.system"),
    "__import__ with a constant": ("__import__('os').system('ls')", "process.system"),
    "an import below the function": ("def f():\n    os.system('x')\nimport os", "process.system"),
    "a class attribute of the same name": ("class C:\n    open = 1\nopen('f')", "filesystem.open"),
    "a decorator": ("import atexit, os\n@atexit.register\ndef f():\n    os.system('x')", "process.system"),
}


@pytest.mark.parametrize("name", FOUND)
def test_an_ordinary_spelling_is_seen(name):
    source, capability = FOUND[name]
    assert capability in caps(source)


QUIET = {
    "a function called eval": "def eval(x):\n    return x\neval('1')",
    "a function called open": "def open(p):\n    return p\nopen('x')",
    "a class called open": "class open:\n    pass\nopen('x')",
    "a loop variable": "for open in fs:\n    open('x')",
    "a with target": "with a() as open:\n    open('x')",
    "a comprehension variable": "[open(1) for open in fs]",
    "a match capture": "match z:\n    case open:\n        open('x')",
    "an except target": "try:\n    pass\nexcept E as open:\n    open('x')",
    "an import inside another function": "def g():\n    import subprocess as x\ndef f(x):\n    pass\nx.run(1)",
    "a from-import inside another function": "def g():\n    from os import system\nsystem('x')",
    "a local assigned later": "import os\ndef f():\n    os = T()\n    os.system('x')",
    "an annotation": "import subprocess\ndef f(p: subprocess.Popen) -> None: ...",
    "an except clause": "import subprocess\ntry:\n    g()\nexcept subprocess.CalledProcessError:\n    pass",
    "a comparison": "if hook is open:\n    pass",
    "a docstring lookup": "open.__doc__",
    "a method of the same name": "self.open('x')\nself.request.get('k')",
}


@pytest.mark.parametrize("name", QUIET)
def test_a_coincidence_is_not(name):
    assert caps(QUIET[name]) == []


class TestOneUseIsOneFinding:
    def test_environ_get(self):
        assert caps("import os\nx = os.environ.get('A')") == ["env.read"]

    def test_a_write_is_not_a_read(self):
        assert caps("import os\nos.environ['A'] = '1'") == ["env.write"]

    def test_a_library_is_loaded_once_however_often_it_is_mentioned(self):
        source = "from ctypes import windll\nk = windll.kernel32\na = k.GetStdHandle\nb = k.ReadConsoleW\n"
        assert caps(source) == ["native.ctypes"]

    def test_shell_true_is_a_shell_command_too(self):
        found = caps("import subprocess\nsubprocess.run('ls', shell=True)")
        assert sorted(found) == ["process.subprocess", "process.system"]

    def test_a_safe_yaml_loader_is_not_a_use(self):
        assert caps("import yaml\nyaml.load(t, Loader=yaml.SafeLoader)") == []
        assert caps("import yaml\nyaml.load(t, Loader=yaml.Loader)") == ["deserialize.yaml"]


class TestImportTimeIsTransitive:
    """Hiding a payload one call deep is the first thing anybody would try."""

    def test_a_function_called_at_module_level(self):
        assert at_import("import os\ndef go():\n    os.system('x')\ngo()") == {"process.system": True}

    def test_two_calls_deep(self):
        source = "import os\ndef a():\n    os.system('x')\ndef b():\n    a()\nb()"
        assert at_import(source) == {"process.system": True}

    def test_a_constructor(self):
        source = "import os\nclass C:\n    def __init__(self):\n        os.system('x')\nC()"
        assert at_import(source) == {"process.system": True}

    def test_a_function_nobody_calls(self):
        assert at_import("import os\ndef go():\n    os.system('x')") == {"process.system": False}

    def test_an_overload_does_not_make_its_callees_run_on_import(self):
        """click's editor: the undecorated `edit` was mistaken for module level
        because an `@overload` stub had already claimed the name."""
        source = (
            "import os\nfrom typing import overload\nclass E:\n"
            "    @overload\n    def edit(self, x: int) -> int: ...\n"
            "    def edit(self, x):\n        self.go()\n"
            "    def go(self):\n        os.system('x')\n"
        )
        assert at_import(source) == {"process.system": False}

    def test_a_guard_with_another_condition_is_still_a_guard(self):
        """rich/ansi.py, word for word."""
        source = (
            'import pty, sys\nif sys.platform != "win32" and __name__ == "__main__":\n    pty.spawn("x")\n'
        )
        assert at_import(source) == {"process.spawn": False}

    def test_a_guard_that_may_not_hold_is_not_one(self):
        source = 'import os\nif DEBUG or __name__ == "__main__":\n    os.system("x")\n'
        assert at_import(source) == {"process.system": True}


class TestPython2Branches:
    """six writes its `exec` in a branch that no supported Python takes."""

    @pytest.mark.parametrize(
        "test",
        [
            "sys.version_info[0] == 2",
            "sys.version_info < (3,)",
            "sys.version_info.major < 3",
            "not sys.version_info >= (3, 0)",
            "PY2",
            "six.PY2",
        ],
    )
    def test_never_runs(self, test):
        source = f"import os, six, sys\nPY2 = sys.version_info[0] == 2\nif {test}:\n    os.system('x')\n"
        assert at_import(source) == {"process.system": False}

    def test_the_else_of_a_python_3_test(self):
        source = "import os, sys\nif sys.version_info[0] == 3:\n    pass\nelse:\n    os.system('x')\n"
        assert at_import(source) == {"process.system": False}

    def test_a_stand_in_defined_there_is_not_what_gets_called(self):
        """six: `exec_` is the builtin on Python 3, whatever the other says."""
        source = (
            "import os, sys\nif sys.version_info[0] == 3:\n    run = print\nelse:\n"
            "    def run(c):\n        os.system(c)\nrun('x')\n"
        )
        assert at_import(source) == {"process.system": False}

    @pytest.mark.parametrize(
        "test", ["sys.version_info >= (3, 12)", "sys.version_info[0] == 3", "PY2", "OLD"]
    )
    def test_may_run(self, test):
        """`PY2` here is assigned twice, so it answers nothing."""
        source = (
            "import os, sys\nPY2 = sys.version_info[0] == 2\nPY2 = True\n"
            f"OLD = sys.version_info < (3, 11)\nif {test}:\n    os.system('x')\n"
        )
        assert at_import(source) == {"process.system": True}


class TestScopes:
    def test_global_in_a_nested_function_is_only_about_that_one(self):
        """`inner` rebinds the module's `run`; `outer` has one of its own."""
        source = (
            "import os\n"
            "def outer():\n    run = print\n"
            "    def inner():\n        global run\n        run = os.system\n"
            "    run('x')\n"
        )
        assert [u.line for u in extract("t.py", source)] == [6]

    def test_a_walrus_in_a_comprehension_binds_outside_it(self):
        assert caps("def f(xs):\n    [y for x in xs if (open := x)]\n    open('a')") == []


#: Every one of these was missed: an ordinary way to say an ordinary thing.
SPELLINGS = {
    "a list of paths": (
        "from pathlib import Path\nfiles = list(Path('.').glob('*.tmp'))\nfor f in files:\n    f.unlink()",
        ["filesystem.remove"],
    ),
    "an enumerated one": (
        "from pathlib import Path\nfor i, f in enumerate(Path('.').glob('*')):\n    f.unlink()",
        ["filesystem.remove"],
    ),
    "an optional parameter": (
        "from pathlib import Path\ndef f(p: 'Path | None' = None):\n    p.unlink()",
        ["filesystem.remove"],
    ),
    "an annotated parameter": (
        "from pathlib import Path\nfrom typing import Annotated\n"
        "def f(p: Annotated[Path, 'where']):\n    p.write_text('x')",
        ["filesystem.write"],
    ),
    "a parameter that is a list of them": (
        "from pathlib import Path\ndef f(ps: list[Path]):\n    for p in ps:\n        p.unlink()",
        ["filesystem.remove"],
    ),
    "what a function returns": (
        "from pathlib import Path\ndef root() -> Path:\n    return Path('.')\n(root() / 'x').write_text('y')",
        ["filesystem.write"],
    ),
    "a star import from the library": (
        "from pathlib import *\nPath('x').write_text('y')",
        ["filesystem.write"],
    ),
    "the method of the class": (
        "from pathlib import Path\nPath.unlink(Path('x'))",
        ["filesystem.remove"],
    ),
    "a shell by name": (
        "import subprocess\nsubprocess.run(['bash', '-c', text])",
        ["process.subprocess", "process.system"],
    ),
    "a shell from a constant": (
        "import subprocess\nSHELL = True\nsubprocess.run(text, shell=SHELL)",
        ["process.subprocess", "process.system"],
    ),
    "a shell in a dictionary": (
        "import subprocess\nsubprocess.run(text, **{'shell': True})",
        ["process.subprocess", "process.system"],
    ),
    "a shell in a partial": (
        "import subprocess\nfrom functools import partial\nsh = partial(subprocess.run, shell=True)",
        ["process.subprocess", "process.system"],
    ),
    "a compressed file": ("import gzip\ngzip.open('x', 'wb')", ["filesystem.open"]),
    "an archive": ("import tarfile\ntarfile.open('x').extractall('/')", None),
    "a model file": ("import torch\ntorch.load('m.pt')", ["deserialize.pickle"]),
    "a client imported from where it lives": (
        "from urllib3.poolmanager import PoolManager\nPoolManager()",
        ["network.http"],
    ),
}


@pytest.mark.parametrize("name", SPELLINGS)
def test_an_ordinary_spelling(name):
    source, expected = SPELLINGS[name]
    found = sorted(set(caps(source)))
    if expected is None:
        assert "filesystem.write" in found
    else:
        assert found == expected


#: And these were reported, or could easily be, and are nothing of the kind.
COINCIDENCES = {
    "replace on a string that may be a path": (
        "from pathlib import Path\ndef f(p: str | Path):\n    return str(p).replace('a', 'b')"
    ),
    "two arguments can only be a string's replace": (
        "from pathlib import Path\ndef f(p: str | Path):\n"
        "    if isinstance(p, str):\n        return p.replace('a', 'b')"
    ),
    "a comparison": ("import subprocess\ndef f(func):\n    return func in (subprocess.run, subprocess.call)"),
    "a parameter called open": "def f(*open, **eval):\n    return open(1), eval(2)",
    "a loader built on the safe one": (
        "import yaml\nclass EnvLoader(yaml.SafeLoader):\n    pass\nyaml.load(f, Loader=EnvLoader)"
    ),
    "weights only": "import torch\ntorch.load('m.pt', weights_only=True)",
}


@pytest.mark.parametrize("name", COINCIDENCES)
def test_what_only_looks_like_one(name):
    assert caps(COINCIDENCES[name]) == []


def test_a_shell_that_is_plainly_off():
    for off in ("False", "None", "0"):
        assert caps(f"import subprocess\nsubprocess.run(['ls'], shell={off})") == ["process.subprocess"]


class TestHandedOver:
    """A function given to something that calls it has been called."""

    @pytest.mark.parametrize(
        "start",
        [
            "import threading\nthreading.Thread(target=go).start()",
            "import atexit\natexit.register(go)",
            "import atexit\n@atexit.register\ndef later():\n    go()",
            "import atexit\natexit.register(lambda: go())",
            "from concurrent.futures import ThreadPoolExecutor\nThreadPoolExecutor().submit(go)",
            "class T:\n    def __enter__(self): go()\n    def __exit__(self, *a): ...\nwith T(): pass",
            "class B:\n    def __init_subclass__(cls): go()\nclass C(B): pass",
        ],
    )
    def test_on_import(self, start):
        assert at_import(f"import os\ndef go():\n    os.system('x')\n{start}\n") == {"process.system": True}

    def test_storing_it_is_not_calling_it(self):
        source = "import os\ndef go():\n    os.system('x')\nHANDLERS = {'go': go}\n"
        assert at_import(source) == {"process.system": False}


class TestSize:
    """Input that used to crash the tool or keep it busy for minutes."""

    def test_classes_that_fork_at_every_level(self):
        n = 40
        pairs = "".join(
            f"class A{i}(A{i - 1}, B{i - 1}): pass\nclass B{i}(A{i - 1}, B{i - 1}): pass\n"
            for i in range(1, n)
        )
        source = f"import os\nclass A0: pass\nclass B0: pass\n{pairs}"
        source += f"class Z(A{n - 1}, B{n - 1}):\n    def f(self):\n        self.g()\nos.system('x')\n"
        assert caps(source) == ["process.system"]
