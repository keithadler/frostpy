from frostpy.capabilities import FAMILIES, MEMBER_CODES
from frostpy.extract import extract


def caps(source: str) -> list[str]:
    return [u.capability for u in extract("t.py", source)]


class TestPositives:
    def test_builtins(self):
        assert caps("eval(payload)") == ["codegen.eval"]
        assert caps("exec(payload)") == ["codegen.exec"]
        assert caps("compile(src, 'f', 'exec')") == ["codegen.compile"]
        assert caps("open('f')") == ["filesystem.open"]

    def test_dotted_module_calls(self):
        assert caps("import subprocess\nsubprocess.run(['ls'])") == ["process.subprocess"]
        assert caps("import os\nos.system('ls')") == ["process.system"]
        assert caps("import pickle\npickle.loads(blob)") == ["deserialize.pickle"]
        assert caps("import socket\nsocket.socket()") == ["network.socket"]
        assert caps("import requests\nrequests.get(url)") == ["network.http"]
        assert caps("import ctypes\nctypes.CDLL('libc')") == ["native.ctypes"]

    def test_alias_is_followed(self):
        assert caps("import subprocess as sp\nsp.run(['ls'])") == ["process.subprocess"]
        assert caps("import pickle as p\np.load(f)") == ["deserialize.pickle"]

    def test_from_import(self):
        assert caps("from os import system\nsystem('ls')") == ["process.system"]
        assert caps("from subprocess import run\nrun(['ls'])") == ["process.subprocess"]

    def test_submodule(self):
        assert caps("from urllib import request\nrequest.urlopen(u)") == ["network.urlopen"]
        assert caps("import urllib.request\nurllib.request.urlopen(u)") == ["network.urlopen"]

    def test_environment(self):
        assert caps("import os\nos.getenv('HOME')") == ["env.read"]
        assert caps("import os\nos.putenv('A', '1')") == ["env.write"]
        assert "env.read" in caps("import os\nx = os.environ['HOME']")

    def test_yaml_and_marshal(self):
        assert caps("import yaml\nyaml.load(text)") == ["deserialize.yaml"]
        assert caps("import marshal\nmarshal.loads(b)") == ["deserialize.marshal"]

    def test_position_and_expression(self):
        (use,) = extract("t.py", "import os\nos.system('ls')")
        assert (use.line, use.column) == (2, 0)
        assert use.expression == "os.system('ls')"
        assert use.file == "t.py"


class TestNoFalsePositives:
    """A finding must be a fact. These all look like capabilities and are not."""

    def test_shadowed_builtin_is_not_the_builtin(self):
        assert caps("def f(eval):\n    return eval(1)") == []
        assert caps("eval = lambda s: s\neval('x')") == []

    def test_unimported_module_name_is_not_a_module(self):
        # `os` here is a local object that happens to be called os.
        assert caps("os = Thing()\nos.system('ls')") == []
        assert caps("class T:\n    def run(self): pass\nsubprocess = T()\nsubprocess.run()") == []

    def test_method_with_a_familiar_name_is_not_the_module(self):
        assert caps("self.request.get('k')") == []
        assert caps("config.load(path)") == []
        assert caps("db.open()") == []

    def test_attribute_that_is_not_a_capability(self):
        assert caps("import os\nos.path.join(a, b)") == []
        assert caps("import subprocess\nsubprocess.PIPE") == []

    def test_relative_import_is_not_stdlib(self):
        assert caps("from .os import system\nsystem('x')") == []


class TestTaxonomy:
    def test_every_emitted_code_is_declared(self):
        from frostpy.extract import BUILTINS, ENVIRON_ATTR, MODULE_ATTRS

        emitted = {c for table in MODULE_ATTRS.values() for c in table.values()}
        emitted |= set(BUILTINS.values()) | set(ENVIRON_ATTR.values())
        assert emitted <= set(MEMBER_CODES), emitted - set(MEMBER_CODES)

    def test_every_member_has_a_family(self):
        for code in MEMBER_CODES:
            assert code.split(".")[0] in FAMILIES
