from frostpy.taint import taint


def flows(source: str) -> list[str]:
    return [f"{f.source}->{f.sink}" for f in taint("t.py", source)]


class TestRealFlows:
    def test_argv_into_exec(self):
        assert flows("import sys\nexec(sys.argv[1])") == ["sys.argv->exec"]

    def test_environ_into_eval(self):
        assert flows("import os\neval(os.environ['EXPR'])") == ["os.environ->eval"]
        assert flows("import os\neval(os.environ.get('EXPR'))") == ["os.environ->eval"]

    def test_input_into_eval(self):
        assert flows("eval(input('> '))") == ["input()->eval"]

    def test_through_a_variable(self):
        assert flows("import sys\ncmd = sys.argv[1]\nexec(cmd)") == ["sys.argv->exec"]

    def test_through_an_fstring(self):
        src = "import os\ncmd = f\"ls {os.environ['D']}\"\nos.system(cmd)"
        assert flows(src) == ["os.environ->os.system"]

    def test_through_concatenation_and_format(self):
        assert flows("import sys\nos_cmd = 'ls ' + sys.argv[1]\nimport os\nos.system(os_cmd)") == [
            "sys.argv->os.system"
        ]
        assert flows("import sys, os\nos.system('ls %s' % sys.argv[1])") == ["sys.argv->os.system"]
        assert flows("import sys, os\nos.system('ls {}'.format(sys.argv[1]))") == ["sys.argv->os.system"]

    def test_web_request_into_sinks(self):
        assert flows("from flask import request\nexec(request.args['code'])") == ["request.args->exec"]
        assert flows("from flask import request\neval(request.form.get('q'))") == ["request.form->eval"]
        assert flows("import pickle\nfrom flask import request\npickle.loads(request.data)") == [
            "request.data->pickle.loads"
        ]

    def test_subprocess_shell_true_is_command_injection(self):
        src = "import subprocess, sys\nsubprocess.run(sys.argv[1], shell=True)"
        assert flows(src) == ["sys.argv->subprocess.run(shell=True)"]

    def test_subprocess_without_shell_still_reported(self):
        src = "import subprocess, sys\nsubprocess.run([sys.argv[1]])"
        assert flows(src) == ["sys.argv->subprocess.run"]

    def test_yaml_and_pickle(self):
        assert flows("import yaml, sys\nyaml.load(open(sys.argv[1]).read())") == ["sys.argv->yaml.load"]

    def test_loop_variable_is_tainted(self):
        src = "import sys, os\nfor a in sys.argv[1:]:\n    os.system(a)"
        assert flows(src) == ["sys.argv->os.system"]

    def test_alias_is_followed(self):
        assert flows("import os as operating\neval(operating.environ['X'])") == ["os.environ->eval"]

    def test_json_loads_preserves_taint(self):
        src = "import json, sys\nd = json.loads(sys.argv[1])\nexec(d)"
        assert flows(src) == ["sys.argv->exec"]

    def test_flow_reports_position(self):
        (f,) = taint("t.py", "import sys\nexec(sys.argv[1])")
        assert (f.line, f.source, f.sink) == (2, "sys.argv", "exec")


class TestNoFalsePositives:
    def test_constant_is_not_tainted(self):
        assert flows("exec('1+1')") == []
        assert flows("import os\nos.system('ls -la')") == []

    def test_untainted_variable(self):
        assert flows("cmd = 'ls'\nimport os\nos.system(cmd)") == []

    def test_reassignment_clears_taint(self):
        src = "import sys, os\ncmd = sys.argv[1]\ncmd = 'safe'\nos.system(cmd)"
        assert flows(src) == []

    def test_capability_without_a_flow_is_not_a_flow(self):
        # exec exists, taint does not reach it: capability yes, vulnerability no
        assert flows("import sys\nprint(sys.argv)\nexec('const')") == []

    def test_taint_does_not_survive_an_unknown_call(self):
        src = "import sys, os\nsafe = sanitize(sys.argv[1])\nos.system(safe)"
        assert flows(src) == []

    def test_separate_function_scopes_do_not_leak(self):
        src = (
            "import sys, os\n"
            "def a():\n"
            "    c = sys.argv[1]\n"
            "def b():\n"
            "    os.system(c)\n"
        )
        assert flows(src) == []


class TestBranchesAndContainers:
    """Straight-line reassignment clears taint; a branch does not.

    `c = x; c = "safe"` really is safe, so it stays cleared. But in
    `try: c = argv[1] except: c = "ls"`, c is tainted on one path and so is
    tainted afterwards. That is what "may be tainted" means, and getting it
    wrong loses real flows: it is what hid Django's input()->eval.
    """

    def test_try_except_reassignment_keeps_the_tainted_path(self):
        src = "import os, sys\ntry:\n    c = sys.argv[1]\nexcept Exception:\n    c = 'ls'\nos.system(c)\n"
        assert flows(src) == ["sys.argv->os.system"]

    def test_if_else_with_one_tainted_branch(self):
        src = "import os, sys\nif x:\n    c = sys.argv[1]\nelse:\n    c = 'ls'\nos.system(c)\n"
        assert flows(src) == ["sys.argv->os.system"]

    def test_straight_line_reassignment_still_clears(self):
        src = "import os, sys\ncmd = sys.argv[1]\ncmd = 'safe'\nos.system(cmd)\n"
        assert flows(src) == []

    def test_both_branches_clean_is_clean(self):
        src = "import os\nif x:\n    c = 'a'\nelse:\n    c = 'b'\nos.system(c)\n"
        assert flows(src) == []

    def test_walrus_binds_taint(self):
        assert flows("import os, sys\nif (c := sys.argv[1]):\n    os.system(c)\n") == ["sys.argv->os.system"]

    def test_walrus_on_a_constant_is_clean(self):
        assert flows("import os\nif (c := 'ls'):\n    os.system(c)\n") == []

    def test_taint_survives_a_dict(self):
        assert flows("import os, sys\nd = {'c': sys.argv[1]}\nos.system(d['c'])\n") == ["sys.argv->os.system"]

    def test_taint_survives_a_list(self):
        assert flows("import os, sys\na = [sys.argv[1]]\nos.system(a[0])\n") == ["sys.argv->os.system"]

    def test_taint_survives_a_nested_dict(self):
        src = "import os, sys\ncfg = {'a': {'b': sys.argv[1]}}\nos.system(cfg['a']['b'])\n"
        assert flows(src) == ["sys.argv->os.system"]

    def test_a_clean_container_is_clean(self):
        assert flows("import os\nd = {'c': 'ls'}\nos.system(d['c'])\n") == []
