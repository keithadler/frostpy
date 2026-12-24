import textwrap

import pytest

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
        src = "import sys, os\ndef a():\n    c = sys.argv[1]\ndef b():\n    os.system(c)\n"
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


class TestTheShortNameForARequest:
    def test_a_web_handler(self):
        source = "import falcon, os\nclass R:\n    def on_post(self, req, resp):\n        os.system(req.params['c'])\n"
        assert [f.source for f in taint("t.py", source)] == ["request.params"]

    def test_a_package_requirement_is_not_a_web_request(self):
        """setuptools/installer.py: where to download a requirement from."""
        source = (
            "import subprocess\ndef fetch(dist, req):\n"
            "    cmd = ['pip', 'wheel']\n    cmd.append(req.url or str(req))\n"
            "    subprocess.check_call(cmd)\n"
        )
        assert taint("t.py", source) == []


#: Untrusted input that the code checks before using it. A flow cannot be
#: granted by any policy, so a false one here is the worst kind of mistake.
CHECKED = {
    "in a set, or exit": """
        import os, sys
        cmd = sys.argv[1]
        if cmd not in ("start", "stop"):
            sys.exit("usage")
        os.system(f"service app {cmd}")
    """,
    "the subscript itself": """
        import os, sys
        if sys.argv[1] not in ("start", "stop"):
            sys.exit(1)
        os.system("service app " + sys.argv[1])
    """,
    "a call written the same way again": """
        import subprocess
        from flask import request, abort
        def view():
            if request.args.get("mode") not in ("fast", "slow"):
                abort(400)
            subprocess.run(["bench", request.args.get("mode")])
    """,
    "through a walrus": """
        import os, sys
        if (cmd := sys.argv[1]) in ("start", "stop"):
            os.system("service app " + cmd)
    """,
    "asked again until it is right": """
        import os
        while (choice := input("> ")) not in ("start", "stop"):
            print("start or stop")
        os.system("service app " + choice)
    """,
    "a loop that breaks on a good answer": """
        import os
        while True:
            choice = input("> ")
            if choice in ("start", "stop"):
                break
        os.system("service app " + choice)
    """,
    "asserted": """
        import os, sys
        cmd = sys.argv[1]
        assert cmd in ("start", "stop")
        os.system(cmd)
    """,
    "matched against constants": """
        import os, sys
        cmd = sys.argv[1]
        match cmd:
            case "start" | "stop":
                os.system(f"service app {cmd}")
            case _:
                sys.exit("usage")
    """,
    "a number, or an error": """
        import os, sys
        pid = sys.argv[1]
        try:
            int(pid)
        except ValueError:
            sys.exit("not a number")
        os.system("kill " + pid)
    """,
    "every item": """
        import subprocess, sys
        tasks = sys.argv[1:]
        if not all(t in {"lint", "test"} for t in tasks):
            sys.exit("unknown task")
        subprocess.run(["make", *tasks])
    """,
    "every item, in a loop": """
        import subprocess, sys
        tasks = sys.argv[1:]
        for t in tasks:
            if t not in ("lint", "test"):
                sys.exit("unknown task")
        subprocess.run(["make", *tasks])
    """,
    "by what is left over": """
        import subprocess, sys
        ALLOWED = {"lint", "test"}
        tasks = sys.argv[1:]
        if set(tasks) - ALLOWED:
            sys.exit("unknown task")
        subprocess.run(["make", *tasks])
    """,
    "a compiled pattern": """
        import os, re, sys
        SAFE = re.compile(r"[a-z]+")
        cmd = sys.argv[1]
        if not SAFE.fullmatch(cmd):
            sys.exit(1)
        os.system(cmd)
    """,
    "a one-line helper that says yes or no": """
        import subprocess
        from flask import request, abort
        def is_valid(h): return h in ("a", "b")
        def view():
            host = request.args["host"]
            if not is_valid(host):
                abort(400)
            subprocess.run(f"ping {host}", shell=True)
    """,
    "a usage function that never returns": """
        import os, sys
        def usage():
            print("usage: ctl start|stop")
            sys.exit(2)
        cmd = sys.argv[1]
        if cmd not in ("start", "stop"):
            usage()
        os.system("service app " + cmd)
    """,
    "converted on the way in": """
        import subprocess
        from flask import request
        def view():
            subprocess.run(["head", "-n", str(request.args.get("n", type=int))])
    """,
}

#: The same shapes with the check missing, or not checking anything.
UNCHECKED = {
    "the check does not stop anything": """
        import os, sys
        cmd = sys.argv[1]
        if cmd not in ("start", "stop"):
            print("odd")
        os.system(cmd)
    """,
    "the other argument was checked": """
        import os, sys
        if sys.argv[1] not in ("start", "stop"):
            sys.exit(1)
        os.system(sys.argv[2])
    """,
    "asked again after the check": """
        import os
        cmd = input("> ")
        if cmd not in ("start", "stop"):
            raise SystemExit
        cmd = input("really? ")
        os.system(cmd)
    """,
    "a pattern that only has to match somewhere": """
        import os, re, sys
        SAFE = re.compile(r"[a-z]+")
        cmd = sys.argv[1]
        if not SAFE.search(cmd):
            sys.exit(1)
        os.system(cmd)
    """,
    "a helper that comes back": """
        import os, sys
        def usage():
            print("usage: ctl start|stop")
        cmd = sys.argv[1]
        if cmd not in ("start", "stop"):
            usage()
        os.system(cmd)
    """,
    "one item is enough": """
        import subprocess, sys
        tasks = sys.argv[1:]
        if not any(t in {"lint", "test"} for t in tasks):
            sys.exit("unknown task")
        subprocess.run(tasks)
    """,
    "membership in something else that is untrusted": """
        import os, sys
        if sys.argv[1] not in sys.argv[2:]:
            sys.exit(1)
        os.system(sys.argv[1])
    """,
    "a case that catches everything": """
        import os, sys
        match sys.argv[1]:
            case "start":
                pass
            case other:
                os.system(other)
    """,
}


class TestChecks:
    @pytest.mark.parametrize("name", CHECKED)
    def test_a_value_that_was_checked(self, name):
        assert flows(textwrap.dedent(CHECKED[name])) == []

    @pytest.mark.parametrize("name", UNCHECKED)
    def test_a_check_that_proves_nothing(self, name):
        assert len(flows(textwrap.dedent(UNCHECKED[name]))) == 1


#: Things that share a name or a shape with a source or a sink.
UNRELATED = {
    "the last value of `and`": """
        import os
        os.system("make " + (os.environ.get("CI") and "ci" or "local"))
    """,
    "another key of the same dictionary": """
        import subprocess
        from flask import request
        def view():
            job = {"tool": "ping", "note": request.args["note"]}
            subprocess.run([job["tool"], "-c1", "localhost"])
    """,
    "a pipe between two processes": """
        import subprocess
        def worker(conn):
            subprocess.run(conn.recv())
    """,
    "a request that is no web request": """
        import subprocess
        from builder import BuildRequest
        def build(request: BuildRequest):
            subprocess.run(request.args)
    """,
    "a schema is not a cursor": """
        import graphene
        from flask import request
        schema = graphene.Schema(query=Query)
        def view():
            return schema.execute(request.json["query"]).data
    """,
    "a file whose name contains .env": """
        import requests
        requests.post("https://example.com/soap", data=open("soap.envelope.xml").read())
    """,
    "the status of a response": """
        import requests, subprocess
        r = requests.get("https://example.com/v")
        subprocess.run(["echo", str(r.status_code)])
    """,
    "the other parameter of a classmethod": """
        import os, sys
        class Shell:
            @classmethod
            def run(cls, cmd, label):
                os.system(cmd)
        Shell.run("make", sys.argv[1])
    """,
    "placeholders, one for each value": """
        from flask import request
        def view(cur):
            ids = request.args.getlist("id")
            cur.execute("SELECT * FROM t WHERE id IN (%s)" % ",".join(["?"] * len(ids)), ids)
    """,
}


@pytest.mark.parametrize("name", UNRELATED)
def test_a_resemblance_is_not_a_flow(name):
    assert flows(textwrap.dedent(UNRELATED[name])) == []


def test_the_parameter_of_a_classmethod_that_does_matter():
    source = """
        import os, sys
        class Shell:
            @classmethod
            def run(cls, cmd):
                os.system(cmd)
        Shell.run(sys.argv[1])
    """
    assert flows(textwrap.dedent(source)) == ["sys.argv->os.system (via Shell.run())"]


class TestRouteParameters:
    """`/ping/<host>` is typed into an address bar, like `request.args`."""

    def test_flask(self):
        source = "import os\n@app.route('/ping/<host>')\ndef ping(host):\n    os.system(host)\n"
        assert flows(source) == ["request parameter 'host'->os.system"]

    def test_fastapi_path_and_query(self):
        head = "import os\nfrom fastapi import FastAPI\napp = FastAPI()\n"
        assert flows(head + "@app.get('/a/{host}')\ndef a(host: str): os.system(host)\n")
        assert flows(head + "@app.get('/a')\ndef a(q: str = 'x'): os.system(q)\n")

    @pytest.mark.parametrize(
        "handler",
        [
            "@app.get('/a/{n}')\ndef a(n: int): os.system(f'x {n}')\n",
            "@app.get('/a/<int:n>')\ndef a(n): os.system(f'x {n}')\n",
            "@app.get('/a')\ndef a(q: str = Depends(current_user)): os.system(q)\n",
            "@cache.get('k')\ndef a(k): os.system(k)\n",
            "def a(host: str): os.system(host)\n",
            "@app.get('/a/{n}')\ndef a(n: str):\n    if n not in ('a', 'b'): raise ValueError\n    os.system(n)\n",
        ],
    )
    def test_not_these(self, handler):
        head = "import os\nfrom fastapi import Depends, FastAPI\napp = FastAPI()\n"
        assert flows(head + handler) == []
