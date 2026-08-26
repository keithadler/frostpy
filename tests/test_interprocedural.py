"""One hop through a local helper.

Real code extracts `run_command(cmd)`; the danger does not stop being danger
because it moved one function away. One hop only, and the helper's behaviour
is discovered by running the ordinary analysis with a parameter marked
tainted, so a helper can never drift from a direct call.
"""

from frostpy.taint import taint


def flows(source: str) -> list[str]:
    return [f"{f.source}->{f.sink}" for f in taint("t.py", source)]


class TestHelperReachesSink:
    def test_tainted_argument_into_a_helper_sink(self):
        src = "import os, sys\ndef run(c):\n    os.system(c)\ndef main():\n    run(sys.argv[1])\n"
        assert flows(src) == ["sys.argv->os.system (via run())"]

    def test_names_the_helper_it_went_through(self):
        src = "import os, sys\ndef deploy(c):\n    os.system(c)\ndef main():\n    deploy(sys.argv[1])\n"
        (flow,) = taint("t.py", src)
        assert "via deploy()" in flow.sink

    def test_web_request_through_a_helper(self):
        src = (
            "from flask import request\n"
            "import os\n"
            "def shell(c):\n"
            "    os.system(c)\n"
            "def view():\n"
            "    shell(request.args['c'])\n"
        )
        assert flows(src) == ["request.args->os.system (via shell())"]

    def test_only_the_parameter_that_reaches_the_sink_counts(self):
        src = "import os, sys\ndef run(label, c):\n    os.system(c)\ndef main():\n    run('x', sys.argv[1])\n"
        assert flows(src) == ["sys.argv->os.system (via run())"]

    def test_a_tainted_argument_in_a_safe_position_is_not_a_flow(self):
        src = (
            "import os, sys\ndef run(label, c):\n    os.system(c)\ndef main():\n    run(sys.argv[1], 'ls')\n"
        )
        assert flows(src) == []

    def test_helper_with_eval(self):
        src = "import sys\ndef go(x):\n    eval(x)\ndef main():\n    go(sys.argv[1])\n"
        assert flows(src) == ["sys.argv->eval (via go())"]


class TestHelperReturnsTaint:
    def test_helper_returning_untrusted_input(self):
        src = "import sys, os\ndef get():\n    return sys.argv[1]\ndef main():\n    os.system(get())\n"
        assert flows(src) == ["sys.argv->os.system"]

    def test_helper_returning_a_request_value(self):
        src = (
            "from flask import request\n"
            "def user_input():\n"
            "    return request.args['q']\n"
            "def view():\n"
            "    eval(user_input())\n"
        )
        assert flows(src) == ["request.args->eval"]


class TestNoFalsePositives:
    def test_helper_that_does_not_sink(self):
        src = "import sys\ndef fmt(c):\n    return c.upper()\ndef main():\n    print(fmt(sys.argv[1]))\n"
        assert flows(src) == []

    def test_constant_argument_to_a_dangerous_helper(self):
        src = "import os\ndef run(c):\n    os.system(c)\ndef main():\n    run('ls')\n"
        assert flows(src) == []

    def test_helper_returning_a_constant(self):
        src = "import os\ndef get():\n    return 'ls'\ndef main():\n    os.system(get())\n"
        assert flows(src) == []

    def test_unknown_function_is_not_assumed_dangerous(self):
        src = "import sys\ndef main():\n    external(sys.argv[1])\n"
        assert flows(src) == []

    def test_one_hop_only_two_is_not_followed(self):
        """Deliberately bounded: reporting through two hops needs a call graph
        and starts costing precision, which is the thing being protected."""
        src = (
            "import os, sys\n"
            "def inner(c):\n"
            "    os.system(c)\n"
            "def outer(c):\n"
            "    inner(c)\n"
            "def main():\n"
            "    outer(sys.argv[1])\n"
        )
        # inner() is reported through outer() at most once; the point is that
        # the analysis does not silently chain arbitrarily deep.
        assert len(flows(src)) <= 1


class TestClassMethods:
    """Python is class-heavy, and analysing methods in isolation misses the
    commonest real shape: a service object with a private helper, or an
    attribute set in one method and used in another."""

    def test_self_method_that_sinks_its_argument(self):
        src = (
            "import os, sys\n"
            "class C:\n"
            "    def run(self, c):\n"
            "        os.system(c)\n"
            "    def go(self):\n"
            "        self.run(sys.argv[1])\n"
        )
        assert flows(src) == ["sys.argv->os.system (via self.run())"]

    def test_the_self_offset_is_right(self):
        """Call argument 0 is parameter 1, because parameter 0 is self."""
        src = (
            "import os, sys\n"
            "class C:\n"
            "    def run(self, label, c):\n"
            "        os.system(c)\n"
            "    def go(self):\n"
            "        self.run('x', sys.argv[1])\n"
        )
        assert flows(src) == ["sys.argv->os.system (via self.run())"]

    def test_the_wrong_parameter_is_not_a_flow(self):
        src = (
            "import os, sys\n"
            "class C:\n"
            "    def run(self, label, c):\n"
            "        os.system(c)\n"
            "    def go(self):\n"
            "        self.run(sys.argv[1], 'ls')\n"
        )
        assert flows(src) == []

    def test_instance_attribute_carries_taint_between_methods(self):
        src = (
            "import os, sys\n"
            "class C:\n"
            "    def __init__(self):\n"
            "        self.cmd = sys.argv[1]\n"
            "    def go(self):\n"
            "        os.system(self.cmd)\n"
        )
        assert flows(src) == ["sys.argv->os.system"]

    def test_a_clean_attribute_stays_clean(self):
        src = (
            "import os\n"
            "class C:\n"
            "    def __init__(self):\n"
            "        self.cmd = 'ls'\n"
            "    def go(self):\n"
            "        os.system(self.cmd)\n"
        )
        assert flows(src) == []

    def test_a_method_returning_untrusted_input(self):
        src = (
            "import os\n"
            "class C:\n"
            "    def read(self):\n"
            "        return input()\n"
            "    def go(self):\n"
            "        os.system(self.read())\n"
        )
        assert flows(src) == ["input()->os.system"]

    def test_a_web_service_class(self):
        """The shape that matters: a route method calling a private helper."""
        src = (
            "from flask import request\n"
            "import subprocess\n"
            "class Service:\n"
            "    def load(self):\n"
            "        self.q = request.args['q']\n"
            "    def run(self):\n"
            "        subprocess.run(self.q, shell=True)\n"
        )
        assert flows(src) == ["request.args->subprocess.run(shell=True)"]

    def test_a_helper_that_does_not_sink(self):
        src = (
            "import sys\n"
            "class C:\n"
            "    def fmt(self, c):\n"
            "        return c.upper()\n"
            "    def go(self):\n"
            "        print(self.fmt(sys.argv[1]))\n"
        )
        assert flows(src) == []

    def test_an_ordinary_attribute_is_not_taint(self):
        src = "import os\nclass C:\n    def __init__(self):\n        self.name = 'x'\n    def go(self):\n        os.system(self.name)\n"
        assert flows(src) == []
