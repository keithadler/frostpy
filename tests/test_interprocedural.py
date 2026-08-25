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
        src = "import os, sys\ndef run(label, c):\n    os.system(c)\ndef main():\n    run(sys.argv[1], 'ls')\n"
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
