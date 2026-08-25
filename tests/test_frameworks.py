"""Web-framework surfaces: SQL injection, SSTI, XSS via mark_safe, traversal."""

from frostpy.taint import taint


def flows(source: str) -> list[str]:
    return [f"{f.source}->{f.sink}" for f in taint("t.py", source)]


class TestSqlInjection:
    def test_fstring_query_is_injection(self):
        src = (
            "from flask import request\n"
            "def f(cur):\n"
            "    cur.execute(f\"SELECT * FROM u WHERE n = '{request.args['n']}'\")\n"
        )
        assert flows(src) == ["request.args->sql execute (injection)"]

    def test_concatenated_query_is_injection(self):
        src = "import sys\ndef f(cur):\n    cur.execute('SELECT * FROM u WHERE n = ' + sys.argv[1])\n"
        assert flows(src) == ["sys.argv->sql execute (injection)"]

    def test_percent_formatted_query_is_injection(self):
        src = "import sys\ndef f(cur):\n    cur.execute('SELECT %s' % sys.argv[1])\n"
        assert flows(src) == ["sys.argv->sql execute (injection)"]

    def test_parameterised_query_is_safe(self):
        """The whole point: a tainted *parameter* is how you are supposed to do it."""
        src = (
            "from flask import request\n"
            "def f(cur):\n"
            "    cur.execute('SELECT * FROM u WHERE n = ?', (request.args['n'],))\n"
        )
        assert flows(src) == []

    def test_constant_query_is_safe(self):
        assert flows("def f(cur):\n    cur.execute('SELECT 1')\n") == []

    def test_executemany_and_raw(self):
        src = "import sys\ndef f(cur):\n    cur.executemany('X' + sys.argv[1], rows)\n"
        assert flows(src) == ["sys.argv->sql executemany (injection)"]


class TestTemplateInjection:
    def test_render_template_string_is_ssti(self):
        src = (
            "from flask import request, render_template_string\n"
            "def f():\n"
            "    return render_template_string(request.args['tpl'])\n"
        )
        assert flows(src) == ["request.args->flask.render_template_string (SSTI)"]

    def test_jinja_template_from_user_input(self):
        src = "from jinja2 import Template\nimport sys\ndef f():\n    return Template(sys.argv[1])\n"
        assert flows(src) == ["sys.argv->jinja2.Template (SSTI)"]

    def test_constant_template_is_safe(self):
        src = "from flask import render_template_string\ndef f():\n    return render_template_string('<b>hi</b>')\n"
        assert flows(src) == []


class TestXssAndTraversal:
    def test_mark_safe_on_user_input_is_xss(self):
        src = (
            "from django.utils.safestring import mark_safe\n"
            "from flask import request\n"
            "def f():\n"
            "    return mark_safe(request.args['bio'])\n"
        )
        assert flows(src) == ["request.args->django.mark_safe (XSS)"]

    def test_send_file_with_user_path_is_traversal(self):
        src = "from flask import request, send_file\ndef f():\n    return send_file(request.args['p'])\n"
        assert flows(src) == ["request.args->flask.send_file (path traversal)"]

    def test_mark_safe_on_a_constant_is_safe(self):
        src = "from django.utils.safestring import mark_safe\ndef f():\n    return mark_safe('<b>ok</b>')\n"
        assert flows(src) == []

    def test_a_local_function_named_mark_safe_is_not_django(self):
        # not imported: it is somebody's own helper, so it is not the sink
        src = "import sys\ndef mark_safe(x):\n    return x\ndef f():\n    return mark_safe(sys.argv[1])\n"
        assert flows(src) == []


class TestNoFalsePositives:
    def test_execute_on_something_untainted(self):
        assert flows("def f(cur, name):\n    cur.execute('SELECT * FROM u WHERE n = ?', (name,))\n") == []

    def test_unrelated_execute_method(self):
        # a job runner's execute() with a tainted arg is still worth knowing about
        # only when it is SQL; we accept this is name-based and keep the arg check
        assert flows("def f(pool):\n    pool.execute('static task')\n") == []
