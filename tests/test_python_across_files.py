"""Request data followed through Python code from file to file."""
import json
import os
import textwrap
import time

import pytest

from sentineld.agents import AGENT_TYPES, AgentContext, Orchestrator, python_flow
from sentineld.agents.code_security import scan_python
from sentineld.agents.python_flow import PATH_NOTE
from sentineld.cli import main


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


def scan(root, files=None):
    write(root, files or {})
    agents = [a() for a in AGENT_TYPES if a.name == "python-security"]
    report = Orchestrator(agents).run(AgentContext.for_path(root))
    assert not report.failed, report.failed
    return report


def followed(root, files=None):
    """(rule, path, line) of the findings that request data was followed to."""
    return [(f.rule, f.path, f.line) for f in scan(root, files).findings if PATH_NOTE in f.message]


VIEW = """\
    from flask import request
    from {module} import {name}
    def view():
        value = request.args["q"]
        {call}
"""
# Builds the statement in steps, which the check of single lines does not see.
DB = """\
    def find(cursor, name):
        sql = "SELECT * FROM users WHERE name = '"
        sql += name + "'"
        cursor.execute(sql)
"""


def view(call="find(None, value)", module="db", name="find"):
    return VIEW.format(call=call, module=module, name=name)


# -- how files find each other -- #

LAYOUTS = {
    "same folder": {"views.py": view(), "db.py": DB},
    "package, absolute": {"shop/__init__.py": "", "shop/views.py": view(module="shop.db"), "shop/db.py": DB},
    "package, relative": {"shop/__init__.py": "", "shop/views.py": view(module=".db"), "shop/db.py": DB},
    "parent package": {"shop/web/views.py": view(module="..data.db"), "shop/data/db.py": DB},
    "module from a package": {"shop/views.py": view("db.find(None, value)", ".", "db"), "shop/db.py": DB},
    "renamed": {"views.py": view("look(None, value)", name="find as look"), "db.py": DB},
    "module renamed": {
        "views.py": view("d.find(None, value)").replace("from db import find", "import shop.db as d"), "shop/db.py": DB},
    "dotted module": {
        "views.py": view("shop.db.find(None, value)").replace("from db import find", "import shop.db"), "shop/db.py": DB},
    "exported again": {"shop/__init__.py": "from .db import find as lookup\n", "shop/db.py": DB,
                       "views.py": view("lookup(None, value)", "shop", "lookup")},
    "exported with a star": {"shop/__init__.py": "from .db import *\n", "shop/db.py": DB, "views.py": view(module="shop")},
    "src folder": {"src/shop/views.py": view(module="shop.db"), "src/shop/db.py": DB},
    "import inside the function": {
        "views.py": view("from db import find; find(None, value)").replace("from db import find\n", "import os\n", 1),
        "db.py": DB},
    "by keyword": {"views.py": view("find(name=value, cursor=None)"), "db.py": DB},
}


@pytest.mark.parametrize("files", LAYOUTS.values(), ids=LAYOUTS.keys())
def test_imports_are_resolved(tmp_path, files):
    found = followed(tmp_path, files)
    db = next(name for name in files if name.endswith("db.py"))
    assert found == [("PY-SQLI", db, 4)]


def test_the_message_names_the_way(tmp_path):
    [finding] = scan(tmp_path, LAYOUTS["same folder"]).findings
    assert "views.py:4 -> views.py:5 -> db.py:3 -> db.py:4." in finding.message
    assert finding.severity.name == "HIGH" and finding.cwe == "CWE-89" and finding.evidence == "cursor.execute(sql)"


# -- what is vulnerable, and what is not -- #

RUN = """\
    import os, pickle, shlex, subprocess, yaml
    def query(sql, args=()):
        return connection.execute(sql, args)
    def clean(value):
        return "".join(c for c in value if c.isalnum())
    def pair(value):
        return value, value.isdigit()
    def number(value):
        return int(value)
    def same(value):
        return value.strip()
    def listed(value):
        if value not in ("a", "b"):
            raise ValueError(value)
        return value
    def ping(host):
        subprocess.run(["ping", host])
    def shell(command):
        subprocess.run(["sh", "-c", command])
    def quoted(host):
        subprocess.run(["sh", "-c", "ping " + shlex.quote(host)])
    def load(data):
        return yaml.load(data, Loader=yaml.SafeLoader)
    class Users:
        table = "users"
        def __init__(self, connection):
            self.connection = connection
        def named(self, name):
            sql = "SELECT * FROM %s WHERE name = '%s'"
            return self.run(sql % (self.table, name))
        def run(self, sql):
            self.connection.execute(sql)
    def users():
        return Users(None)
"""
BAD = [
    'run.query("SELECT * FROM t WHERE n = \'" + value + "\'")',
    'run.query(f"SELECT * FROM t WHERE n = \'{value}\'")',
    'run.query("SELECT * FROM t WHERE n = \'{}\'".format(value))',
    'run.query("SELECT * FROM t WHERE n = \'%s\'" % run.same(value))',
    'run.query(sql="SELECT * FROM t ORDER BY " + value)',
    'run.query(" ".join(["SELECT * FROM t WHERE", value]))',
    'run.query(value)',
    'run.shell("ping " + value)',
    'run.shell(run.same(value))',
    'run.Users(None).named(value)',
    'u = run.Users(None); u.named(value)',
    'run.users().named(value)',
    'parts = []; parts.append(value); run.shell(" ".join(parts))',
    'd = {"a": value}; run.shell(d["a"])',
    'if value: run.shell(value)',
    'if value == "x": return 1\n        run.shell(value)',
    'run.shell(value if len(value) < 5 else "ls")',
    'a, b = run.pair(value); run.shell(a)',
    'a, b = value, "ls"; run.shell(a)',
]
GOOD = [
    'run.query("SELECT * FROM t WHERE n = ?", (value,))',
    'run.query("SELECT * FROM t WHERE n = %d" % value)',
    'run.query(f"SELECT * FROM t WHERE n = {int(value)}")',
    'run.query("SELECT * FROM t WHERE n = " + str(run.number(value)))',
    'run.query("SELECT * FROM t WHERE n = \'" + run.clean(value) + "\'")',
    'run.query("SELECT * FROM t ORDER BY " + run.listed(value))',
    'run.query("SELECT * FROM t WHERE n = \'" + value.replace("\'", "\'\'") + "\'")',
    'run.query("SELECT * FROM t ORDER BY " + {"a": "x"}[value])',
    'run.query("SELECT * FROM t ORDER BY " + ("a" if value == "a" else "b"))',
    'run.query("SELECT * FROM t ORDER BY " + (value if value in ("a", "b") else "b"))',
    'if value not in ("a", "b"): return 1\n        run.query("SELECT * FROM t ORDER BY " + value)',
    'if value in ("a", "b"): run.query("SELECT * FROM t ORDER BY " + value)',
    'if not value.isdigit(): return 1\n        run.shell("kill " + value)',
    'assert value.isalnum()\n        run.shell(value)',
    'import re\n        if not re.fullmatch("[a-z]+", value): raise ValueError\n        run.shell(value)',
    'import re; run.shell("echo " + re.sub("[^a-z]", "", value))',
    'run.ping(value)',
    'run.quoted(value)',
    'run.load(value)',
    'd = {"a": value, "b": "ls"}; run.shell(d["b"])',
    'value = "ls"; run.shell(value)',
    'run.shell("ls" if value else "ps")',
    'run.shell("head -n %d" % len(value))',
    'run.Users(value)',
    'run.missing(value)',
    'a, b = run.pair(value); run.shell(b)',
    'a, b = value, "ls"; run.shell(b)',
]


@pytest.mark.parametrize("call", BAD)
def test_vulnerable_calls(tmp_path, call):
    assert len(followed(tmp_path, {"views.py": view(call, ".", "run"), "run.py": RUN})) == 1


@pytest.mark.parametrize("call", GOOD)
def test_safe_calls(tmp_path, call):
    assert followed(tmp_path, {"views.py": view(call, ".", "run"), "run.py": RUN}) == []


def test_only_the_function_that_gets_the_data_counts(tmp_path):
    """The same helper called with a constant and with input: its result is dirty in one place only."""
    files = {"run.py": RUN, "views.py": """\
        import run
        from flask import request
        def view():
            dirty = run.same(request.args["q"])
            fine = run.same("ls")
            run.shell(fine)
            return dirty
        """}
    assert followed(tmp_path, files) == []


# -- frameworks -- #

SHELL = "import os\ndef go(x):\n    os.system('x ' + x)\n"
SOURCES = {
    "flask route": ("from flask import Flask\napp = Flask('a')\n@app.route('/<name>')\ndef v(name):\n    go(name)\n", True),
    "flask number": ("from flask import Flask\napp = Flask('a')\n@app.route('/<int:n>')\ndef v(n):\n    go(n)\n", False),
    "flask json": ("from flask import request\ndef v():\n    go(request.get_json()['a'])\n", True),
    "flask typed": ("from flask import request\ndef v():\n    go(request.args.get('a', type=int))\n", False),
    "django": ("def v(request):\n    go(request.POST.get('a'))\n", True),
    "django address": ("def v(request):\n    go(request.META['REMOTE_ADDR'])\n", False),
    "django class": ("from django.views import View\nclass V(View):\n    def get(self, request):\n"
                     "        go(self.request.GET['a'])\n", True),
    "fastapi": ("from fastapi import FastAPI\napp = FastAPI()\n@app.get('/')\ndef v(q: str = ''):\n    go(q)\n", True),
    "fastapi number": ("from fastapi import FastAPI\napp = FastAPI()\n@app.get('/{q}')\ndef v(q: int):\n    go(q)\n", False),
    "fastapi depends": ("from fastapi import FastAPI, Depends\napp = FastAPI()\n@app.get('/')\n"
                        "def v(q: str = Depends(x)):\n    go(q)\n", False),
    "tornado": ("class H(RequestHandler):\n    def get(self):\n        go(self.get_argument('a'))\n", True),
    "aiohttp": ("from aiohttp import web\nasync def v(request):\n    d = await request.json()\n    go(d['a'])\n", True),
    "a request being sent": ("def send(self, request):\n    go(request.url)\n", False),
    "celery": ("from celery import Task\nclass T(Task):\n    def run(self):\n        go(self.request.args)\n", False),
}


@pytest.mark.parametrize("name", SOURCES)
def test_what_counts_as_request_data(tmp_path, name):
    code, dangerous = SOURCES[name]
    found = followed(tmp_path, {"views.py": "from tools import go\n" + code, "tools.py": SHELL})
    assert found == ([("PY-SHELL", "tools.py", 3)] if dangerous else [])


def test_fields_of_a_request_model(tmp_path):
    files = {"tools.py": SHELL, "models.py": "class Job(BaseModel):\n    name: str\n    size: int\n",
             "views.py": "from fastapi import APIRouter\nfrom models import Job\nfrom tools import go\n"
                         "router = APIRouter()\n@router.post('/')\ndef v(job: Job):\n    go(job.FIELD)\n"}
    for name, expected in ("name", 1), ("size", 0), ("other", 0):
        files["views.py"] = files["views.py"].replace("FIELD", name)
        assert len(followed(tmp_path, files)) == expected
        files["views.py"] = files["views.py"].replace("job." + name, "job.FIELD")


def test_objects_and_inheritance(tmp_path):
    files = {
        "base.py": "class Base:\n    def __init__(self, conn):\n        self.conn = conn\n"
                   "    def rows(self, where):\n        text = 'SELECT * FROM t WHERE '\n        text += where\n"
                   "        return self.conn.execute(text)\n",
        "users.py": "from base import Base\nclass Users(Base):\n    def by(self, name):\n"
                    "        return super().rows('n = ' + name)\nusers = Users(None)\n",
        "views.py": "from flask import request\nfrom users import users\nclass Page:\n    def __init__(self):\n"
                    "        self.users = users\ndef view():\n    return users.by(request.form['n'])\n"}
    assert followed(tmp_path, files) == [("PY-SQLI", "base.py", 7)]


# -- reporting -- #

def test_a_known_finding_is_not_reported_twice(tmp_path):
    db = "def find(cur, name):\n    cur.execute(f\"SELECT * FROM t WHERE n = '{name}'\")\n"
    before = scan(tmp_path, {"db.py": db}).findings
    after = scan(tmp_path, {"views.py": view(), "other.py": view()}).findings
    assert len(before) == len(after) == 1 and before[0].fingerprint == after[0].fingerprint
    assert (before[0].severity, before[0].line) == (after[0].severity, after[0].line)
    assert "and from 1 other place(s)" in after[0].message and after[0].message.startswith(before[0].message)


def test_a_statement_is_reported_where_it_is_built(tmp_path):
    call = 'query("SELECT * FROM t WHERE n = " + value)'
    files = {"a.py": view(call, "run", "query"), "b.py": view(call, "run", "query"), "run.py": RUN}
    assert followed(tmp_path, files) == [("PY-SQLI", "a.py", 5), ("PY-SQLI", "b.py", 5)]


def test_ignore_comment_baseline_and_sarif(tmp_path, capsys):
    project, baseline = tmp_path / "p", tmp_path / "baseline.json"
    write(project, LAYOUTS["same folder"])
    args = ["agents", "run", str(project), "--agents", "python-security"]
    assert main([*args, "--write-baseline", str(baseline)]) == 0
    (project / "db.py").write_text("# moved\n" + textwrap.dedent(DB))
    assert main([*args, "--baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([*args, "--format", "sarif"]) == 1
    run = json.loads(capsys.readouterr().out)["runs"][0]
    assert "views.py:4" in run["results"][0]["message"]["text"]
    assert "views.py" not in json.dumps(run["tool"])        # a rule is described the same way in every project
    (project / "db.py").write_text(textwrap.dedent(DB).replace("execute(sql)", "execute(sql)  # sentineld: ignore[PY-SQLI]"))
    assert main(args) == 0


# -- hostile projects -- #

def test_import_cycles_and_recursion(tmp_path):
    files = {
        "a.py": "from b import *\nfrom b import f as g\nfrom c import x\ndef f(v):\n    return g(v)\n",
        "b.py": "from a import *\nfrom a import f as f2\nimport a\ndef f(v):\n    return f(a.f(f2(v)))\nobj = obj\n",
        "c.py": "from c import x\nfrom . import c\nclass A(A): pass\nclass B(C): pass\nclass C(B):\n    x = B()\n",
        "views.py": "from flask import request\nimport a, c\ndef v():\n    c.x(a.f(request.args['q']))\n"
                    "    c.C(1).x.x.y(request.args)\n    exec(a.f(request.args['q']))\n"}
    scan(tmp_path, files)


def test_star_imports_that_multiply(tmp_path):
    names = [f"m{n}" for n in range(25)]
    files = {f"{n}.py": "".join(f"from {m} import *\n" for m in names) for n in names}
    files["views.py"] = "from m0 import *\nfrom flask import request\ndef v():\n    nothing(request.args['q'])\n    eval(x)\n"
    start = time.monotonic()
    scan(tmp_path, files)
    assert time.monotonic() - start < 10


HOSTILE = {
    "deep sum": "x = request.args\nexec(" + "+".join(["x"] * 20_000) + ")",
    "deep brackets": "exec(" + "(" * 90 + "request.args" + ",)" * 90 + ")",
    "elif": "x = request.args\nif x: pass\n" + "".join(f"elif x == {n}:\n    y{n} = x\n" for n in range(3000)) + "exec(x)",
    "conditions": "x = request.args\n" + "exec(" + "(x if x == " * 60 + "x" + " else x)" * 60 + ")",
    "blocks": "".join(" " * n + "if request.args:\n" for n in range(95)) + " " * 95 + "exec(request.args)",
    "many names": "x = request.args\n" + "".join(f"if x:\n    a{n} = x\n" for n in range(6_000)),
    "calls": "x = request.args\n" + "x = f(x)\n" * 5_000 + "exec(x)",
    "functions": "".join(f"def f{n}(x):\n    return f{n + 1}(x)\n" for n in range(3_000)) + "f0(request.args)\n",
    "nested functions": "def f():\n" + "".join(f"  def f{n}(x):\n    def g(): pass\n" for n in range(3_000)),
    "attributes": "x = request" + ".args" * 900,
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_files_end_soon(tmp_path, name):
    code = "from flask import request\n" + HOSTILE[name] + "\n"
    start = time.monotonic()
    scan(tmp_path, {"a.py": code, "views.py": view(), "db.py": DB})
    assert time.monotonic() - start < 20
    assert ("PY-SQLI", "db.py", 4) in followed(tmp_path)       # the other files are still followed


def test_everything_calls_everything(tmp_path):
    names = [f"f{n}" for n in range(60)]
    body = "".join(f"def {n}(a, b):\n" + "".join(f"    b = {m}(b, a)\n" for m in names)
                   + "    exec(a)\n    return a + b\n" for n in names)
    start = time.monotonic()
    report = scan(tmp_path, {"m.py": body + "from flask import request\ndef v():\n    f0(request.args, 1)\n"})
    assert time.monotonic() - start < 60 and len(report.findings) == 60


def test_limits_are_told(tmp_path, monkeypatch):
    files = {"a.py": "x = 1\n" * 50, **LAYOUTS["same folder"]}
    monkeypatch.setattr(python_flow, "_TOTAL_WORK", 100)
    report = scan(tmp_path, files)
    assert report.findings == [] and any("too large" in n and "2 file(s)" in n for n in report.notes)
    monkeypatch.undo()
    monkeypatch.setattr(python_flow, "_FILE_WORK", 60)
    assert any(n.startswith("python-security: a.py") and "too tangled" in n for n in scan(tmp_path).notes)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_links_out_of_the_project_are_not_read(tmp_path):
    write(tmp_path / "outside", {"db.py": DB})
    write(tmp_path / "project", {"views.py": view()})
    try:
        os.symlink(tmp_path / "outside" / "db.py", tmp_path / "project" / "db.py")
    except OSError:
        pytest.skip("not allowed to make links")
    assert followed(tmp_path / "project") == []


def test_project_code_is_never_run(tmp_path):
    mark = tmp_path / "ran"
    files = {**LAYOUTS["same folder"], "db.py": f"open({str(mark)!r}, 'w')\n" + textwrap.dedent(DB)}
    assert followed(tmp_path, files) and not mark.exists()


def test_the_check_of_one_file_is_unchanged(tmp_path):
    from sentineld.agents.base import SourceFile
    source = SourceFile("db.py", textwrap.dedent(DB))
    assert scan_python(source) == []
