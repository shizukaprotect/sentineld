"""Request input followed through JavaScript, TypeScript and PHP projects from file to file."""
import os
import textwrap
import time

import pytest

from sentineld.agents import AGENT_TYPES, AgentContext, Orchestrator, web_flow
from sentineld.agents.python_flow import PATH_NOTE


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(textwrap.dedent(text), encoding="utf-8")


def scan(root, files=None):
    write(root, files or {})
    agents = [a() for a in AGENT_TYPES if a.name == "polyglot-security"]
    report = Orchestrator(agents).run(AgentContext.for_path(root))
    assert not report.failed, report.failed
    return report


def followed(root, files=None):
    """(rule, path, line) of the findings that input was followed to."""
    return [(f.rule, f.path, f.line) for f in scan(root, files).findings if PATH_NOTE in f.message]


# -- JavaScript and TypeScript -- #

FIND = "db.query(\"SELECT * FROM users WHERE name = '\" + name + \"'\")"
ROUTE = "app.get('/', (req, res) => {{\n  {call};\n}});\n"


def route(head, call):
    return head + "\n" + ROUTE.format(call=call)


JS_LAYOUTS = {
    "exports.name": {"app.js": route("const dao = require('./dao');", "dao.find(req.query.n)"),
                     "dao.js": f"\nexports.find = function (name) {{\n  return {FIND};\n}};\n"},
    "module.exports.name": {"app.js": route("const { find } = require('./dao');", "find(req.query.n)"),
                            "dao.js": f"\nmodule.exports.find = (name) => {{\n  return {FIND};\n}};\n"},
    "module.exports list": {"app.js": route("const { find: look } = require('./lib/dao.js');", "look(req.query.n)"),
                            "lib/dao.js": f"module.exports = {{ find }};\nfunction find(name) {{\n  return {FIND};\n}}\n"},
    "module.exports methods": {"app.js": route("const dao = require('./lib');", "dao.find(req.query.n)"),
                               "lib/index.js": f"module.exports = {{\n  find(name) {{\n    return {FIND};\n  }},\n}};\n"},
    "an object that is exported": {
        "app.js": route("const { find } = require('./dao');", "find(req.query.n)"),
        "dao.js": f"const dao = {{ find: async (name) => {{\n\n    return {FIND};\n  }} }};\nmodule.exports = dao;\n"},
    "one function": {"app.js": route("const find = require('./dao');", "find(req.query.n)"),
                     "dao.js": f"module.exports = find;\nfunction find(name) {{\n  return {FIND};\n}}\n"},
    "import": {"app.ts": route("import { find as look } from './dao';", "await look(req.query.n as string)"),
               "dao.ts": f"\nexport async function find(name: string): Promise<User[]> {{\n  return {FIND};\n}}\n"},
    "import with an ending": {"app.ts": route("import { find } from './dao.js';", "find(req.query.n)"),
                              "dao.ts": f"\nexport const find = async (name: string) => {{\n  return {FIND};\n}};\n"},
    "import all": {"app.mjs": route("import * as dao from './dao.mjs';", "dao.find(req.query.n)"),
                   "dao.mjs": f"function find(name) {{\n\n  return {FIND};\n}}\nexport {{ find }};\n"},
    "import default": {"app.js": route("import find from './dao';", "find(req.query.n)"),
                       "dao.js": f"\nexport default function (name) {{\n  return {FIND};\n}}\n"},
    "exported again": {"app.js": route("import { find } from './lib';", "find(req.query.n)"),
                       "lib/index.js": "export * from './dao';\n",
                       "lib/dao.js": f"\nexport function find(name) {{\n  return {FIND};\n}}\n"},
    "class": {"app.js": route("const Dao = require('./dao');\nconst dao = new Dao(db);", "dao.find(req.query.n)"),
              "dao.js": f"class Dao extends Base {{\n  find(name) {{\n    return {FIND};\n  }}\n}}\nmodule.exports = Dao;\n"},
    "class through this": {
        "app.ts": route("import { Dao } from './dao';\nconst dao = new Dao();", "dao.all({ name: req.query.n })"),
        "dao.ts": f"export class Dao {{ private find(name: string) {{\n\n    return {FIND};\n  }}\n"
                  "  all({ name }: Filter) { return this.find(name); }\n}\n"},
    "constructor function": {
        "app.js": route("const Dao = require('./dao').Dao;\nconst dao = new Dao(db);", "dao.find(req.query.n, cb)"),
        "dao.js": f"function Dao(db) {{\n  this.find = (name, callback) => {{\n    {FIND};\n  }};\n}}\nmodule.exports = {{ Dao }};\n"},
}


@pytest.mark.parametrize("files", JS_LAYOUTS.values(), ids=JS_LAYOUTS.keys())
def test_modules_are_resolved(tmp_path, files):
    dao = next(name for name in files if "app" not in name and "query" in files[name])
    before = [(f.rule, f.path, f.line, f.severity, f.fingerprint) for f in scan(tmp_path, {dao: files[dao]}).findings]
    assert followed(tmp_path, files) == [("JS-SQLI", dao, 3)]
    after = [(f.rule, f.path, f.line, f.severity, f.fingerprint) for f in scan(tmp_path).findings]
    assert before == after and len(after) == 1


TOOLS = """\
const cp = require('child_process');
const read = (name) => cp.execSync('cat /data/' + name);
function safeRead(name) { return cp.execSync('cat /data/' + shellEscape(name)); }
function ping(host) { cp.exec('ping ' + host); }
function pingSafely(host) { cp.execFile('ping', [host]); }
const same = (x) => x.trim();
const constant = (x) => { log(x); return 'fine'; };
function rows(sql, values) { return db.query(sql, values); }
function listed(x) { if (!['a', 'b'].includes(x)) { throw new Error(x); } return x; }
function options({ file, limit }) { return eval(file + limit); }
function limited({ file, limit }) { return eval(limit); }
function whole(o) { return eval(o.limit); }
module.exports = { read, safeRead, ping, pingSafely, same, constant, rows, listed, options, limited, whole };
"""
JS_BAD = {
    "t.read(req.query.f)": "JS-SHELL", "t.ping(req.body.host)": "JS-SHELL", "t.ping(t.same(req.body.host))": "JS-SHELL",
    "cp.exec('ls ' + t.same(req.query.d))": "JS-SHELL", "t.options({ file: req.query.f, limit: 3 })": "JS-EVAL",
    "const f = req.query.f; t.read(f)": "JS-SHELL", "t.rows(`SELECT * FROM t WHERE a = '${t.same(req.query.a)}'`)": "JS-SQLI",
}
JS_GOOD = [
    "t.safeRead(req.query.f)", "t.pingSafely(req.query.f)", "t.ping(parseInt(req.query.f, 10))", "t.ping('localhost')",
    "t.ping(t.constant(req.query.f))", "t.ping(t.listed(req.query.f))", "t.rows('SELECT * FROM t WHERE a = ?', [req.query.a])",
    "t.limited({ file: req.query.f, limit: 3 })", "t.whole({ file: req.query.f, limit: 3 })", "t.unknown(req.query.f)",
    "const re = /^[a-z]+$/; if (!re.test(req.query.f)) { return; } t.ping(req.query.f)",
    "if (!/^[a-z]+$/.test(req.query.f)) { return; } t.ping(req.query.f)", "other.ping(req.query.f)",
    "const same = t.same('ls'); t.same(req.query.f); cp.exec(same)",
]


@pytest.mark.parametrize("call", JS_BAD)
def test_dangerous_javascript(tmp_path, call):
    files = {"app.js": route("const t = require('./tools');\nconst cp = require('child_process');", call), "tools.js": TOOLS}
    assert [rule for rule, _, _ in followed(tmp_path, files)] == [JS_BAD[call]]


@pytest.mark.parametrize("call", JS_GOOD)
def test_safe_javascript(tmp_path, call):
    files = {"app.js": route("const t = require('./tools');\nconst cp = require('child_process');", call), "tools.js": TOOLS}
    assert followed(tmp_path, files) == []


def test_routes_that_check_a_part_of_the_url(tmp_path):
    files = {"tools.js": TOOLS, "app.js": "const t = require('./tools');\nconst ID = '([0-9a-f]+)';\n"
             "app.get(`/a/:id${ID}`, (req, res) => { t.read(req.params.id); });\n"
             "app.get('/b/:name', (req, res) => { t.read(req.params.name); });\n"}
    assert followed(tmp_path, files) == [("JS-SHELL", "tools.js", 2)]
    assert "app.js:4 ->" in scan(tmp_path).findings[0].message
    files["app.js"] += "app.get('/c/:id', show);\n"
    assert "app.js:3 ->" in scan(tmp_path, files).findings[0].message


# -- PHP -- #

DB = """\
<?php
function find($name) {
    global $db;
    return $db->query("SELECT * FROM users WHERE name = '" . $name . "'");
}
function found($name) { global $db; return $db->prepare("SELECT * FROM users WHERE name = ?")->execute([$name]); }
function ping($host) { system("ping " . $host); }
function ping_safely($host) { system("ping " . escapeshellarg($host)); }
function ping_number(?int $n) { system("ping " . $n); }
class Users {
    private $table = 'users';
    public function __construct($db) { $this->db = $db; }
    public function by($name) { return $this->run("SELECT * FROM users WHERE n = '$name'"); }
    protected function run($sql) { return $this->db->query($sql); }
    public static function make($name) { system($name); }
}
class Admins extends Users { public function first($name) { return parent::by($name); } }
class In { public static function get($key) { return $_REQUEST[$key]; } }
function param($key) { return $_GET[$key] ?? ''; }
function trimmed($value) { return trim($value); }
function number($value) { return (int) $value; }
function checked($page) { if (!in_array($page, ['a', 'b'])) { exit; } return $page; }
function sanitize_all($x) { return str_replace('..', '', preg_replace('/[^a-z.]/', '', $x)); }
function sanitize_html($x) { return trim($x); }
function load($text) { return unserialize($text); }
function call($name) { return $name(1); }
function make($name) { $class = 'api_' . $name; return new $class(1); }
function show($text) { echo "<p>" . $text . "</p>"; }
"""
SQL, EXEC, BY = ("PHP-SQLI", "db.php", 4), ("PHP-EXEC", "db.php", 7), ("PHP-SQLI", "db.php", 13)
PHP_BAD = {
    "find($_GET['n']);": SQL,
    "$n = trimmed($_POST['n']); find($n);": SQL,
    "find(param('n'));": SQL,
    "find(In::get('n'));": SQL,
    "system(param('n'));": ("PHP-EXEC", "index.php", 3),
    "ping($_GET['n']);": EXEC,
    "ping('-c 1 ' . trimmed($_GET['n']));": EXEC,
    "$u = new Users($db); $u->by($_GET['n']);": BY,
    "$a = new Admins($db); $a->first($_GET['n']);": BY,
    "Users::make($_GET['n']);": ("PHP-EXEC", "db.php", 15),
    "load($_COOKIE['n']);": ("PHP-UNSERIALIZE", "db.php", 25),
    "call($_GET['n']);": ("PHP-EXEC", "db.php", 26),
    "ping(sanitize_html($_GET['n']));": EXEC,
    "foreach (param('n') as $i => $v) { $i++; ping($v); }": EXEC,
    "$n = param('n'); if ($m) { $n = number($n); } ping($n);": EXEC,
    "if (is_file('/x/' . $_GET['n'])) { ping('/x/' . $_GET['n']); }": EXEC,
}
PHP_GOOD = [
    "found($_GET['n']);", "find(number($_GET['n']));", "find((int) $_GET['n']);", "ping_number($_GET['n']);",
    "ping_safely($_GET['n']);", "ping(checked($_GET['n']));", "find('n');", "find(md5($_GET['n']));",
    "$x->find($_GET['n']);", "missing($_GET['n']);", "find(addslashes(param('n')));", "make($_GET['n']);",
    "if (!ctype_alnum($_GET['n'])) { exit; } ping($_GET['n']);",
    r"$n = param('n'); if (!preg_match('/\A[a-z]+\z/', $n)) { exit; } ping($n);", "ping(sanitize_all($_GET['n']));",
    "$n = param('n'); if (!$users->exists($n)) { exit; } ping($n);",
    "if (is_a_plugin_file('/x/' . $_GET['n'])) { ping('/x/' . $_GET['n']); }",
    "$n = param('n'); if (!isset(Pages::ALL[$n])) { exit; } ping($n);",
    "foreach (param('n') as $i => $v) { $i++; ping($i); }",
    "$n = param('n'); if ($n) { $n = number($n); } ping($n);",
    "$n = param('n'); if (!empty($n)) { $n = number($n); } ping($n);",
    "$n = param('n'); if ('' != $n) { $n = number($n); } ping($n);",
    "show($_GET['n']);",            # HTML, paths and addresses are only followed within one file
]


@pytest.mark.parametrize("call", PHP_BAD)
def test_dangerous_php(tmp_path, call):
    assert followed(tmp_path, {"index.php": f"<?php\nrequire 'db.php';\n{call}\n", "db.php": DB}) == [PHP_BAD[call]]


@pytest.mark.parametrize("call", PHP_GOOD)
def test_safe_php(tmp_path, call):
    assert followed(tmp_path, {"index.php": f"<?php\nrequire 'db.php';\n{call}\n", "db.php": DB}) == []


def test_variables_go_through_includes_in_both_directions(tmp_path):
    files = {
        "index.php": "<?php\nrequire_once __DIR__ . '/inc/input.php';\n$title = 'x';\ninclude 'view/page.php';\nsystem($cmd);\n",
        "inc/input.php": "<?php\n$name = $_GET['name'];\n$cmd = $_GET['c'];\n$id = (int) $_GET['id'];\n",
        "view/page.php": "<?php\nsystem($title . $id);\nsystem($name);\n"}
    assert followed(tmp_path, files) == [("PHP-EXEC", "index.php", 5), ("PHP-EXEC", "view/page.php", 3)]
    [text] = [f.message for f in scan(tmp_path).findings if f.path == "view/page.php"]
    assert "inc/input.php:2 -> index.php:2 -> index.php:4 -> view/page.php:3." in text


def test_request_variables_that_are_cleaned_at_the_start(tmp_path):
    files = {"index.php": "<?php\nrequire 'db.php';\nping($_GET['n']);\nfind($_POST['n']);\n", "db.php": DB,
             "start.php": "<?php\n$_GET = array_map('stripslashes', $_GET);\n"}
    assert [rule for rule, _, _ in followed(tmp_path, files)] == ["PHP-EXEC", "PHP-SQLI"]
    files["start.php"] = "<?php\n$_GET = array_map('Security::clean', $_GET);\n"
    assert [rule for rule, _, _ in followed(tmp_path, files)] == ["PHP-SQLI"]


def test_two_functions_of_one_name_are_not_guessed(tmp_path):
    files = {"index.php": "<?php find($_GET['n']);", "a.php": DB, "b.php": "<?php function find($n) { return 1; }"}
    assert followed(tmp_path, files) == []


# -- hostile projects -- #

HOSTILE = {
    "import cycle": {"a.js": "export * from './b';\nexport { x } from './b';\nimport { x } from './a';\nx(req.query.a);\n",
                     "b.js": "export * from './a';\nexport { x } from './a';\nmodule.exports = require('./a');\n"},
    "recursion": {"a.js": "const b = require('./b');\nfunction f(x) { return b.g(x + 1); }\nexports.f = f;\nf(req.query.a);\n",
                  "b.js": "const a = require('./a');\nexports.g = function (x) { return a.f(x + a.f(x)); };\n"},
    "classes": {"a.php": "<?php class A extends B { function f($x) { return $this->f($x . $x); } }\n$a = new A; $a->f($_GET['x']);",
                "b.php": "<?php class B extends A { function g($x) { return parent::g($x); } }\nB::g($_GET['x']);"},
    "include cycle": {"a.php": "<?php $x = $_GET['x']; include 'b.php'; include 'a.php';", "b.php": "<?php include 'a.php'; $y = $x;"},
    "deep includes": {f"p{n}.php": f"<?php $v{n} = $_GET['x']; include 'p{n + 1}.php'; include 'p{n + 2}.php';" for n in range(60)},
    "many calls": {"a.php": "<?php\n" + "".join(f"function f{n}($x) {{ return f{n + 1}($x) . f{n + 2}($x); }}\n" for n in range(2000))
                   + "f0($_GET['x']);\n" + "f1($_GET['x']);\n" * 2000},
    "outside": {"a.js": "const x = require('../../../../etc/passwd');\nx(req.query.a);", "b.php": "<?php include '../../x.php'; $_GET;"},
    "broken": {"a.js": "class A { f(x) { this.f(req.query.a)\nmodule.exports = { a: function (", "b.php": "<?php function f($a { class X { $_GET"},
    "names": {"a.js": "class constructor { __proto__(x) {} }\nconst toString = new constructor();\ntoString.__proto__(req.query.a);\n"},
}


@pytest.mark.parametrize("name", HOSTILE)
def test_hostile_projects_end_soon(tmp_path, name):
    start = time.monotonic()
    scan(tmp_path, HOSTILE[name])
    assert time.monotonic() - start < 20


def test_limit_is_told(tmp_path, monkeypatch):
    monkeypatch.setattr(web_flow, "_TOTAL_WORK", 5)
    report = scan(tmp_path, {"index.php": "<?php require 'db.php'; find($_GET['n']);", "db.php": DB})
    assert any("too large" in n for n in report.notes)


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="needs symbolic links")
def test_links_out_of_the_project_are_not_read(tmp_path):
    write(tmp_path / "outside", {"db.php": DB})
    write(tmp_path / "project", {"index.php": "<?php require 'db.php'; find($_GET['n']);"})
    try:
        os.symlink(tmp_path / "outside" / "db.php", tmp_path / "project" / "db.php")
    except OSError:
        pytest.skip("not allowed to make links")
    assert followed(tmp_path / "project") == []
