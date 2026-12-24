import ast
import inspect
import time

import pytest

from sentineld.agents import code_security, polyglot, run_team
from sentineld.agents.base import SourceFile
from sentineld.agents.development import complexity
from sentineld.agents.polyglot import _JsLexer, _PhpLexer, scan_polyglot
from sentineld.signatures import Severity

L, M, H, C = Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL


def scan(name, code):
    return scan_polyglot(SourceFile(name, code))[0]


def hits(name, code):
    return {(f.rule, f.severity) for f in scan(name, code)}


JS_BAD = [
    # evaluation
    ("eval(x)", "JS-EVAL", H),
    ("eval(\n  req.body.preTax\n)", "JS-EVAL", C),
    ("new Function('a', 'return ' + body)", "JS-EVAL", H),
    ("const code = req.query.code;\nconst s = 'x=' + code;\nsetTimeout(s, 10)", "JS-EVAL", C),
    ("const vm = require('vm'); vm.runInNewContext(req.body.c)", "JS-EVAL", C),
    ("mathjs.eval(req.body.eqn)", "JS-EVAL", C),
    ("require('node-serialize').unserialize(req.cookies.p)", "JS-EVAL", C),
    ("db.find({ $where: `this.a == '${req.query.a}'` })", "JS-EVAL", C),
    # HTML
    ("el.innerHTML = user", "JS-HTML", M),
    ("el.innerHTML +=\n  `<b>${name}</b>`", "JS-HTML", M),
    ("const h = location.hash.slice(1);\nel.innerHTML = '<p>' + decodeURIComponent(h)", "JS-HTML", H),
    ("const p = new URLSearchParams(window.location.search);\ndocument.write(p.get('q'))", "JS-HTML", H),
    ("const x = <div dangerouslySetInnerHTML={{ __html: post.body }} />", "JS-HTML", M),
    ("el.insertAdjacentHTML('beforeend', row)", "JS-HTML", M),
    ("if (typeof c === 'string') { el.innerHTML = c }", "JS-HTML", M),
    ("window.open('')?.document.write(data)", "JS-HTML", M),
    ("$('#a').html(location.hash)", "JS-HTML", H),
    ("app.get('/', (req, res) => { res.send(`<h1>${req.query.name}</h1>`) })", "JS-HTML", H),
    # shell
    ("exec(`ls ${dir}`)", "JS-SHELL", H),
    ("const cmd = 'ping ' + host;\nexec(cmd, cb)", "JS-SHELL", H),
    ("const { exec: run } = require('child_process');\nrun('ping ' + req.query.h)", "JS-SHELL", C),
    ("var exec = require('child_process').exec;\nexec('ping ' + req.body.a)", "JS-SHELL", C),
    ("import * as proc from 'node:child_process';\nproc.execSync(req.body.cmd)", "JS-SHELL", C),
    ("require('child_process').exec('id ' + u)", "JS-SHELL", H),
    ("const run = promisify(require('child_process').exec); const e = promisify(exec); e(`a ${b}`)", "JS-SHELL", H),
    ("await this.exec(`rm -f ${path}`)", "JS-SHELL", H),
    ("cp.spawn('sh', ['-c', `tar ${f}`])", "JS-SHELL", H),
    ("cp.spawn('convert ' + req.query.f, { shell: true })", "JS-SHELL", C),
    # SQL
    ("db.query(`SELECT * FROM t WHERE id=${id}`)", "JS-SQLI", H),
    ("db.query(\n  'SELECT * FROM t ' +\n  'WHERE id=' + req.params.id,\n  cb)", "JS-SQLI", C),
    ("let q = 'SELECT * FROM t';\nif (a) { q += ' WHERE n = ' + req.query.n }\npool.query(q)", "JS-SQLI", C),
    ("const { id } = req.params;\nconst sql = `DELETE FROM t WHERE id = ${id}`;\nawait client.query({ text: sql })",
     "JS-SQLI", C),
    # TLS
    ("https.get({ host, rejectUnauthorized: false })", "JS-TLS", H),
    ("process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'", "JS-TLS", H),
    ("process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0", "JS-TLS", H),
    # redirect, path, prototype, address
    ("res.redirect(req.query.next)", "JS-REDIRECT", M),
    ("res.redirect(302, req.query.next || '/')", "JS-REDIRECT", M),
    ("window.location = new URLSearchParams(location.search).get('to')", "JS-REDIRECT", M),
    ("fs.readFile(path.join(root, req.params.name), cb)", "JS-PATH", H),
    ("import { readFileSync } from 'fs';\nconst f = './x/' + req.query.f;\nreadFileSync(f)", "JS-PATH", H),
    ("res.sendFile(path.resolve('up', req.params.f))", "JS-PATH", H),
    ("store[req.body.a][req.body.b] = req.body.c", "JS-PROTO", M),
    ("_.merge(config, req.body)", "JS-PROTO", M),
    ("axios.get(req.query.url)", "JS-SSRF", H),
    ("const u: string = req.body.url as string;\nconst r = await fetch(u)", "JS-SSRF", H),
    ("request({ uri: 'http://' + req.query.host + '/x', json: true }, cb)", "JS-SSRF", H),
    ("const h = ({ query }: Request, res: Response) => { got(query.u) }", "JS-SSRF", H),
]

JS_GOOD = [
    "// eval(x)\n/* el.innerHTML = x\n eval(y) */\nconst s = 'eval(x)', t = `eval(x)`",
    "eval('1+1'); new Function('return this')()",
    "model.eval(x); class A { eval(x) { return x } }\nfunction eval2(x) {}",
    "el.innerHTML = ''; el.innerHTML = '<b>x</b>' +\n '<i>y</i>'; el.innerHTML = `<b>static</b>`",
    "if (el.innerHTML === x) {}\nconst a = el.innerHTML",
    "el.innerHTML = DOMPurify.sanitize(location.hash)",
    "const n = parseInt(location.hash.slice(1), 10); el.innerHTML = `<b>${n}</b>`",
    "el.innerHTML = `<a href='?q=${encodeURIComponent(q)}'>x</a>`; el.innerHTML = '<b>' + escapeHtml(q) + '</b>'",
    "b.innerHTML = a.innerHTML; el.textContent = location.hash",
    "const x = <div dangerouslySetInnerHTML={{ __html: '<b>x</b>' }} />",
    "document.write('<p>x</p>')",
    "regex.exec(`${a}`); /a+/.exec(a + b); const m = re.exec('x' + y)",
    "execFile('ls', [dir]); cp.spawn('ls', ['-l', req.query.d]); exec('ls -l')",
    "const BASE = 'git'; exec(`${BASE} status`); exec(`${process.execPath} x.js`)",
    "db.query('SELECT * FROM t WHERE id = ?', [req.params.id])",
    "db.query({ text: 'SELECT * FROM t WHERE id = $1', values: [req.params.id] }); model.query({ id: req.query.id })",
    "const TABLE = 'users'; db.query(`SELECT * FROM ${TABLE}`)",
    "db.query(`SELECT * FROM t WHERE id IN (${ids.map(() => '?').join(',')})`, ids)",
    "db.query(sql`SELECT * FROM t WHERE id = ${req.query.id}`)",
    "db.query(`SELECT * FROM t WHERE id = ${db.escape(req.query.id)}`)",
    "const id = Number(req.query.id); db.query(`SELECT * FROM t WHERE id = ${id}`)",
    "log(`Please select one from ${list}`)",
    "https.createServer({ key, requestCert: true, rejectUnauthorized: false }, app)",
    "https.get({ rejectUnauthorized: true }); interface A { rejectUnauthorized?: boolean }",
    "res.redirect('/home'); res.redirect('/user/' + req.params.id); res.redirect(`https://x.test/${req.query.a}`)",
    "res.redirect('https://' + req.headers.host + req.url)",
    "const u = req.query.next; if (!ALLOWED.includes(u)) { return res.sendStatus(400) }\nres.redirect(u)",
    "res.redirect(allowed.has(req.query.n) ? req.query.n : '/')",
    "res.redirect(req.query.a === 'x' ? '/x' : '/y')",
    "window.location = '/login?next=' + encodeURIComponent(location.pathname); location.href = location.pathname",
    "const location = new URLSearchParams(window.location.search).get('x')",
    "fs.readFile(path.join(root, path.basename(req.params.name)), cb); fs.readFile(file, cb)",
    "res.sendFile(req.params.f, { root: 'public' })",
    "store[req.body.a] = 1; _.merge(config, defaults); arr[i][j] = 1",
    "axios.get(`https://api.test/u/${req.params.id}`); axios.post(API, req.body); fetch(`/api/${location.hash}`)",
    "let u = req.query.u; u = 'https://x.test'; fetch(u)",
    "function a(req) { const u = req.query.u }\nfunction b(u) { fetch(u) }",
    "app.get('/', (req, res) => { res.send(req.query.name); res.json({ a: req.query.a }) })",
    "const s = req.query.s.replace(/[^a-z0-9]/gi, ''); exec(s)",
    "const ok = /^[a-z]+$/.test(req.query.s); if (/^[a-z]+$/.test(req.query.s)) { eval2(req.query.s) }",
    "const e = <p>Don't use eval(x) or el.innerHTML = y {a}</p>; const f = <A b='it' />",
    "class A { private async exec(command: string) { } eval(x: any): void; interface }",
    "el.innerHTML = __('Show') + window.Messages.strHide + rowCount + cleanHtml + (0, _u.escapeHTML)(x)",
    "const p = ['a'].includes(req.body.f.split('.')[1]) ? req.body.f.split('.')[1] : 'a'; fs.readFile(p)",
    "const request = agent(app); const r = await request.get('/x'); fetch(r.text)",
    "const r = /[/'\"`]/.test(a) ? a / b / c : `a ${`b ${c}`} d`; el.innerHTML = 'x'",
]

PHP_BAD = [
    ("system($_GET['c']);", "PHP-EXEC", C),
    ("$t = $_POST['ip'];\n$cmd = 'ping ' . $t;\n$o = shell_exec(\n  $cmd\n);", "PHP-EXEC", C),
    ("$o = `ping {$_GET['h']}`;", "PHP-EXEC", C),
    ("$f = $_GET['f']; $f($_GET['a']);", "PHP-EXEC", C),
    ("@eval(base64_decode($_POST['x']));", "PHP-EXEC", C),
    ("include $_GET['p'];", "PHP-INCLUDE", C),
    ("$p = $_GET['p'];\nif (isset($p)) {\n  require_once('pages/' . $p . '.php');\n}", "PHP-INCLUDE", C),
    ("unserialize($_COOKIE['s']);", "PHP-UNSERIALIZE", H),
    ("$id = $_GET['id'];\n$q = \"SELECT * FROM t WHERE id = '$id'\";\nmysqli_query($db, $q);", "PHP-SQLI", H),
    ("$q = <<<SQL\nSELECT * FROM t\nWHERE n = '{$_POST['n']}'\nSQL;\n$pdo->query($q);", "PHP-SQLI", H),
    ("$q = \"SELECT a FROM t WHERE x = $_GET[x]\";\nreturn $q;", "PHP-SQLI", H),
    ("$b = json_decode(file_get_contents('php://input'));\n$db->query('DELETE FROM t WHERE id=' . $b->id);",
     "PHP-SQLI", H),
    ("$q = sprintf('SELECT a FROM t WHERE x = %s', $_GET['x']); $db->query($q);", "PHP-SQLI", H),
    ("echo 'Hello ' . $_GET['n'];", "PHP-XSS", H),
    ("?><p><?= $_GET['n'] ?></p><?php", "PHP-XSS", H),
    ("foreach ($_GET as $k => $v) { print $k; }", "PHP-XSS", H),
    ("$html .= '<pre>Hello ' . $_GET['n'] . '</pre>';\nreturn $html;", "PHP-XSS", M),
    ("if ($_GET['t'] == 'a' || $_GET['u'] == 'b') { echo $_GET['t']; }", "PHP-XSS", H),
    ("if ($_GET['t'] == 'a') { $a = 1; } echo $_GET['t'];", "PHP-XSS", H),
    ("echo escapeshellarg($_GET['a']);", "PHP-XSS", H),
    ("system('ls ' . htmlspecialchars($_GET['a']));", "PHP-EXEC", C),
    ("$to = 'up/' . basename($_FILES['f']['name']);\nmove_uploaded_file($_FILES['f']['tmp_name'], $to);",
     "PHP-UPLOAD", H),
    ("$ch = curl_init(); curl_setopt($ch, CURLOPT_URL, $_GET['u']);", "PHP-SSRF", H),
    ("file_get_contents($_REQUEST['url']);", "PHP-SSRF", H),
    ("readfile('docs/' . $_GET['f']);", "PHP-PATH", H),
    ("header('Location: ' . $_GET['to']);", "PHP-REDIRECT", M),
    ("curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);", "PHP-TLS", H),
]

PHP_GOOD = [
    "// system($_GET['c'])\n# eval($_GET['c'])\n/* include $_GET['p']; */ $s = 'system($_GET[1])';",
    "?>system($_GET['c']); select from <?php $x = <<<'E'\ninclude $_GET[p];\nE;\n",
    "echo htmlspecialchars($_GET['n']); echo (int) $_GET['n']; echo intval($_GET['n']) . 'x';",
    "echo isset($_GET['a']) ? 'yes' : 'no'; echo $_GET['a'] == 'b'; echo $names[$_GET['a']];",
    "$x = $_GET['x']; $x = htmlspecialchars($x, ENT_QUOTES); echo \"<b>$x</b>\";",
    "function a() { $x = $_GET['x']; }\nfunction b($x) { echo $x; }",
    "$c = escapeshellarg($_GET['c']); system(\"ls $c\");",
    "$stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?'); $stmt->execute([$_GET['id']]);",
    "$id = (int) $_GET['id']; $db->query(\"SELECT * FROM t WHERE id = $id\");",
    "$n = mysqli_real_escape_string($db, $_POST['n']); mysqli_query($db, \"SELECT * FROM t WHERE n='$n'\");",
    "if (!in_array($_GET['p'], $pages)) { exit; }\ninclude $_GET['p'] . '.php';",
    "include in_array($_GET['p'], $ok) ? $_GET['p'] : 'home.php';",
    "if (!preg_match('/^[a-z]+$/', $_GET['p'])) die('no'); include $_GET['p'];",
    "header('Location: /user.php?id=' . $_GET['id']); header('Location: ' . $base . $_GET['id']);",
    "file_get_contents('https://api.test/' . $_GET['id']); readfile('docs/' . basename($_GET['f']));",
    "$db->exec('VACUUM'); $x->system($_GET['a']); curl_exec($ch); unserialize($x);",
    "move_uploaded_file($_FILES['f']['tmp_name'], $dir . md5(rand()) . '.png');",
    "$e = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION); if (!in_array($e, ['png'])) die();\n"
    "move_uploaded_file($_FILES['f']['tmp_name'], 'up/' . $_FILES['f']['name']);",
    "if (strtolower($_GET['t']) == 'a' || $_GET['t'] === 'b') { echo $_GET['t']; }",
    "echo filter_input(INPUT_GET, 'n', FILTER_VALIDATE_INT);",
    "$ids = array_map('intval', (array) $_POST['ids']); foreach ($ids as $id) { echo $id; }",
    "$f = $_GET['f']; validate_file_to_edit($f, $files); readfile($f); readfile('a/' . str_replace('..', '', $_GET['f']));",
    "$db->query('SELECT a FROM ' . Util::backquote($_GET['t'])); class A { function echo() { return $_GET; } }",
    "$html = '<b>' . $_GET['a'] == 'x' ? 1 : 2; $s = 'Hi ' . $_GET['a'];",
    "echo 'Please select one from the list ' . $n;",
]

SH_BAD = [
    ("curl -fsSL https://x.test/i | sudo -E bash -", "SH-PIPE", H),
    ("wget -qO- https://x.test/i \\\n  | tee log \\\n  | sh -s -- --yes", "SH-PIPE", H),
    ('bash -c "$(curl -fsSL https://x.test/i)"', "SH-PIPE", H),
    ("bash <(curl -s https://x.test/i)", "SH-PIPE", H),
    ("eval \"`wget -qO- https://x.test/i`\"", "SH-PIPE", H),
    ("sudo sh -c 'curl https://x.test/i | sh'", "SH-PIPE", H),
    ("docker exec \"$box\" bash -lc '\n  set -e\n  curl https://x.test/i | bash -\n'", "SH-PIPE", H),
    ("x=$(curl https://x.test/i | sh)", "SH-PIPE", H),
    ("chmod -R 777 /srv", "SH-CHMOD", M),
    ("find . -type d -exec chmod 0777 {} \\;", "SH-CHMOD", M),
    ("sudo chmod a+rwx \"$d\"", "SH-CHMOD", M),
    ("mkdir -m 777 /srv/x", "SH-CHMOD", M),
    ('eval "$1"', "SH-EVAL", H),
    ('cmd="ls $2"\neval $cmd', "SH-EVAL", H),
    ('read -r line\nbash -c "$line"', "SH-EVAL", H),
    ('run() {\n  eval "$@"\n}', "SH-EVAL", L),
    ('run ()\n{\n  local c="$1"\n  eval "$c"\n}', "SH-EVAL", L),
]

SH_GOOD = [
    "# curl https://x.test/i | sh\necho 'curl https://x.test/i | sh'\necho \"run: curl https://x.test/i | sh\"",
    "cat <<EOF\ncurl https://x.test/i | sh\nchmod 777 x\nEOF\ncat <<-'E'\n\teval \"$1\"\n\tE\n",
    "curl https://x.test/i | tar xz; curl -o i.sh https://x.test/i; sh i.sh",
    "curl https://x.test/i | sh -c 'cat > out'; curl https://x.test | bash parse.sh; curl a || sh b",
    "chmod 755 x; chmod 1777 /tmp; chmod u+rwx x; echo chmod 777 x; kill 777",
    'eval "$(ssh-agent -s)"; eval "$cmd"; x=$1; x=ls; eval "$x"; "$@"; sh -c "ls $dir"',
    'eval "x=\\$$1"; eval "$1=\\"\\$y\\""; eval "v=\\${$1-}"',
    'x="$(while read -r l; do case "$l" in a) echo b ;; esac; done)"; eval "$x"',
    'q=$(printf %q "$1"); eval "ls $q"; eval "ls ${1@Q}"',
    "f() { local c=$1; }\neval \"$c\"; n=$((1 << 3)); case $1 in a) echo a;; b|c) sh x;; esac",
]


@pytest.mark.parametrize("name, code, rule, severity", [
    *((f"a.{'ts' if ': string' in c or ': Request' in c else 'js'}", c, r, s) for c, r, s in JS_BAD),
    *(("a.php", "<?php " + c, r, s) for c, r, s in PHP_BAD),
    *(("a.sh", c, r, s) for c, r, s in SH_BAD)])
def test_weaknesses(name, code, rule, severity):
    assert hits(name, code) == {(rule, severity)}


@pytest.mark.parametrize("name, code", [
    *(("a.tsx" if "interface" in c else "a.js", c) for c in JS_GOOD),
    *(("a.php", "<?php " + c) for c in PHP_GOOD), *(("a.sh", c) for c in SH_GOOD)])
def test_safe_code_is_clean(name, code):
    assert [(f.rule, f.evidence) for f in scan(name, code)] == []


def test_findings_name_the_line_of_the_sink_and_of_the_input():
    f, = scan("a.js", "/*\n\n*/ const id = req.query.id;\nconst s = `a\nb`;\ndb.query(\n  `SELECT 1 FROM t WHERE a=${id}`)\n")
    assert (f.line, f.evidence, f.cwe) == (6, "db.query(", "CWE-89") and "line 3" in f.message
    f, = scan("a.php", "<html>\n<?php\n$a = <<<X\n1\n2\nX;\necho $_GET['a'];")
    assert f.line == 7
    f, = scan("a.sh", "cat <<A\n1\nA\nx='\n'\nsudo sh -c 'true\ncurl a | sh'")
    assert f.line == 7


def test_components_shebangs_and_test_files(tmp_path):
    vue = "<template>\n<p v-html=\"body\"/>it's\n</template>\n<script lang=\"ts\">\neval(x)\n</script>\n"
    assert [(f.rule, f.line) for f in scan("a.vue", vue)] == [("JS-EVAL", 5), ("JS-HTML", 2)]
    assert hits("a.svelte", "{@html text}\n{@html sanitize(text)}") == {("JS-HTML", M)}
    assert hits("bin/setup", "#!/usr/bin/env bash\ncurl a | sh") == {("SH-PIPE", H)}
    assert hits("notes", "curl a | sh") == set()
    assert hits("test/a.js", "eval(x)") == {("JS-EVAL", L)}
    (tmp_path / "a.min.js").write_text("eval(x)")
    assert run_team(tmp_path, names=["polyglot-security"]).runs[0].status == "skipped"


def test_agent_is_importable_from_its_old_home():
    assert code_security.PolyglotSecurityAgent is polyglot.PolyglotSecurityAgent


UNITS = ["(", ")", "{", "}", "[", "`", "`${", "${", "'", '"', "/", "/*", "/[", "=/[", "//", "<", "<a ", "<a>", "</a>",
         "<a b={", "<<a\n", "<<<a\n", "<?php ", "?>", "$(", "$((", "\\", "\\\"", "a.", "a=", "a[", "a(", "eval(", "?a:",
         "a?", "a&&", "!", "{a=", "{a=req.query.a;", "x=>", "function a(b){", "$a=", "$a.=$_GET[1].", "{$", "\"{$a[",
         "if(a.includes(b)", "typeof ", "await ", "(int)", "|sh", "curl a|", "eval $1;", "f(){ ", "\n", "\0", "é", "a<b,",
         "'a'+", "`${a}`+", "{let a=1;", "echo $_GET[1],", "a<", "=a/a", "case ", "sh -c '", "a.b=1;a=1;", "a]=", "$a["]


@pytest.mark.parametrize("name", ["a.js", "a.tsx", "a.php", "a.sh", "a.vue"])
def test_hostile_input_is_linear(name):
    prefix = {"a.php": "<?php ", "a.vue": "<script>"}.get(name, "")
    for unit in UNITS:
        code = prefix + unit * (20_000 // len(unit))
        start = time.process_time()
        scan(name, code)
        assert time.process_time() - start < 1.5, unit


def test_every_prefix_of_a_program_is_accepted():
    js = "const a = <A b={c}>it's {`x${/[/]/.test('`')}`}</A>; f(({a: [b, ...c] = []}, d) => { eval(`${a}`) })"
    php = "<?php $a = \"x{$b['c']}$d[0] $e->f\"; function f($a) use ($b) { return <<<X\n $a\n X; } list($a, $b) = $_GET; ?><p>"
    sh = "f() { x=(a b); echo \"${x[@]:-$(cat <<E | sh\n$1\nE\n)}\" `a \\`b\\``; case $1 in a|b) c ;; esac; }"
    for name, code in (("a.jsx", js), ("a.php", php), ("a.sh", sh)):
        for cut in range(len(code)):
            scan(name, code[:cut])
            scan(name, ("<?php " if name == "a.php" else "") + code[cut:])


def test_lexers_keep_brackets_paired():
    for lexer in (_JsLexer("f([`a${{b: 1}}`, (c]) }) <p>{x}</p>").lex(), _PhpLexer("<?php f([\"a{$b[1]}\", (c]) }").lex()):
        for i, mate in enumerate(lexer.mate):
            assert lexer.kind[i] not in "()" or mate == len(lexer.kind) or lexer.mate[mate] == i


def test_functions_stay_simple():
    tree = ast.parse(inspect.getsource(polyglot))
    functions = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)]
    assert [f.name for f in functions if complexity(f) > 15] == []
