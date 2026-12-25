import io
import json
import time

import pytest

from sentineld import Severity, scan_response
from sentineld.cli import main

KEY_DATA = "\n".join(["Qk9HVVM" * 9] * 3)               # not a key


def pem(kind="", headers=""):
    return f"-----BEGIN {kind}PRIVATE" + f" KEY-----\n{headers}{KEY_DATA}\n-----END {kind}PRIVATE" + " KEY-----\n"


def leaks(body, minimum=Severity.MEDIUM):
    return {f.technique for f in scan_response(body) if f.severity >= minimum}


PYTHON = 'Traceback (most recent call last):\n  File "/srv/shop/app.py", line 7, in cart\n    total()\nKeyError: 3\n'
JAVA = "java.lang.IllegalStateException: no cart\n\tat org.example.shop.Cart.total(Cart.java:41)\n\tat java.base/java.lang.Thread.run(Thread.java:840)\n"
NODE = "TypeError: cart is null\n    at total (/srv/shop/cart.js:12:9)\n    at node:internal/main/run_main_module:28:49\n"


@pytest.mark.parametrize("body, technique", [
    ("near 'x'; it corresponds to your MariaDB server version, line 1", "db_error"),
    ("Error: SQLSTATE[42S02]: no such table", "db_error"),
    ("ORA-01756: string not terminated", "db_error"),
    ('ERROR:  bad thing at "x"\nLINE 1: SELECT * FROM x', "db_error"),
    ("sqlite3.OperationalError: no such column: x", "db_error"),
    ("Msg 105, Level 15, State 1, Line 1", "db_error"),
    ("Incorrect syntax near 'x'.", "db_error"),
    ("Microsoft.Data.Sqlite.SqliteException (0x80004005)", "db_error"),
    ("org.h2.jdbc.JdbcSQLDataException: broken", "db_error"),
    ("MongoServerError: unknown operator", "db_error"),
    ("<b>Warning</b>:  mysqli_query(): gone", "db_error"),
    (PYTHON, "stack_trace"),
    (PYTHON.replace('"', "&quot;").join(["<html><pre>", "</pre></html>"]), "stack_trace"),
    (JAVA, "stack_trace"),
    (json.dumps({"status": 500, "trace": JAVA}), "stack_trace"),
    (NODE, "stack_trace"),
    ("   at Shop.Cart.Total(Int32 id) in C:\\src\\shop\\Cart.cs:line 12", "stack_trace"),
    ("[NullReferenceException (0x80004003)]: Object", "stack_trace"),
    ("<br />\n<b>Warning</b>:  Undefined variable $x in <b>/var/www/shop.php</b> on line <b>9</b><br />", "stack_trace"),
    ("PHP Fatal error: Uncaught Error in /var/www/shop.php on line 9", "stack_trace"),
    ("#0 /var/www/shop.php(9): cart()", "stack_trace"),
    ("/srv/shop/cart.rb:12:in `total': no cart (RuntimeError)", "stack_trace"),
    ("panic: no cart\n\ngoroutine 1 [running]:\nmain.main()\n\t/srv/a.go:3", "stack_trace"),
    ("no cart at /srv/shop/cart.pl line 4.", "stack_trace"),
    ("thread 'main' panicked at src/main.rs:2:5:", "stack_trace"),
    ("<title>KeyError: 3 // Werkzeug Debugger</title>", "debug_page"),
    ("<title>PHP 8.4.1 - phpinfo()</title>", "debug_page"),
    ("<html><head><title>Index of /backup/</title></head>", "directory_listing"),
    ("<title>Directory listing for /</title>", "directory_listing"),
    ('<A HREF="/">[To Parent Directory]</A><br>', "directory_listing"),
    ('<?xml version="1.0"?><ListBucketResult xmlns="http://a.example/">', "directory_listing"),
    ("<?php\n$db = connect();", "source_code"),
    ("<html><h1><?= $title ?></h1></html>", "source_code"),
    ('<%@ page import="java.util.*" %>', "source_code"),
    ("#!/usr/bin/env python3\nimport os", "source_code"),
    ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<?php\r\necho 1;", "source_code"),
])
def test_leak(body, technique):
    assert technique in leaks(body)
    assert technique in leaks(body.encode())


@pytest.mark.parametrize("body", [
    "", "<h1>404 Not Found</h1>", '{"error": "invalid request"}',
    "A traceback (most recent call last) lists the calls that led to an error.",
    "Oracle numbers its errors, for instance ORA-00942.",
    "Read the error in your SQL query and look near line 1.",
    "Error at line 12: at least one item (see cart.js) is missing",
    "Warning: the shop closes at 5 in the evening, please wait in line 3",
    "TypeError: x is null\n    at total (https://shop.example/cart.js:12:9)",       # a script in the browser
    "<title>Index of terms</title>", "Index of /backup in our manual",
    '<?xml version="1.0"?>\n<feed/>',
    "PEM files start with -----BEGIN PRIVATE" + " KEY----- and then the data",
    "-----BEGIN PRIVATE" + " KEY-----\n...\n-----END PRIVATE" + " KEY-----",
])
def test_ordinary_page(body):
    assert leaks(body, Severity.INFO) == set()


@pytest.mark.parametrize("sample", ["```\n{}\n```", "<pre><code class='x'>{}</code></pre>", '<div class="highlight"><pre>{}</pre></div>'])
@pytest.mark.parametrize("body", [PYTHON, JAVA, NODE, "ORA-01756: string not terminated", "x <?php echo 1;"])
def test_code_sample_is_low(sample, body):
    page = "<p>Example</p>" + sample.format(body)
    assert leaks(page) == set() and leaks(page, Severity.LOW)
    assert leaks(page + "\n" + body)                    # the real one after it still counts


def test_unclosed_code_sample_hides_nothing():
    assert leaks("``` <code> `\n" + PYTHON) == {"stack_trace"}


@pytest.mark.parametrize("body, severity", [
    (pem(), Severity.CRITICAL), (pem("RSA "), Severity.CRITICAL), (pem("ENCRYPTED "), Severity.HIGH),
    (pem("RSA ", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\n"), Severity.HIGH),
    (json.dumps({"key": pem("EC ")}), Severity.CRITICAL), ("```\n" + pem() + "```", Severity.CRITICAL)])
def test_private_key_is_reported_but_never_shown(body, severity):
    found, = scan_response(body)
    assert (found.technique, found.severity) == ("private_key", severity)
    assert "Qk9H" not in str(vars(found))


def test_command(tmp_path, capsys, monkeypatch):
    page = tmp_path / "page.html"
    page.write_bytes(b"<title>Index of /a</title>\xff")
    assert main(["response", str(page), "--json"]) == 1
    assert json.loads(capsys.readouterr().out)[0]["technique"] == "directory_listing"
    assert main(["response", str(page), "--min-severity", "HIGH"]) == 0
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(PYTHON.encode())))
    assert main(["response", "-"]) == 1
    page.write_bytes(b"\x1f\x8b\x08\x00")
    assert main(["response", str(page)]) == 2
    assert "gzip" in capsys.readouterr().err


@pytest.mark.parametrize("unit", [
    "<code>", "<pre class=highlight>", "`", "`a", "```", "\u0130`", "/", "/a.rb:1", "at ", "at a.", "at a/", "at a.a(", "at a(b) in /",
    "Warning: ", " in /", "Warning: a in /b", "[Microsoft][", "ERROR: ", "ERROR: a\n", "<title>", "<title>index of ", '<a href="',
    "<?", "<%@ page a", "#0 /a(1", "goroutine 1 [a", "thread 'a", " at /a", "Traceback (most recent call last): ",
    "-----BEGIN PRIVATE" + " KEY-----\n", "-----BEGIN PRIVATE" + " KEY-----A: b\n", "A: ", "&#", "&lt;", " ", "\n", "com.mysql.a.",
    "[aException (0x", "PG::A", "SQLITE_", '{"', '["', "PuTTY-User-Key-File-2: a\n", "at async a [as ", "at \\", "file:",
])
def test_hostile_input_cannot_stall_the_scanner(unit):
    start = time.perf_counter()
    scan_response(unit * (200_000 // len(unit)))
    assert time.perf_counter() - start < 2
