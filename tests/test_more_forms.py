"""Forms of attacks that were missed before, with values written for this test."""
import base64
import pickle
import time

import pytest

from sentineld.signatures import Severity, scan_payload, scan_request


def found(value):
    return {(f.category, f.technique) for f in scan_payload(value) if f.severity >= Severity.MEDIUM}


@pytest.mark.parametrize("value, name", [
    ("<scrscriptipt src=x>", ("xss", "script_tag")), ("<img src=javascrscriptipt:x>", ("xss", "script_tag")), ("<script>+-1-+-+alert(7)", ("xss", "script_tag")),
    ('<svg:animate attributeName="onload" to="x">', ("xss", "svg_vector")), ('<set attributename=href to="x"/>', ("xss", "svg_vector")),
    ("top['al'+'ert'](7)", ("xss", "indirect_call")), ("x='java'+''+'scr'+'ipt:y'", ("xss", "indirect_call")), ("(![]+[])[+!+[]]+(!![]+[])[+[]]", ("xss", "indirect_call")),
    ("alert(/found/)", ("xss", "dom_proof")), ("alert(/found/.source)", ("xss", "dom_proof")),
    ('";document.write("x', ("xss", "js_breakout")), ("';location='//a.example", ("xss", "js_breakout")), ('";document.title=7//', ("xss", "js_breakout")),
    ("left:expression(alert(7))", ("xss", "html_injection")), ('<link rel="import" href="x">', ("xss", "html_injection")), ('<x ev:event="load">', ("xss", "html_injection")),
    ("<body onload!#$%&()*=alert(7)>", ("xss", "event_handler")), ("&amp;lt;img src=x onerror=alert(7)&amp;gt;", ("xss", "event_handler")),
    ("7;$(id|base64)", ("cmdi", "command_substitution")), ("${SHELL} -c x", ("cmdi", "command_substitution")), ("a`sleep 7`", ("cmdi", "command_substitution")),
    ("a|ls|", ("cmdi", "chained_command")), ("a&sleep 7&", ("cmdi", "chained_command")), ("a;reboot", ("cmdi", "chained_command")),
    ("a;expr 7 \\* 6", ("cmdi", "chained_command")), ("/usr/bin/id", ("cmdi", "command_value")), ('{"entrypoint":"curl a.example"}', ("cmdi", "command_parameter")),
    ("{if:1)print(md5(7));if(1}", ("cmdi", "code_injection")),
    ("/./etc/./passwd", ("traversal", "sensitive_file")), ("f=etc/passwd", ("traversal", "sensitive_file")), ("../var/spool/cron/x", ("traversal", "dot_dot_slash")),
    ("..\\..\\inetpub\\x.dat", ("traversal", "dot_dot_slash")),
    ("/etc/php/8.3/fpm/php.ini", ("traversal", "server_file")), ("/srv/a/conf/httpd.conf", ("traversal", "server_file")), ("C:\\WINNT\\system32\\logfiles", ("traversal", "windows_file")),
    ("C:\\xampp\\htdocs\\", ("traversal", "windows_file")), ("/static/../settings.json", ("traversal", "path_climb")), ("/shop/index.php.bak", ("traversal", "private_file")),
    ("/index.php~", ("traversal", "private_file")), ("/backup.tar.gz", ("traversal", "private_file")), ("convert.iconv.UTF8.UTF16", ("traversal", "stream_wrapper")),
    (base64.b64encode(b'O:8:"Report":1:{s:1:"a";i:1;}').decode(), ("deser", "php_object")),
    (base64.b64encode(b'O:12:"Report\\Table":1:{s:1:"a";i:1;}').decode(), ("deser", "php_object")),
    (base64.b64encode(b"\0\1\0\0\0" + b"\xff" * 4 + b"\1\0\0\0\0").decode(), ("deser", "dotnet_object")),
    (base64.b64encode(pickle.dumps({"name": ["a", "b"]}, 4)).decode(), ("deser", "python_object")),
])
def test_found(value, name):
    assert name in found(value)


@pytest.mark.parametrize("value", [
    "Java and script", "it's 'fine' + 'good'", "'red' + 'blue'", "on top of 'al' and 'ert'", "He said \"no\" and location=home", "the set of attributes",
    "expression (see above)", "alert(message)", "rel=\"important\"", "a; ls is a command", "please reboot", "restart; reboot", "timeout 30", "a & b & c", "x&y=2",
    "/usr/bin/", "../lib/a", "../variables.md", "docs/../README.md", "/a/../b.html", "C:\\Users\\Ayşe\\Documents", "D:\\php notes.txt", "convert.py", "/index.php", "/backup",
    "/news/backup-your-phone.html", "entrypoint", "{if you like}", "Tzo and others", "[] [] ()", "a &amp;amp; b", "&amp;lt;b&amp;gt; is bold",
])
def test_ordinary_text(value):
    assert found(value) == set()


@pytest.mark.parametrize("header, value, category", [
    ("X-Forwarded-Path", '/"><script>alert(7)</script>', "xss"), ("Accept", "../../../../a", "traversal"), ("X-Name", "%3Cimg src=x onerror=alert(7)%3E", "xss"),
])
def test_other_headers(header, value, category):
    assert category in {f.category for f in scan_request("GET", "/", {header: value})}


def test_ordinary_headers():
    headers = {"Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8", "Sec-CH-UA": '"Chromium";v="140", "Not=A?Brand";v="24"', "If-None-Match": 'W/"5e-7"',
               "Link": "<https://a.example/x.css>; rel=preload", "X-Path": "../img/a.png", "Content-Disposition": "attachment; filename=\"%C3%A7ay..pdf\"",
               "Via": "1.1 proxy (squid <a.example>)", "Range": "bytes=0-1"}
    assert scan_request("GET", "/", headers) == []


@pytest.mark.parametrize("unit", ["scr<", "java<", "<script ", "<script>", "<set ", "<set attributename=", "'+'", "'a'+'a'", "'a'+''+", "![]", "![]+", "alert(/", "';", "';document.",
                                  "expression(", "<link ", "<a src=", "<a on", "<a onload!", "&amp;", "&amp;lt;", "=a`", "a;", "a|ls|", "{if:", "{if:a echo", "/./", "/etc/./", "../var/a",
                                  "../", "/a", "/a/", "/../a", "/a.php", "c:/php/", "convert.iconv.a", "tzo", "gasv", '"entrypoint":"curl '])
def test_hostile_input_stays_linear(unit):
    start = time.process_time()
    scan_payload(unit * (100_000 // len(unit)))
    scan_request("GET", "/" + unit * (30_000 // len(unit)), {"X-A": "<" + unit * (30_000 // len(unit))})
    assert time.process_time() - start < 4
