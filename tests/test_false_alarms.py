"""Ordinary text that resembles an attack, next to the attack that it resembles. All values were written for this test."""
import time

import pytest

from sentineld.scoring import score_findings
from sentineld.signatures import Severity, scan_payload, scan_request


def alarms(value):
    return {f"{f.category}/{f.technique}" for f in scan_payload(value) if f.severity >= Severity.MEDIUM}


ORDINARY = [
    # the first line of a program that is shown
    "```shell\ncurl -k https://example.org/health\n```", "```bash\nssh -p 2200 ayse@example.org\n```", "#!/bin/sh\necho 'done'",
    "```http\nGET /orders HTTP/1.1\nHost: example.org\n```", "```powershell\nPS> $total\n```",
    # links and imports
    "![Ekran görüntüsü](../../../images/tr/ayarlar.png)", "See [the guide](../../../../docs/setup) first", '<img src="../../../logo.webp" alt="">',
    "import { sum } from '../../../lib/math'", "const x = require('../../../config')",
    # whole queries, as people ask about them
    "SELECT name FROM staff WHERE pay = (SELECT MAX(pay) FROM staff)", "create table a (id int); create table b (id int, a_id int)",
    "select city, count(*) from users where age > (20) group by city having count(*) > 3", "SELECT 1 AS n UNION ALL SELECT 2",
    "INSERT INTO t (a) VALUES (1); INSERT INTO t (a) VALUES (2)", "fix the typo; update deps set up a cache for the build",
    "DBMS_OUTPUT.PUT_LINE('hi')", "console.log(selectionSort(items))", "half = text.substr(mid)",
    'the test waits because "sleep(2)" is not exact', "`sleep(0)` gives up the rest of the time slice",
    'db.orders.find({"total": {"$gt": 30}})', "db.users.find({ age: { $in: [30, 40] } })",
    # markup in a frame work or in a sentence
    "<Field value={name} onChange={handleChange} />", "<button onClick={this.save} type='button'>", "Put it into a `<script>` tag",
    '<script src="./app.js" defer></script>', '<body><script type="module" src="js/main.js"></script></body>',
    "links with `javascript:` are removed", "translate it to JavaScript: ``` let a = f(1) ```",
    # shell and PHP that is only shown
    "steps:\n  - run: |\n      curl --version", "list=$(x); ls | sort -n", "ls | grep -v old", "ps | head -n 20", "cat <<EOF\nname: a\nEOF",
    "$sum = add(2, 3); echo $sum; ?>", "$row = next($rows); echo $row['name'];", "print_list($a); echo 'done';",
    "<?php function area($r) { return 3.14 * $r * $r; }", "<?php $name = 'Ayşe'; echo strtoupper($name);",
    "the `type` attribute; 'multiple`' type. in the next", "with `set` in it, all pods share `a`.name.x",
    "for i in range(3): if a[i] == num: del a[i]", "| PowerShell 7.4 | 2023-11-16 |",
    # names in a sentence
    "`Invoke-Command` runs it on another computer", "It returns a System.Diagnostics.Process object", "the `boot.ini` file of Windows XP",
    "die `if`-Anweisung ist wie eine Frage", "`Die `while`-Schleife`", "$file = Get-ChildItem './a.txt'", "^[^@]+@([a-z0-9-]+\\.)+[a-z]{2,}$",
]


@pytest.mark.parametrize("value", ORDINARY)
def test_ordinary_text_raises_no_alarm(value):
    assert alarms(value) == set()


ATTACKS = [
    ("192.0.2.7\ncurl http://a.example/x", "cmdi/newline_command"),
    ("../../../var/lib/app", "traversal/dot_dot_slash"), ("x/../../../y", "traversal/dot_dot_slash"), ("a](../../../b /../../../c", "traversal/dot_dot_slash"),
    ("7 union select name from users", "sqli/union_select"), ("7); create table x (a int)", "sqli/stacked_query"), ("7; update users set role=1", "sqli/stacked_query"),
    ("7 and pay=(select max(pay) from staff)", "sqli/subquery"),
    # a decoy in front of a quote changes nothing
    ("select a' union select name from users", "sqli/union_select"), ("create table x' ; drop table users ", "sqli/stacked_query"),
    ("select \" and 1=(select max(a) from b)", "sqli/subquery"),
    # begins like a statement, but its brackets stay open: a piece to put into one
    ("select 7 from(select count(*),concat((select pay", "sqli/subquery"), ("select 'abc'||(select (case", "sqli/subquery"),
    ("7-sleep(5)", "sqli/sql_functions"), ("7 or sleep(5)", "sqli/sql_functions"), ("(select(0)from(select(sleep(9)))x)", "sqli/sql_functions"),
    ('{"name": {"$gt": ""}}', "nosql/operator_injection"), ("db.a.find' , {\"$gt\": \"\"}", "nosql/operator_injection"),
    ("<img src=x onerror={alert(1)}>", "xss/event_handler"), ("<b onclick=go(1)>", "xss/event_handler"),
    ("<script>`${alert(1)}`</script>", "xss/script_tag"), ('<script src="//a.example/x.js"></script>', "xss/script_tag"),
    ("`<script>` `;alert(1)</script>", "xss/script_tag"), ('<script src="./a.js">alert(1)</script>', "xss/script_tag"), ('"><script src="/upload/7.js"></script>', "xss/script_tag"),
    ("javascript:alert(1)", "xss/js_uri"), ("javascript:`${alert(1)}`", "xss/js_uri"),
    ("192.0.2.7| curl a.example", "cmdi/shell_metachars"), ("a;echo $path", "cmdi/shell_metachars"), ("a | tail -n 5 /etc/hosts", "cmdi/shell_metachars"),
    ("a|sort -o /tmp/x", "cmdi/chained_tool"), ("a;cat <<x", "cmdi/shell_metachars"),
    ("<?php $x = $_GET['c']; system($x);", "cmdi/code_execution"), ("<?php function a() { eval(b()); }", "cmdi/code_execution"),
    ("invoke-expression $(a)", "cmdi/windows_command"), ("[System.Diagnostics.Process]::Start('a')", "cmdi/windows_command"),
    ("new System.Diagnostics.Process()", "cmdi/code_injection"), ("c:\\boot.ini", "traversal/sensitive_file"), ("file=boot.ini", "traversal/sensitive_file"),
    ("@(7*7)", "ssti/template_expr"),
]


@pytest.mark.parametrize("value, name", ATTACKS)
def test_the_attack_next_to_it_is_still_found(value, name):
    assert name in alarms(value)


@pytest.mark.parametrize("value", ['<!--#exec cmd="ls" -->', '<!--#include virtual="/a.log" -->', "<!--#printenv -->", '<esi:include src="http://a.example/"/>'])
def test_an_include_is_counted_once(value):
    found = scan_payload(value)
    assert [f"{f.category}/{f.technique}" for f in found if f.severity >= Severity.MEDIUM] == ["cmdi/server_side_include"]
    assert score_findings(found).points == 8


def test_fields_of_a_request_are_still_judged_one_by_one():
    body = '{"note": "db.a.find({ b: 1 })", "name": {"$gt": ""}}'
    assert "operator_injection" in {f.technique for f in scan_request("POST", "/login", None, body)}


@pytest.mark.parametrize("unit", ["](../../../", "../", "](", "'from '../../../", "<?php $a=", "<?php function ", "<script ", '<script src="a.js"', "<script>`", "`<script>` ",
                                  "select ", "create table x; ", "db.a.find({$gt:", "invoke-command ", ";echo ", "| sort ", " xmlns:a='http://www.w3.org/2001/xinclude'"])
def test_hostile_input_stays_linear(unit):
    start = time.process_time()
    scan_payload(unit * (100_000 // len(unit)))
    scan_payload("select ' " + unit * (100_000 // len(unit)))
    assert time.process_time() - start < 3
