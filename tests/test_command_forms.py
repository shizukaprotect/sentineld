"""Short commands in telling places, tools after a separator, and parameters made for commands."""
import time
from urllib.parse import quote

import pytest

from sentineld import Severity, scan_request


def found(target, body=None):
    return {f.technique for f in scan_request("GET", target, None, body) if f.category == "cmdi" and f.severity >= Severity.MEDIUM}


ATTACKS = [
    # nothing else fits there
    ("192.0.2.1||id", "chained_command"), ("192.0.2.1&ver", "chained_command"), ("192.0.2.1;uptime", "chained_command"),
    ("192.0.2.1 | echo k7", "chained_command"), ("a&&whoami", "shell_metachars"), ("a||id||", "chained_command"), ("a;(id)", "chained_command"),
    ("a&&{ id; }", "chained_command"), ("\"|id|\"", "chained_command"), ("a';ls;'", "chained_command"), ("a;id #", "chained_command"),
    ("a;who 2>&1", "chained_command"), ("$(`date`)", "chained_command"),
    # system tools
    ("a;dig k7.example.com", "chained_tool"), ("a|openssl s_client -connect b.example:443", "chained_tool"), ("a;sudo -l", "chained_tool"),
    ("a;grep key /etc/app/a", "chained_tool"), ("a;export K=1", "chained_tool"), ("a;shutdown -r now", "chained_tool"),
    ("a;which ncat", "chained_tool"), ("a;[ -r /etc/hosts ]", "chained_tool"), ("a;. /tmp/k", "chained_tool"), ("a;python3 k7.py", "chained_tool"),
    ("a|./k7.sh", "chained_tool"), ("a;/tmp/k7", "chained_tool"), ("a;cd /tmp", "chained_tool"), ("a;tftp -g 192.0.2.1", "chained_tool"),
    ("a|head index.php", "chained_tool"),
    # Windows
    ("a&ping -n 3 192.0.2.1", "windows_command"), ("a&timeout /t 9", "windows_command"), ("a&dir c:\\", "windows_command"),
    ("a|net user", "windows_command"), ("a&net user k7 x /add", "windows_command"), ("a&sc query", "windows_command"),
    ("a&netsh advfirewall show allprofiles", "windows_command"), ("a&echo %USERNAME%", "windows_command"), ("a;Get-Process", "windows_command"),
    ("a;gci c:\\", "windows_command"), ("a;$env:USERNAME", "windows_command"), ("[Diagnostics.Process]::Start('a')", "windows_command"),
    ("&(gcm wh*)", "windows_command"), ("tasklist /v", "windows_command"),
    # other ways in
    ("<!--#printenv -->", "server_side_include"), ('<esi:include src="http://a.example/"/>', "server_side_include"),
    ('<!--#exec cmd="ls" -->', "server_side_include"), ('<!--#include virtual="/etc/hosts" -->', "server_side_include"),
    ("a\\nid\\n", "escaped_newline"), ("\\r\\n/bin/ls", "escaped_newline"), ("\\nsleep 5", "escaped_newline"),
    ("{${sleep(9)}}", "code_execution"), ("a'.phpinfo().'", "code_execution"), ("a';echo md5(7);'", "code_execution"),
    ("--post-file=/srv/k7/a", "argument_injection"), ("-output /var/www/k7", "argument_injection"),
]


@pytest.mark.parametrize("value, technique", ATTACKS)
def test_attack(value, technique):
    assert technique in found("/tool?a=1&host=" + quote(value, safe="") + "&b=2")
    assert technique in found("/tool", "a=1&host=" + quote(value, safe=""))


@pytest.mark.parametrize("query", [
    "cmd=id", "cmd=whoami+/priv", "exec=uname+-a", "command=dir", "run=lsblk", "a[cmd]=pwd", "sys_cmd=ls+-la", "cmd=sleep+5", "cmd=echo+k7",
    "cmd=net+user", "exec=bash",
])
def test_parameter_for_commands(query):
    assert "command_parameter" in found("/tool?a=1&" + query)
    assert "command_parameter" in found("/tool", "a=1&" + query)


def test_parameter_for_commands_in_json():
    assert "command_parameter" in found("/tool", '{"a": 1, "command": "id"}')
    assert "command_parameter" in found("/tool", '{"command": "sh", "args": ["-c", "a"]}')


def test_filter_that_names_a_php_function():
    assert "code_execution" in found("/index.php?filter[]=system&data=a")
    assert "code_execution" not in found("/index.php?filter[]=price&theme=system")


@pytest.mark.parametrize("target", [
    # file managers, players and dashboards use such names too
    "/connector.php?cmd=ls&target=l1_a", "/connector.php?cmd=open&target=l1_a", "/connector.php?cmd=rm&targets[]=l1_a", "/api?cmd=ping",
    "/api?command=getUserList", "/api?exec=true", "/api?run=daily", "/api?shell=bash", "/api?command=start&id=5", "/race?run=5k",
    "/ping?ip=192.0.2.1&id=4", "/ping?ip=192.0.2.1&date=today", "/a?x=1&id", "/list?ip=192.0.2.1;192.0.2.2", "/a?theme=system",
    "/list?tags=art;history", "/list?tags=who;what;where", "/list?fields=id;name", "/list?fields=name|id", "/list?sort=load;uptime",
])
def test_ordinary_requests_stay_quiet(target):
    assert not found(target)


@pytest.mark.parametrize("text", [
    "The table | 192.0.2.1 | host | up |", "R&D; dig deeper (id) next", "Wait; who is it?", "red;blue;green", "a cat || a dog",
    "Fishing & the net, user groups", "Rock & roll; more history", "if (a && id) { go(); }", "Set $env:PATH before you start",
    "the reboot; then the sequel", "run it; sort by date", "Shut it down; reboot later", "cut & paste, copy & move", "echo; the sound of silence",
    "Pazartesi; saat 5'te, kim gelir?", "kedi || köpek", "C:\\new\\notes", "\\nabla f = 0", "first line\\nsecond line", "\\nid is the column name here",
    "<!-- #include the header here -->", "Total: ${total(items)}", "`${name(1)}` in a template", "it's 5; echo that", "'a' . 'b'",
    "--output=result.txt", "npm test && node app.js", "git clone a && cd a && make", "[convert] the file", "export default a; export const b = 1",
    "which python version do I have", "sleep 8 hours", "net user growth", "ipconfig nedir", "Süt; ekmek; peynir",
])
def test_ordinary_text(text):
    assert not found("/ara?q=" + quote(text, safe=""))
    assert not found("/note", "text=" + quote(text, safe=""))


@pytest.mark.parametrize("unit", [
    "1.1.1.1;", "1.1.1.1;id", "1.1.1.1 ", "=a", "=a||id", "=a;(", "=a;(id ", "='", "=a';id", "|id #", ";id ", "$(`", "; grep a", "|grep a /etc", ";awk ",
    ";python a", ";./a", ";./a.sh", ";/tmp/a", ";head a", "; cd ", "|net user a", "&net user /", "=net user a", "&dir ", "[convert]::", "$env:a", ";gci ",
    "&cmd=", "&cmd=ls -a", "&a_cmd", "&a.", "&cmd[", '{"cmd":"', "&cmd=id -a", "<!--#exec ", "<!-- ", "=a\\n", "=\\nid ", "\\n", "${print(", "a';", "';echo ",
    "=--output=/etc/", "filter[a]=",
])
def test_hostile_input_stays_linear(unit):
    start = time.perf_counter()
    for before in ("", "="):
        scan_request("GET", before + unit * (100_000 // len(unit)))
    assert time.perf_counter() - start < 5
