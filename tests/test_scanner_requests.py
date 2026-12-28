"""Forms that vulnerability scanners send, each next to ordinary requests that resemble it."""
import base64
import time
from urllib.parse import quote

import pytest

from sentineld import Severity, scan_request
from sentineld.log_analyzer import LogAnalyzer


def found(target):
    return {(f.category, f.technique) for f in scan_request("GET", target) if f.severity >= Severity.MEDIUM}


@pytest.mark.parametrize("target, category, technique", [
    ("/fetch?u=http://a1b2c3.oast.fun", "ssrf", "callback_host"),
    ("/fetch?u=a1b2c3.oastify.com", "ssrf", "callback_host"),
    ("/fetch?u=https%3A%2F%2Fx.interact.sh%2Fa", "ssrf", "callback_host"),
    ("/static/../../../../etc/hostname", "traversal", "path_climb"),
    ("/a/..;/..;/manager/status", "traversal", "path_climb"),
    ("/download?file=wp-config.php", "traversal", "private_file"),
    ("/@fs/etc/hostname?raw", "traversal", "private_file"),
    ("/@fs/C:/Users/a/.gitconfig", "traversal", "private_file"),
    ("//evil.example.com/%2e%2e", "redirect", "foreign_host"),
    ("/login?next=/%5Cevil.example.com", "redirect", "foreign_host"),
    ("/login?next=https:/%5Cevil.example.com/a", "redirect", "foreign_host"),
    ("/s?q=x);alert(document.domain);(", "xss", "dom_proof"),
    ("/s?q=confirm`document.cookie`", "xss", "dom_proof"),
    ("/ping?host=8.8.8.8$(id;echo+1)", "cmdi", "command_substitution"),
    ("/ping?host=8.8.8.8`id`", "cmdi", "command_substitution"),
])
def test_scanner_requests_are_found(target, category, technique):
    assert (category, technique) in found(target)


@pytest.mark.parametrize("target", [
    "/go?url=https://www.example.com/shop",
    "/go?url=//cdn.example.com/a.js",
    "/s?q=toast.fun+facts",
    "/s?q=roast.me",
    "/s?q=what+is+interact.shop",
    "//index.php",
    "//wp-login.php",
    "//favicon.ico",
    "//blog/2026/12",
    "/docs/../README.md",
    "/a/../b/../logo.png",
    "/s?q=how+to+edit+wp-config.php+safely",
    "/@fs/src/main.ts",
    "/s?q=document.domain+nedir",
    "/s?q=what+does+document.cookie+return",
    "/s?price=5$(usd)",
    "/s?q=use+the+`id`+attribute+in+html",
])
def test_ordinary_requests_stay_quiet(target):
    assert not found(target)


@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode, lambda b: base64.b64encode(b).rstrip(b"=")])
@pytest.mark.parametrize("text, category", [
    ("<script>alert(1)</script>", "xss"), ("../../../../etc/passwd", "traversal"), ("1' UNION SELECT user,2 -- ??>>", "sqli")])
def test_attack_inside_base64(encode, text, category):
    value = encode(text.encode()).decode()
    assert category in {c for c, _ in found("/a?data=" + quote(value, safe=""))}
    assert category in {c for c, _ in found("/a?data=" + value)}


@pytest.mark.parametrize("text", ['{"page": 3, "sort": "price", "q": "a & b"}', "https://www.example.com/shop?page=2", "Merhaba, nasilsiniz?"])
def test_ordinary_text_inside_base64(text):
    assert not found("/a?data=" + quote(base64.b64encode(text.encode()).decode(), safe=""))


def test_a_log_line_reports_them_too():
    alerts = LogAnalyzer().feed_lines(
        ['203.0.113.9 - - [28/Dec/2026:10:00:00 +0000] "GET /f?u=http://a1.oast.pro/ HTTP/1.1" 200 5 "-" "x"'])
    assert "callback_host" in {f.technique for f in alerts}


@pytest.mark.parametrize("text", ["/" + "../a" * 20000, "/" + "a/" * 20000 + "..", "=/\\" + "a." * 20000, "//" + "a." * 20000,
                                  "alert(" * 20000 + "document.", "A" * 80000, "$(" * 20000 + "id"])
def test_long_input_stays_fast(text):
    start = time.perf_counter()
    scan_request("GET", text)
    scan_request("GET", "/?a=" + text)
    assert time.perf_counter() - start < 3
