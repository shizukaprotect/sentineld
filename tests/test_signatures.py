from sentineld.signatures import scan_payload, scan_request, normalize, Severity


def techniques(findings):
    return {f.technique for f in findings}


def test_plain_sqli_tautology():
    f = scan_payload("' OR 1=1 --")
    assert "boolean_tautology" in techniques(f)
    assert any(x.severity >= Severity.HIGH for x in f)


def test_union_select():
    assert "union_select" in techniques(scan_payload("1 UNION SELECT user,pass FROM users"))


def test_versioned_comment_evasion_is_decoded():
    # /*!50000UNION*/ /*!50000SELECT*/ should still trip union_select after normalise
    payload = "1/*!50000UNION*//*!50000SELECT*/1,2"
    f = scan_payload(payload)
    t = techniques(f)
    assert "versioned_sql_comment" in t
    assert "union_select" in t


def test_double_url_encoding_flagged():
    # %2527 -> %27 -> ' ; two decode layers
    f = scan_payload("id=%2527%2520OR%25201=1")
    assert "multi_layer_url_encoding" in techniques(f)


def test_mixed_case_keyword():
    assert "mixed_case_keyword" in techniques(scan_payload("sElEcT 1"))


def test_mixed_case_no_false_positive_on_plain_casing():
    # all-upper, all-lower and Title case are normal and must NOT be flagged
    for s in ("SELECT 1", "select 1", "Select 1", "UNION", "Union Station"):
        assert "mixed_case_keyword" not in techniques(scan_payload(s)), s


def test_comment_split_keyword_detected():
    # plain comment splitting a single keyword must still be caught
    assert "script_tag" in techniques(scan_payload("<sc/**/ript>alert(1)"))
    assert "union_select" in techniques(scan_payload("1 UNION/**/SELECT 1,2"))


def test_null_byte():
    assert "null_byte" in techniques(scan_payload("file=index.php%00.jpg"))


def test_fullwidth_unicode_select_normalises():
    # Full-width SELECT should fold to ascii via NFKC
    assert "select" in normalize("\uff33\uff25\uff2c\uff25\uff23\uff34")


def test_xss_variants():
    assert "script_tag" in techniques(scan_payload("<script>alert(1)</script>"))
    assert "img_onerror" in techniques(scan_payload('<img src=x onerror=alert(1)>'))
    assert "js_uri" in techniques(scan_payload("javascript:alert(1)"))


def test_command_injection():
    t = techniques(scan_payload("127.0.0.1; cat /etc/passwd"))
    assert "shell_metachars" in t or "sensitive_file" in t


def test_path_traversal():
    assert "dot_dot_slash" in techniques(scan_payload("../../../../etc/passwd"))
    assert "sensitive_file" in techniques(scan_payload("/var/www/../../etc/shadow"))


def test_ssti():
    assert "template_expr" in techniques(scan_payload("{{7*7}}"))


def test_benign_is_clean():
    assert scan_payload("hello world 123") == []
    assert scan_payload("/products?category=books&page=2") == []


def test_scan_request_sorts_and_reads_headers():
    f = scan_request(
        "GET", "/search?q=normal",
        headers={"User-Agent": "' OR 1=1 --"},
    )
    assert f and f[0].severity == max(x.severity for x in f)
    assert any(x.where == "User-Agent" for x in f)
