"""SQL and NoSQL injection forms added after 1.4.0, each next to ordinary text that resembles it."""
import time
from urllib.parse import quote_plus

import pytest

from sentineld import Severity, scan_payload, scan_request


def found(value, minimum=Severity.MEDIUM):
    return {(f.category, f.technique) for f in scan_payload(value) if f.severity >= minimum}


ATTACKS = [
    # a second statement
    ("7'; begin user_lock.sleep(4); end;--", "stacked_query"),
    ("7'; begin execute immediate 'drop table pets'; end;--", "stacked_query"),
    ("7;declare @t varchar(99);set @t='x';exec(@t)", "stacked_query"),
    ("7;set @a=0x73656c;prepare s from @a;execute s", "stacked_query"),
    ("7;copy pets from program 'ls'", "stacked_query"),
    ("7';create extension dblink;--", "stacked_query"),
    ("7;grant all on *.* to 'x'@'%'", "stacked_query"),
    ("7;replace into pets values(1)", "stacked_query"),
    ("7;merge into pets using dual on (1=1)", "stacked_query"),
    ("7;handler pets open;", "stacked_query"),
    ("7';show databases;--", "stacked_query"),
    ("7;attach database '/var/www/a.php' as x;", "stacked_query"),
    ("7;set global general_log=1", "stacked_query"),
    ("7' grant dba to pet--", "stacked_query"),
    # delays without a function made for it
    ("7 and 4<(select count(*) from pets a, pets b, pets c)", "heavy_query"),
    ("7;select count(*) from cats as t1, dogs as t2, owls as t3", "heavy_query"),
    ("7' and repeat(md5('a'),9000000)='b", "heavy_query"),
    ("(select 4 from dual connect by level<=900000)", "heavy_query"),
    # conditions
    ("7' or name is not null--", "blind_condition"),
    ("7' or name like 'a", "blind_condition"),
    ("7' or 'pet' in ('pet')--", "blind_condition"),
    ("7' and 4 between 3 and 5--", "blind_condition"),
    ("7' or name <> ''--", "blind_condition"),
    ("7' or pets.name=pets.name--", "blind_condition"),
    ("7' and crc32('x')=crc32('x')--", "blind_condition"),
    ("7' and @@pack_received=@@pack_received--", "blind_condition"),
    ("7 and 0x34=0x34", "blind_condition"),
    ("7 and length(database())>4", "blind_condition"),
    ("7 and left(version(),1)=5", "blind_condition"),
    ("7 and is_srvrolemember('sysadmin')=1", "blind_condition"),
    ("admin' and password='x", "blind_condition"),
    ("7' or '1", "blind_condition"),
    ("7' and nvl(4,5)=4--", "blind_condition"),
    ("(case when 4=4 then name else id end)", "blind_condition"),
    ("if(4=4,name,id)", "blind_condition"),
    ("or name=pet#", "blind_condition"),
    ("81) as q where 4=4", "blind_condition"),
    ("81 or true", "blind_condition"),
    # arithmetic with a quote
    ("'='", "quote_operator"),
    ("x'-'", "quote_operator"),
    ("7'=0--", "quote_operator"),
    ("7'-0#", "quote_operator"),
    ("7'.sleep(4).'", "quote_operator"),
    ("7'collate nocase--", "quote_operator"),
    ("pet@example.com';", "quote_operator"),
    ("-1'", "quote_operator"),
    # the rest
    ("order by 7-- -", "order_by_probe"),
    ("7' union values(1,2)--", "union_select"),
    ("1e0union select 1", "union_select"),
    ("1 union%a0select 1,2", "union_select"),
    ("char(65)+char(66)", "sql_functions"),
    ("cast(md5('x') as int)", "sql_functions"),
    ("unhex('73656c656374')", "sql_functions"),
    ("exec sp_who", "sql_functions"),
    ("backup database pets to disk='x.bak'", "sql_functions"),
    ("7,(select name from sys.sql_logins)", "schema_enumeration"),
    ("7 and 1=(select 1 from pg_shadow)", "schema_enumeration"),
]


@pytest.mark.parametrize("value, technique", ATTACKS)
def test_sql(value, technique):
    assert ("sqli", technique) in found(value)


@pytest.mark.parametrize("value", [v for v, _ in ATTACKS if "%" not in v])
def test_sql_in_a_request(value):
    assert any(f.severity >= Severity.MEDIUM for f in scan_request("GET", "/pets?page=1&id=" + quote_plus(value) + "&lang=tr"))


@pytest.mark.parametrize("value, technique", [
    ('{"tag": {"$elemMatch": {"a": 1}}}', "query_operator"),
    ('{"user": {"$func": "phpinfo"}}', "query_operator"),
    ("name[$func]=system", "query_operator"),
    ("x';sleep(4000);'", "server_script"),
    ("x'||this.password.match(/^a/)||'", "server_script"),
    ("x;var t=new Date();do{n=new Date();}while(n-t<4000)", "server_script"),
    ("db.pets.drop();return 1", "server_script"),
])
def test_nosql(value, technique):
    assert ("nosql", technique) in found(value)


@pytest.mark.parametrize("value", [
    "O'Brien", "O'Brien or O'Neill", "Conan O'Brien and friends = fun", "rock 'n' roll and jazz",
    "the boys' and girls' team", "the boys' and girls = great", "teachers' and students in (room 4)",
    "5' and 6' pipes", "5' 11\" and 6' 2\"", "24\"-27\" monitor", "15\" laptop - 27\" monitor", "24\"", "\"-\"", "separator=\"-\"",
    "dogs' and cats' food -- best price", "Ahmet'in ve Ayşe'nin = 2", "Türkiye'de ve Almanya'da", "Ankara'da 5 otel",
    "\"cats\" or \"dogs\" -- which one", "say \"hi\" and wave -- done", "\"Hello\" is not null", "y'=3x #math", "A' or B' = 1",
    "Union Values (1968) paper", "select a union representative", "SQL UNION SELECT explained", "credit union select account",
    "how to use sql order by 3", "order by 5 pm", "Order by 12 #lunch", "select * from table in sql tutorial",
    "Begin; declare your variables", "ready; call mom (urgent)", "ok; copy it to 'desktop'", "stop; show columns in excel",
    "done; grant all users access to reports", "nightly job; backup database weekly", "done; merge into main using squash",
    "from table a, table b", "Ali'den a, Ali'den b", "a.repeat(1000000)", "grid-template-columns: repeat(2, 100000px)",
    "version() and user() functions in mysql", "How does sqlite_version() work?", "CASE WHEN in SQL explained", "if (a == 1, b)",
    "=IF(A1>5,\"yes\",\"no\")", "from mysql.connector import connect", "import os; from sys.path", "if x == 'a' and y == 'b':",
    "name = \"Ali\" and age > 5", "a = '' and b = 5", "let s = 'x'; for (const a of b) {}", "db.pets.find({age: 1});",
    "$size: 10px", '{"$schema": "http://json-schema.org/", "$ref": "#/a"}', '{"$type": "Some.Class"}', "C#", "2 or 3",
])
def test_ordinary_text(value):
    assert found(value) == set()
    assert not [f for f in scan_request("GET", "/s?page=1&q=" + quote_plus(value) + "&lang=tr") if f.severity >= Severity.MEDIUM]


def test_a_number_with_a_quote_is_only_a_hint():
    assert [(f.technique, f.severity) for f in scan_payload("12'")] == [("quote_operator", Severity.LOW)]


@pytest.mark.parametrize("unit", [
    "' or a ", "or b=b ", "or a( ", "'and(", "' where ", "or @@a ", ";begin ", ";copy a (", ";grant select ", ";merge into a using ",
    ";backup database a ", "*from abc a,", "count(*) from a b,", "repeat(a,", "repeat(a(),1", "connect by level<", "case when (", "if((1",
    "''-", "'- a(", "'||'a", "order by 4--", "from (", "cast((select 'a')", "char(1) char(", "declare @a char", "=1) as a where ",
    "and version() ", "and a(a(a(version()", "'$all", "{$size", "do {new date", "'; this.a.", "db.a.b();", "' or a between ", "' or a in (",
    "=or a<a", "or not ",
])
def test_hostile_input_cannot_stall_the_new_signatures(unit):
    start = time.perf_counter()
    scan_payload(unit * (100_000 // len(unit)))
    assert time.perf_counter() - start < 2
