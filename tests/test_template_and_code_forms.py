"""Template expressions and program code added after 1.4.0, each next to ordinary text that resembles it."""
import time
from urllib.parse import quote_plus

import pytest

from sentineld import Severity, scan_payload, scan_request


def found(value, minimum=Severity.MEDIUM):
    return {(f.category, f.technique) for f in scan_payload(value) if f.severity >= minimum}


TEMPLATES = [
    # Python
    "{{''['__cla'+'ss__']}}", "{{config['SECRET_KEY']}}", "{{ settings.SECRET_KEY }}", "{{request.environ}}",
    "{% for k in config %}{{k}}{% endfor %}", "{% import subprocess %}", "{{ '%c' % 65 }}", "{{range(9999999999)}}",
    "{% include '/etc/hosts' %}", "{% if 4==4 %}a{% endif %}", "<% import os %>", "${self.template.module}", "${os.environ}",
    # PHP
    "{{['ls']|map('passthru')}}", "{{[0]|reduce('system','ls')}}", "{{ app.request.server.get('PATH') }}", "{{ dump() }}",
    "{{'/etc/hosts'|file_excerpt(1,30)}}", "{{ _context }}", "{$smarty.server.PATH}", "{include file='/etc/hosts'}",
    "{self::getStreamVariable('x')}", "{!! system('ls') !!}", "@php echo 4; @endphp", '{expression="die(4)"}',
    # Ruby and Perl
    "<%= File.open('/etc/hosts').read %>", "<%= IO.popen('ls') %>", "#{ `ls` }", "#{IO.read('/etc/hosts')}", "[% PERL %]", "[% 6*7 %]",
    # JavaScript
    "{{= global.process.version }}", "#{root.process}", "{{`ls`}}",
    # Java
    "${''.class}", '${class.getResource("")}', "${pageContext.request}", "${applicationScope}", "*{T(org.example.Tool)}",
    "__${x}__::.y", "${#context['x']}", "(#a=@org.example.web.Context@getRequest())", '<#include "/etc/hosts">', "${.data_model}",
    '$e.getClass().forName("x")', "#foreach($i in [1..4])$i#end", '#include("/etc/hosts")', '#evaluate("$x")',
    '<jsp:include page="/etc/hosts"/>', "<g:evaluate>gs.print(4)</g:evaluate>", '<j:x xmlns:j="jelly">',
    # .NET
    '@System.Diagnostics.Process.Start("cmd.exe")', "@{ var x = 4; }",
    # sums that show whether anything is evaluated
    "~{6*7}", "{6*7}", "[=6*7]", "{{6+7}}",
]
CODE = [
    # PHP
    "'.system('ls').'", "\"+eval(\"4\")+\"", "${@print(4)}", "{${system(ls)}}", "array_map('system',['ls'])", "chr(115).chr(121).chr(115)",
    "eval($_POST[a])", "$_GET[a]($_GET[b])", "include('/etc/hosts')", "print(md5(4))", "die(phpversion())", "echo `ls`;",
    "[['a','b']][0][0]('ls')", "/pets?-d+auto_prepend_file=x",
    # Python
    "__import__('os').system('ls')", "subprocess.check_output('ls',shell=True)", "().__class__.__bases__[0]", "open('/etc/hosts').read()",
    # JavaScript
    "x.constructor.constructor('return 4')()", 'Function("return this")()', "process.exit()", "while(true);",
    "require('fs').readdirSync('.')",
    # Ruby, Java, Groovy, Lua, ASP, ColdFusion
    "Kernel.system('ls')", "%x(ls)", '"ls".execute().text', "groovy.lang.GroovyShell", "@GrabConfig(systemClassLoader=true)", "os.execute('ls')",
    '<%eval request("a")%>', '<%@ page import="java.io.*" %>', "Response.Write(4*4)", '<cfexecute name="ls">',
    # run by the web server, a cache or a spreadsheet
    '<!--#exec cmd="ls" -->', "<!--#printenv -->", '<esi:include src="http://a.example/"/>', "=cmd|' /C calc'!A0", '=WEBSERVICE("http://a.example")',
]


@pytest.mark.parametrize("value", TEMPLATES)
def test_template(value):
    assert ("ssti", "template_object") in found(value)
    assert any(f.severity >= Severity.MEDIUM for f in scan_request("GET", "/a?b=c&name=" + quote_plus(value)))


@pytest.mark.parametrize("value", CODE)
def test_code(value):
    assert ("cmdi", "code_injection") in found(value)


@pytest.mark.parametrize("value", [
    "Hello {{ user.name }}, welcome", "{{ user.name|upper }}", "{{ items|map(attribute='id')|join(', ') }}", "{{ config('app.name') }}",
    "{{ 'now'|date('Y') }}", "{{#each items}}{{name}}{{/each}}", "{{ 5 }} items", "{{ product.price }} TL",
    "{% for item in items %}{{ item }}{% endfor %}", "{% include 'header.html' %}", "{% if user.is_admin %}yes{% endif %}",
    "{$user.name|escape}", "{include file='header.tpl'}", "${user.name}", "${count} items for ${price * 2}", "#{user.name}", "${param.x}",
    "<%= link_to 'Home', root_path %>", "@{variable}", "@media (max-width: 600px)", "@Component({selector: 'app'})", "#include <stdio.h>",
    '#include "myfile.h"', "#set your goals (today)", "[% discount]", "{ 5 * 3 = 15 }", "5 * 3", "T(n) = 2T(n/2) + n",
    "What does eval() do?", "eval your options (now)", 'print("hello")', 'echo "hello world"', "die (German) means the", "exit (north)",
    'include "config.php";', "const fs = require('fs');", "import os, sys", "from subprocess import run", "self.__class__.__name__",
    'open("notes.txt").read()', "process.env.NODE_ENV === 'production'", "while (true) loops explained", "for (let i = 0; i < 3; i++)",
    "obj.constructor.name", "class A { constructor(a) { this.a = a; } }", "$('#id').click(function(){})", "[link](id)", "users (id)",
    'REFERENCES "users" (id)', "arr[1] (id)", "<!-- include the header -->", "docker run -d nginx", "=SUM(A1:A5)", '=IF(A1>5,"x","y")',
    "| 'a' | 'b' |", "groovy music", "user@org.example.com", "info@com.example@x", "$x->getClass()", "chr(65) + chr(66)",
    "array_map('trim', $a)", "PHP $_POST['name'] nasıl kullanılır", '{"template": "{{name}}"}', "Merhaba {{ad}}, siparişin yolda",
])
def test_ordinary_text(value):
    assert found(value) == set()
    assert not [f for f in scan_request("GET", "/s?page=1&q=" + quote_plus(value) + "&lang=tr") if f.severity >= Severity.MEDIUM]


@pytest.mark.parametrize("unit", [
    "{{", "{{ a|map(", "{{'__a'", "{{'a' ", "{% for a in ", "<% ", "#{ ", "${ ", "${''", "__${a", "__${", "@org.a.", "@org.a", "${a?", "[#a ", "<#a ",
    "$a.", "@system.a.", "{{request", "{{`", "@php ", "[% use a ", "~{1*", "chr(1).", "chr(1) ", "array_map(", "array_map('", "1](ls ", "' ) ", "'.;+",
    " -d ", "<!-- ", "<!--#exec a", "=+a", "=+a|'", "=+|'a'", "eval( b", "$_get[a] ", "print(", "include ", "while(", "require('fs')", "process.a", "\"\".",
])
def test_hostile_input_cannot_stall_the_new_signatures(unit):
    start = time.perf_counter()
    scan_payload(unit * (100_000 // len(unit)))
    assert time.perf_counter() - start < 2
