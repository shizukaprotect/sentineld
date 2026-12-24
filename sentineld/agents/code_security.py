"""Agents that read source code for security weaknesses."""

from __future__ import annotations

import ast
import math
import re
from collections import Counter
from typing import Dict, Iterator, List, Optional, Set

from ..signatures import Severity
from .base import Agent, AgentContext, AgentFinding, AgentOutput, SourceFile

H, M, L, C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.CRITICAL


# --------------------------------------------------------------------------- #
# Secrets
# --------------------------------------------------------------------------- #

_SECRET_PATTERNS = [
    ("SEC-AWS-KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key id"),
    ("SEC-GITHUB", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{60,255})\b"),
     "GitHub token"),
    ("SEC-GITLAB", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,64}\b"), "GitLab token"),
    ("SEC-SLACK", re.compile(r"\bxox[abeprs]-[A-Za-z0-9-]{10,200}\b"), "Slack token"),
    ("SEC-STRIPE", re.compile(r"\b[rs]k_live_[A-Za-z0-9]{16,200}\b"), "Stripe live key"),
    ("SEC-GOOGLE", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
    ("SEC-ANTHROPIC", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,200}\b"), "Anthropic API key"),
    ("SEC-OPENAI", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{40,200}\b"), "OpenAI-style API key"),
    ("SEC-PRIVATE-KEY", re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----"), "private key"),
    ("SEC-URL-PASSWORD", re.compile(r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@'\"]{1,100}:([^\s:/@'\"]{3,200})@[\w.-]+"),
     "password inside a URL"),
]
_ASSIGNED = re.compile(
    r"""(?i)\b([a-z0-9_.-]{0,40}(?:passwd|password|secret|token|api_?key|access_?key|private_?key)[a-z0-9_]{0,20})"""
    r"""["']?\s{0,5}(?::=|=>|[:=])\s{0,5}(["'])([^"'\n]{8,200})\2""")
_ENV_ASSIGNED = re.compile(
    r"(?i)^\s*(?:export\s+)?([A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY)[A-Z0-9_]*)=([^\s\"'#$]{8,200})\s*$")
_HINT = re.compile(r"(?i)passw|secret|token|api_?key|access_?key|private_?key")
_PLACEHOLDER = re.compile(
    r"(?i)example|changeme|change_me|placeholder|your[_-]|dummy|redacted|xxxx|\*\*\*|<[^>]+>|\$\{|\{\{|%\(|"
    r"^(?:my)?_?(?:pass(?:word|wd)?|pwd|pw|secret|token|test\w*|none|null|localhost)$")
# Real credentials nearly always mix in digits or punctuation; names do not.
_NAME_LIKE = re.compile(r"^[A-Za-z_.:/-]+$")
_KEY_BODY = re.compile(r"[A-Za-z0-9+/=]{20}|^\s*[\"']?(?:Proc-Type|DEK-Info|Version|Comment):")


def _entropy(value: str) -> float:
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in Counter(value).values()) if n else 0.0


def redact(secret: str) -> str:
    return f"{secret[:4]}…({len(secret)} chars)"


def find_secrets(source: SourceFile) -> List[AgentFinding]:
    out: List[AgentFinding] = []
    env_file = source.name.startswith(".env") or source.name.endswith((".env", ".ini", ".properties"))
    # Most files match nothing, so find out which patterns apply at all first.
    patterns = [p for p in _SECRET_PATTERNS if p[1].search(source.text)]
    for number, line in enumerate(source.lines, 1):
        if len(line) > 5000:        # minified bundle; the token patterns stay linear
            line = line[:100_000]
        hit = False
        for rule, rx, label in patterns:
            for m in rx.finditer(line):
                value = m[1] if m.lastindex else m[0]
                if _PLACEHOLDER.search(value) or (rule == "SEC-URL-PASSWORD" and value.startswith(("{", "$", "%"))):
                    continue
                if rule == "SEC-PRIVATE-KEY":       # code that handles keys names the header alone
                    following = source.lines[number] if number < len(source.lines) else ""
                    if not (_KEY_BODY.search(line[m.end():]) or _KEY_BODY.search(following)):
                        continue
                hit = True
                out.append(AgentFinding(
                    rule, H if rule == "SEC-URL-PASSWORD" else C, f"Hard-coded {label}.",
                    source.path, number, redact(value),
                    "Revoke it, then load the replacement from the environment or a secret "
                    "manager. Deleting the line is not enough: it stays in git history.", "CWE-798"))
        if hit or not _HINT.search(line):
            continue
        found = [(m[1], m[3]) for m in _ASSIGNED.finditer(line)] if len(line) <= 5000 else []
        if env_file and not found:
            env = _ENV_ASSIGNED.match(line)
            found = [(env[1], env[2])] if env else []
        for name, value in found:
            # Prose, identifiers and test fixtures score low on entropy.
            if _PLACEHOLDER.search(value) or _NAME_LIKE.match(value) or " " in value or _entropy(value) < 3.0:
                continue
            out.append(AgentFinding(
                "SEC-HARDCODED", L if source.is_test else H,
                f"{name!r} is assigned a literal that looks like a real credential.",
                source.path, number, f"{name} = {redact(value)}",
                "Load it from the environment or a secret manager, and rotate it.", "CWE-798"))
    return out


class SecretsAgent(Agent):
    name = "secrets"
    team = "security"
    description = "Hard-coded credentials: cloud keys, tokens, private keys, passwords"

    def run(self, ctx: AgentContext) -> AgentOutput:
        return AgentOutput([f for s in ctx.files for f in find_secrets(s)])


# --------------------------------------------------------------------------- #
# Python
# --------------------------------------------------------------------------- #

_SQL_TEXT = re.compile(r"(?is)\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|drop\s+table)\b")
_SECRET_NAME = re.compile(r"(?i)token|secret|passw|session_?id|nonce|otp|api_?key|salt")
_REQUESTS = {f"requests.{m}" for m in ("get", "post", "put", "patch", "delete", "head", "options", "request")}
_SUBPROCESS = {f"subprocess.{m}" for m in ("run", "call", "check_call", "check_output", "Popen", "getoutput", "getstatusoutput")}
_DESERIALIZE = {"pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.loads", "dill.load", "dill.loads",
                "marshal.load", "marshal.loads", "shelve.open", "jsonpickle.decode"}
_SAFE_YAML = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}


def import_aliases(tree: ast.AST) -> Dict[str, str]:
    """Map local names to what they import: ``import subprocess as sp`` -> sp."""
    names: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                names[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for a in node.names:
                names[a.asname or a.name] = f"{node.module}.{a.name}"
    return names


def dotted(node: ast.AST, aliases: Dict[str, str]) -> str:
    """Fully qualified name of ``a.b.c``, or '' if it is not a plain name."""
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return ""
    parts.append(aliases.get(node.id, node.id))
    return ".".join(reversed(parts))


def keyword(call: ast.Call, name: str) -> Optional[ast.expr]:
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is(node: Optional[ast.expr], value: object) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _literal_text(node: ast.AST) -> str:
    return " ".join(n.value for n in ast.walk(node)
                    if isinstance(n, ast.Constant) and isinstance(n.value, str))


def _is_dynamic(node: Optional[ast.AST]) -> bool:
    """True if a string is assembled from something that is not a literal."""
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) and not isinstance(v.value, ast.Constant)
                   for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return any(not isinstance(n, (ast.Constant, ast.BinOp, ast.operator, ast.expr_context))
                   for n in ast.walk(node))
    return (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "format" and bool(node.args or node.keywords))


def _scopes(tree: ast.AST) -> Iterator[List[ast.AST]]:
    """Nodes of the module and of each function, not descending into nested functions."""
    stack: List[ast.AST] = [tree]
    while stack:
        root = stack.pop()
        nodes: List[ast.AST] = []
        todo = list(ast.iter_child_nodes(root))
        while todo:
            node = todo.pop()
            nodes.append(node)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                stack.append(node)
            else:
                todo.extend(ast.iter_child_nodes(node))
        yield nodes


def scan_python(source: SourceFile) -> List[AgentFinding]:
    tree = source.tree
    if tree is None:
        err = source.syntax_error
        return [AgentFinding("PY-SYNTAX", M, f"Not analysed, the file does not parse: {err.msg if err else ''}",
                             source.path, (err.lineno or 0) if err else 0, "", "Fix the syntax error.")]
    aliases = import_aliases(tree)
    out: List[AgentFinding] = []

    def add(node, rule, sev, message, fix, cwe):
        out.append(AgentFinding(rule, sev, message, source.path, node.lineno,
                                source.line_at(node.lineno)[:160], fix, cwe))

    for nodes in _scopes(tree):
        # Names holding a string built from variables, within this one scope.
        built: Dict[str, ast.AST] = {}
        for n in nodes:
            if isinstance(n, ast.Assign) and _is_dynamic(n.value):
                built.update({t.id: n.value for t in n.targets if isinstance(t, ast.Name)})
        for n in nodes:
            if isinstance(n, ast.Assign):
                _check_random(n, aliases, add)
            elif isinstance(n, ast.Call):
                _check_call(n, aliases, built, add)
    return out


def _check_random(node: ast.Assign, aliases, add) -> None:
    names = [t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
             for t in node.targets]
    if not any(_SECRET_NAME.search(n) for n in names):
        return
    for call in ast.walk(node.value):
        if isinstance(call, ast.Call) and re.match(r"random\.(?!SystemRandom)", dotted(call.func, aliases)):
            add(node, "PY-RANDOM", H, "Security value generated with the predictable random module.",
                "Use the secrets module.", "CWE-338")
            return


def _check_call(call: ast.Call, aliases: Dict[str, str], built: Dict[str, ast.AST], add) -> None:
    name = dotted(call.func, aliases)
    attr = call.func.attr if isinstance(call.func, ast.Attribute) else ""
    first = call.args[0] if call.args else None
    resolved = built.get(first.id, first) if isinstance(first, ast.Name) else first
    literal = isinstance(first, ast.Constant)

    if name in ("eval", "exec") and first is not None and not literal:
        add(call, "PY-EVAL", H, f"{name}() on a value that is not a literal runs arbitrary code.",
            "Parse the input instead (ast.literal_eval, json) or dispatch through a dict.", "CWE-95")
    elif name in ("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"):
        if not literal:
            add(call, "PY-SHELL", H, f"{name}() passes a computed string to a shell.",
                "Use subprocess.run([...]) with an argument list.", "CWE-78")
    elif name in _SUBPROCESS and _is(keyword(call, "shell"), True):
        add(call, "PY-SHELL", L if literal else H,
            "subprocess with shell=True" + ("." if literal else " and a computed command."),
            "Pass an argument list and drop shell=True.", "CWE-78")
    elif name in _DESERIALIZE:
        add(call, "PY-DESERIALIZE", M, f"{name}() executes code embedded in untrusted data.",
            "Use JSON, or authenticate the data before loading it.", "CWE-502")
    elif name in ("yaml.load", "yaml.load_all"):
        loader = keyword(call, "Loader") or (call.args[1] if len(call.args) > 1 else None)
        if (dotted(loader, aliases) if loader else "").rsplit(".", 1)[-1] not in _SAFE_YAML:
            add(call, "PY-YAML", H, "yaml.load() without a safe loader can construct arbitrary objects.",
                "Use yaml.safe_load().", "CWE-502")
    elif name in ("ssl._create_unverified_context",) or _is(keyword(call, "verify"), False):
        if name != "jwt.decode":
            add(call, "PY-TLS", H, "TLS certificate verification is turned off.",
                "Remove verify=False; pass a CA bundle for private certificates.", "CWE-295")
    elif name in ("hashlib.md5", "hashlib.sha1") and not _is(keyword(call, "usedforsecurity"), False):
        add(call, "PY-WEAKHASH", L, f"{name}() is broken for security use.",
            "Use sha256, or pass usedforsecurity=False if this is a checksum. For passwords use "
            "hashlib.scrypt or argon2.", "CWE-327")
    elif name == "tempfile.mktemp":
        add(call, "PY-MKTEMP", M, "tempfile.mktemp() is open to a race.", "Use mkstemp() or NamedTemporaryFile().",
            "CWE-377")
    elif name == "jinja2.Environment" and (keyword(call, "autoescape") is None or _is(keyword(call, "autoescape"), False)):
        add(call, "PY-AUTOESCAPE", M, "Jinja2 environment without autoescaping.",
            "Pass autoescape=select_autoescape().", "CWE-79")

    if name in _REQUESTS and keyword(call, "timeout") is None and all(k.arg for k in call.keywords):
        add(call, "PY-TIMEOUT", L, f"{name}() without a timeout can hang forever.", "Pass timeout=...", "CWE-400")
    if name == "jwt.decode":
        options = keyword(call, "options")
        off = isinstance(options, ast.Dict) and any(
            isinstance(k, ast.Constant) and k.value == "verify_signature" and _is(v, False)
            for k, v in zip(options.keys, options.values))
        if off or _is(keyword(call, "verify"), False):
            add(call, "PY-JWT", H, "JWT accepted without checking its signature.",
                "Verify with a key and an explicit algorithms=[...] list.", "CWE-347")
    if attr == "run" and _is(keyword(call, "debug"), True):
        add(call, "PY-DEBUG", M, "Server started in debug mode; the debugger allows code execution.",
            "Read the debug flag from configuration, off by default.", "CWE-489")
    if attr in ("execute", "executemany", "executescript", "raw") and resolved is not None \
            and _is_dynamic(resolved) \
            and _SQL_TEXT.search(_literal_text(resolved)):
        add(call, "PY-SQLI", H, "SQL statement assembled from variables.",
            "Use placeholders and pass the values separately.", "CWE-89")
    if attr == "extractall" and keyword(call, "filter") is None and (
            "tarfile" in aliases.values() or any(v.startswith("tarfile.") for v in aliases.values())):
        add(call, "PY-TAR", M, "Archive extracted without a filter; entries can escape the folder.",
            "Pass filter='data'.", "CWE-22")


class PythonSecurityAgent(Agent):
    name = "python-security"
    team = "security"
    description = "Python source (AST): injection, unsafe deserialisation, TLS, weak crypto"

    def skip_reason(self, ctx):
        return None if ctx.python_files() else "no Python files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        return AgentOutput([f for s in ctx.python_files() for f in scan_python(s)])


# --------------------------------------------------------------------------- #
# Other languages (line patterns, so shallower than the Python agent)
# --------------------------------------------------------------------------- #

_JS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte")
_PHP_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE)\b"
_LINE_RULES = [
    (_JS, "JS-EVAL", H, re.compile(r"(?<![\w.])(?:eval\s*\(\s*[^\s\"'`)]|new\s+Function\s*\()"),
     "Dynamic code execution.", "Parse data with JSON.parse; dispatch through an object.", "CWE-95"),
    (_JS, "JS-HTML", M, re.compile(r"\.(?:innerHTML|outerHTML)\s*\+?=\s*(?![=\s]|[\"'][^\"']*[\"']\s*;?\s*$)|\bdocument\.write\s*\(|dangerouslySetInnerHTML"),
     "HTML written without escaping.", "Use textContent, or sanitise first.", "CWE-79"),
    (_JS, "JS-SHELL", H, re.compile(r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+)"),
     "Shell command built from variables.", "Use execFile/spawn with an argument array.", "CWE-78"),
    (_JS, "JS-SQLI", H, re.compile(r"(?i)\b(?:query|execute|raw)\s*\(\s*(?:`\s*(?:select|insert|update|delete)\b[^`]*\$\{|[\"']\s*(?:select|insert|update|delete)\b[^\"']*[\"']\s*\+)"),
     "SQL statement assembled from variables.", "Use bound parameters.", "CWE-89"),
    (_JS, "JS-TLS", H, re.compile(r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\W+0"),
     "TLS certificate verification is turned off.", "Trust a specific CA instead.", "CWE-295"),
    ((".php",), "PHP-EXEC", C, re.compile(r"\b(?:eval|system|exec|shell_exec|passthru|popen|proc_open|assert)\s*\([^;]*" + _PHP_INPUT),
     "Request input reaches code or command execution.", "Never pass request input to these functions.", "CWE-78"),
    ((".php",), "PHP-INCLUDE", C, re.compile(r"\b(?:include|require)(?:_once)?\b[^;]*" + _PHP_INPUT),
     "Request input selects an included file.", "Map input to a fixed list of files.", "CWE-98"),
    ((".php",), "PHP-UNSERIALIZE", H, re.compile(r"\bunserialize\s*\([^;]*" + _PHP_INPUT),
     "Request input is unserialised.", "Use json_decode.", "CWE-502"),
    ((".php",), "PHP-SQLI", H, re.compile(r"(?i)(?:select|insert|update|delete)\b[^;]*" + _PHP_INPUT),
     "Request input placed in an SQL string.", "Use prepared statements.", "CWE-89"),
    ((".sh", ".bash", ".zsh"), "SH-PIPE", H, re.compile(r"\b(?:curl|wget)\b[^|;]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b"),
     "Downloads a script and runs it unchecked.", "Download, verify a checksum, then run.", "CWE-494"),
    ((".sh", ".bash", ".zsh"), "SH-CHMOD", M, re.compile(r"\bchmod\s+(?:-R\s+)?0?777\b"),
     "World-writable permissions.", "Grant the narrowest mode that works.", "CWE-732"),
]
_COMMENT = re.compile(r"^\s*(?://|\*|/\*|#(?!!))")


class PolyglotSecurityAgent(Agent):
    name = "polyglot-security"
    team = "security"
    description = "JavaScript/TypeScript, PHP and shell: high-signal line patterns"
    _suffixes = tuple({s for r in _LINE_RULES for s in r[0]})

    def _targets(self, ctx: AgentContext) -> List[SourceFile]:
        return [f for f in ctx.files if f.path.endswith(self._suffixes) and ".min." not in f.name]

    def skip_reason(self, ctx):
        return None if self._targets(ctx) else "no JavaScript, PHP or shell files"

    def run(self, ctx: AgentContext) -> AgentOutput:
        out: List[AgentFinding] = []
        for source in self._targets(ctx):
            rules = [r for r in _LINE_RULES if source.path.endswith(r[0])]
            for number, line in enumerate(source.lines, 1):
                if len(line) > 2000 or _COMMENT.match(line):
                    continue
                seen: Set[str] = set()
                for _, rule, sev, rx, message, fix, cwe in rules:
                    if rule not in seen and rx.search(line):
                        seen.add(rule)
                        out.append(AgentFinding(rule, sev, message, source.path, number,
                                                line.strip()[:160], fix, cwe))
        return AgentOutput(out)
