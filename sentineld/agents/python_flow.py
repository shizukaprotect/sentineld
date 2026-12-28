"""Follows request data through Python code, across functions and files.

Each file is read once. Every function becomes a small record: which calls it makes
with what, what it returns, and what it passes to a dangerous call. The syntax trees
are then no longer needed; the records of the whole project are combined until nothing
changes any more. Project code is never imported or run.

Scanned files are untrusted, so the amount of work is limited, for each file and in
total. Limits are counted in steps, not seconds, so the same project always gets the
same result.
"""

from __future__ import annotations

import ast
import builtins
import re
import sys
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Callable, Container, Deque, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

from ..signatures import Severity
from .base import AgentFinding, SourceFile

SQL, SHELL, CODE, DATA = 1, 2, 4, 8
_ALL = 15

_MAX_DEPTH = 60             # nesting of expressions and blocks
_MAX_ATOMS = 16             # different inputs followed in one value
_MAX_SINKS = 60             # dangerous calls remembered for one function
_MAX_STEPS = 10             # places named in a message
_MAX_TEXT = 600
_FILE_WORK = 400_000        # steps for one file; ordinary files need a few thousand
_TOTAL_WORK = 30_000_000    # steps for reading all files
_FIND_WORK = 2_000          # steps for finding what one name means
_JOIN_WORK = 6_000_000      # steps for combining the records

Place = Tuple[str, int]                     # file and line
# ("p", name) a parameter, ("s", file, line) request data, ("c", n) the result of the
# n-th call (with a third part, one item of the tuple it returns), ("m", class, field, file, line) a field of a request model
Origin = Tuple[Any, ...]
# (level, "a.b.c"): level -1 is a name of this file, 0 an absolute import, more a relative one.
# ("attr", type, name): an attribute of an object, ("super", class, name): of its base classes.
Ref = Tuple[Any, ...]


class Flow(NamedTuple):
    """How a value depends on one origin."""

    clean: int = 0                                  # contexts it is harmless in
    sql: bool = False                               # it was put into SQL text ...
    built: Optional[Tuple[str, int, str]] = None    # ... here: file, line, function
    steps: Tuple[Place, ...] = ()

    @property
    def state(self) -> Tuple[int, bool]:
        return self.clean, self.sql


class Value:
    """What is known about an expression. Never changed after it was made."""

    __slots__ = ("atoms", "text", "cls")

    def __init__(self, atoms: Optional[Dict[Origin, Flow]] = None, text: str = "", cls: Optional[Ref] = None):
        self.atoms = atoms or {}
        self.text = text                # literal parts, \0 for the others
        self.cls = cls                  # the call or annotation that tells its type

    def cleaned(self, contexts: int) -> "Value":
        return Value({o: f._replace(clean=f.clean | contexts) for o, f in self.atoms.items()}, self.text, self.cls)

    def tainted_only(self) -> "Value":
        return Value(self.atoms) if self.atoms else EMPTY


EMPTY = Value()


def _merge_into(atoms: Dict[Origin, Flow], more: Dict[Origin, Flow]) -> bool:
    """Add *more* to *atoms*; True if that changed what is known."""
    changed = False
    for origin, flow in more.items():
        old = atoms.get(origin)
        if old is None:
            if len(atoms) < _MAX_ATOMS:
                atoms[origin] = flow
                changed = True
            continue
        clean, sql = old.clean & flow.clean, old.sql or flow.sql
        if (clean, sql) != old.state:
            base = flow if (flow.sql, -flow.clean) > (old.sql, -old.clean) else old
            atoms[origin] = base._replace(clean=clean, sql=sql, built=base.built or old.built or flow.built)
            changed = True
    return changed


def _either(values: Iterable[Value]) -> Value:
    """A value that may be any of *values*."""
    known = [v for v in values if v is not EMPTY]
    if not known:
        return EMPTY
    if len(known) == 1 or all(v is known[0] for v in known):
        return known[0]
    atoms: Dict[Origin, Flow] = {}
    for v in known:
        _merge_into(atoms, v.atoms)
    texts = [v.text for v in known if v.text]
    text = next((t for t in texts if _SQL_TEXT.search(t)), texts[0] if texts else "")
    return Value(atoms, text, next((v.cls for v in known if v.cls), None))


def _then(first: Flow, second: Flow, via: Optional[Place] = None) -> Flow:
    """*first*, continued by *second* after the call at *via*."""
    steps = first.steps
    for place in ((via,) if via else ()) + second.steps:
        if not steps or steps[-1] != place:
            steps += (place,)
    if len(steps) > _MAX_STEPS:
        steps = steps[:_MAX_STEPS // 2] + steps[-(_MAX_STEPS - _MAX_STEPS // 2):]
    return Flow(first.clean | second.clean, first.sql or second.sql, second.built or first.built, steps)


# --------------------------------------------------------------------------- #
# What the names mean
# --------------------------------------------------------------------------- #

_SQL_TEXT = re.compile(r"(?is)\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|drop\s+table)\b")
_FRAMEWORKS = frozenset(
    "flask django rest_framework quart sanic bottle starlette fastapi aiohttp pyramid falcon tornado werkzeug webob "
    "litestar cherrypy ninja flask_restful flask_restx flask_login flask_wtf connexion".split())
_API_FRAMEWORKS = frozenset(("fastapi", "starlette", "litestar", "ninja"))
_REQUEST_TYPES = frozenset(("Request", "HttpRequest", "WSGIRequest", "ASGIRequest", "HTTPConnection"))
# Only a web request has these; the others also exist on requests that a program sends itself.
_REQUEST_CLEAR = frozenset("GET POST COOKIES FILES query_params".split())
_REQUEST_OWN = frozenset("args form values".split())
_REQUEST_MORE = frozenset(
    "META data json headers url path full_path body params query query_string cookies files match_info rel_url "
    "path_params stream content media raw_body base_url view_args path_info".split())
_REQUEST_CALLS = frozenset(("get_json", "get_data", "json", "body", "form", "text", "post", "read", "get_full_path",
                            "get_param", "getlist"))
_HANDLER_CALLS = frozenset(("get_argument", "get_arguments", "get_query_argument", "get_query_arguments",
                            "get_body_argument", "get_body_arguments"))
_SERVER_KEYS = frozenset(("REMOTE_ADDR", "SERVER_NAME", "SERVER_PORT", "REQUEST_METHOD", "REMOTE_USER", "wsgi.url_scheme"))

_SUBPROCESS = frozenset(f"subprocess.{m}" for m in ("run", "call", "check_call", "check_output", "Popen"))
_DANGEROUS = {                  # whatever the first argument holds
    "eval": "PY-EVAL", "exec": "PY-EVAL",
    **dict.fromkeys(("os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput",
                     "asyncio.create_subprocess_shell"), "PY-SHELL"),
    **dict.fromkeys(("pickle.load", "pickle.loads", "pickle.Unpickler", "cPickle.loads", "dill.load", "dill.loads",
                     "marshal.load", "marshal.loads", "jsonpickle.decode"), "PY-DESERIALIZE")}
_YAML = frozenset(("yaml.load", "yaml.load_all"))
_SAFE_YAML = frozenset(("SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"))
_SQL_METHODS = frozenset(("execute", "executemany", "executescript", "raw"))
_SQL_KEYWORDS = ("sql", "query", "statement", "operation", "raw_query")
_DATABASE = re.compile(r"(?i)^(?:.*_)?(?:cur|cursor|c|conn|connection|con|db|database|session|engine|objects)$")
_SHELLS = frozenset(("sh", "bash", "zsh", "/bin/sh", "/bin/bash", "/usr/bin/bash", "cmd", "cmd.exe", "powershell"))

# Calls whose result still holds what was passed in. Anything not listed is taken as clean.
_PASS = frozenset(
    "str bytes bytearray repr format list tuple set frozenset dict sorted reversed iter next filter zip enumerate "
    "json.loads json.dumps json.load ujson.loads orjson.loads urllib.parse.unquote urllib.parse.unquote_plus "
    "urllib.parse.parse_qs urllib.parse.parse_qsl urllib.parse.urlparse urllib.parse.urlsplit urllib.parse.urljoin "
    "base64.b64decode base64.urlsafe_b64decode base64.b32decode base64.decodebytes binascii.unhexlify bytes.fromhex "
    "zlib.decompress gzip.decompress io.BytesIO io.StringIO os.path.join os.path.normpath os.path.abspath "
    "os.path.expanduser os.path.realpath textwrap.dedent copy.copy copy.deepcopy html.unescape pathlib.Path "
    "typing.cast sqlalchemy.text sqlalchemy.sql.text sqlalchemy.sql.expression.text psycopg2.sql.SQL psycopg.sql.SQL "
    "collections.OrderedDict collections.defaultdict types.SimpleNamespace "
    "django.db.models.expressions.RawSQL django.utils.safestring.mark_safe".split())
_PASS_METHODS = frozenset(
    "get getlist get_list pop popitem items values keys copy to_dict dict strip lstrip rstrip lower upper title "
    "capitalize casefold swapcase split rsplit splitlines partition rpartition encode decode expandtabs ljust rjust "
    "center zfill removeprefix removesuffix translate read readline readlines getvalue tolist as_posix "
    "setdefault".split())
_PASS_FIELDS = frozenset(("data", "text", "filename", "value", "content", "body", "path", "query", "stream", "file"))
_GROWS = frozenset(("append", "extend", "insert", "add", "update", "appendleft", "setdefault"))
_NUMBER_CALLS = frozenset(("int", "float", "complex", "uuid.UUID", "decimal.Decimal", "ipaddress.ip_address",
                           "ipaddress.ip_network", "datetime.date.fromisoformat", "datetime.datetime.fromisoformat"))
_CHECK_METHODS = frozenset(("isdigit", "isalnum", "isidentifier", "isdecimal", "isnumeric", "isalpha"))
_ESCAPER = re.compile(r"(?i)escape|quote|saniti[sz]e")
_CHECKER = re.compile(r"(?i)^(?!.*(?:permi|auth|login|access|token|csrf|perm))_*(?:"
                      r"(?:check|validate|verify|assert|ensure)(?:_\w+)?$|(?:is|has)_\w*(?:valid|allow|safe|trust|known|num|int|uuid)"
                      r"|\w*(?:allow_?list|white_?list|_allowed$|_valid$))")
_STOPS = frozenset(("abort", "exit", "_exit", "quit", "fail"))
_FORMAT_SPEC = re.compile(r"%(?:\((\w+)\))?[-#0 +]*(?:\*|\d+)?(?:\.(?:\*|\d+))?([a-zA-Z%])")
_NUMBER_SPEC = re.compile(r"[bcdeEfFgGnoxX%]$")
_FLASK_PART = re.compile(r"<(?:([a-zA-Z_]\w*)(?:\([^)]*\))?:)?([a-zA-Z_]\w*)>")
_STARLETTE_PART = re.compile(r"\{([a-zA-Z_]\w*)(?::(\w+))?\}")
_ROUTES = frozenset(("route", "get", "post", "put", "patch", "delete", "api_route", "head", "options"))
_TEXT_TYPES = frozenset(("str", "bytes", "Any", "dict", "Dict", "list", "List", "Set", "set", "Sequence", "Json",
                         "SecretStr", "AnyStr", "object"))
_NUMBER_TYPES = frozenset(("int", "float", "bool", "UUID", "Decimal", "date", "datetime"))
_WRAPPER_TYPES = frozenset(("Optional", "Union", "Annotated", "List", "list", "Set", "set", "Sequence", "Iterable",
                            "Tuple", "tuple", "Dict", "dict", "Final", "ClassVar", "None", "Type", "type"))
_STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) or frozenset(
    "abc argparse ast asyncio base64 collections contextlib copy csv dataclasses datetime decimal email enum functools "
    "glob hashlib html http inspect io itertools json logging math os pathlib pickle platform queue random re secrets "
    "select shlex shutil signal socket sqlite3 ssl string struct subprocess sys tempfile test textwrap threading time "
    "token tokenize traceback types typing unittest urllib uuid warnings xml yaml zipfile zlib".split())

# Files without any of these words hold neither request data nor a dangerous call.
_HAS_INPUT = re.compile(r"request|get_\w*argument|fastapi|\.route\(")
_HAS_SINK = re.compile(r"\b(?:execute|executemany|executescript|raw|eval|exec|system|popen|subprocess|pickle|cPickle|dill"
                       r"|marshal|jsonpickle|yaml|create_subprocess_shell)\b")

RULES: Dict[str, Tuple[int, str, str, str]] = {
    "PY-SQLI": (SQL, "Request data is put into an SQL statement.",
                "Use placeholders and pass the values separately.", "CWE-89"),
    "PY-SHELL": (SHELL, "Request data reaches a shell command.",
                 "Pass an argument list and drop shell=True.", "CWE-78"),
    "PY-EVAL": (CODE, "Request data is run as Python code.",
                "Parse the input instead (ast.literal_eval, json) or dispatch through a dict.", "CWE-95"),
    "PY-DESERIALIZE": (DATA, "Request data is loaded in a way that can run code.",
                       "Use JSON, or authenticate the data before loading it.", "CWE-502"),
    "PY-YAML": (DATA, "Request data is loaded by yaml.load() without a safe loader.",
                "Use yaml.safe_load().", "CWE-502"),
}
PATH_NOTE = " Request data gets here: "


# --------------------------------------------------------------------------- #
# Records
# --------------------------------------------------------------------------- #

@dataclass
class Call:
    ref: Ref
    line: int
    args: List[Value]
    keywords: Dict[str, Value]


@dataclass
class Sink:
    rule: str
    line: int
    value: Value
    direct: bool            # reached even by a value that is not part of SQL text


@dataclass(eq=False)
class Function:
    path: str
    name: str                               # "f", "Class.method" or "" for the module itself
    params: List[str] = field(default_factory=list)
    positional: int = 0                     # how many of them can be passed by position
    rest: str = ""                          # *args
    named: str = ""                         # **kwargs
    bound: bool = False                     # the first parameter is the object or class
    calls: List[Call] = field(default_factory=list)
    sinks: List[Sink] = field(default_factory=list)
    returns: Value = EMPTY
    items: List[Value] = field(default_factory=list)        # the same, if it always returns a tuple of one length
    returns_type: Optional[Ref] = None


@dataclass
class Class:
    name: str
    bases: List[Ref] = field(default_factory=list)
    attributes: Dict[str, Ref] = field(default_factory=dict)       # what kind of object an attribute holds
    fields: Dict[str, bool] = field(default_factory=dict)          # annotated field -> can hold text


@dataclass
class Module:
    path: str
    functions: Dict[str, Function] = field(default_factory=dict)
    classes: Dict[str, Class] = field(default_factory=dict)
    imports: Dict[str, Ref] = field(default_factory=dict)
    stars: List[Ref] = field(default_factory=list)
    objects: Dict[str, Ref] = field(default_factory=dict)          # module variables and their type
    cut_short: bool = False


_FunctionNode = Union[ast.FunctionDef, ast.AsyncFunctionDef]
_FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)


class _OutOfWork(Exception):
    pass


# --------------------------------------------------------------------------- #
# Reading one file
# --------------------------------------------------------------------------- #

class _Reader:
    """Turns the syntax tree of one file into a Module."""

    def __init__(self, source: SourceFile, tree: ast.Module, tops: Set[str]):
        self.source, self.tree, self.tops = source, tree, tops
        self.module = Module(source.path)
        self.work = _FILE_WORK
        self.frameworks: Set[str] = set()
        self.globals: Dict[str, Value] = {}
        self.defined = {n.name for n in _definitions(tree.body)}

    def read(self) -> Module:
        self._imports()
        try:
            top = Function(self.source.path, "")
            walk = _Walk(self, top, "", {}, {})
            walk.block(self.tree.body, 0)
            self.module.functions[""] = top
            self.globals = {k: Value(None, v.text, v.cls) for k, v in walk.env.items() if v.text or v.cls}
            self.module.objects = {k: v.cls for k, v in walk.env.items() if v.cls and "." not in k and "[" not in k}
            self._functions()
        except _OutOfWork:
            self.module.cut_short = True
        return self.module

    def _imports(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.partition(".")[0]
                    self.frameworks |= {top} & _FRAMEWORKS
                    self.module.imports[a.asname or top] = (0, a.name if a.asname else top)
            elif isinstance(node, ast.ImportFrom):
                level, base = node.level or 0, node.module or ""
                if not level:
                    self.frameworks |= {base.partition(".")[0]} & _FRAMEWORKS
                for a in node.names:
                    if a.name == "*":
                        self.module.stars.append((level, base))
                    else:
                        self.module.imports[a.asname or a.name] = (level, f"{base}.{a.name}" if base else a.name)

    def _functions(self) -> None:
        """Every function and class, found without recursion."""
        todo: Deque[Tuple[Sequence[ast.stmt], str, str, Dict[str, str]]] = deque([(self.tree.body, "", "", {})])
        while todo:
            body, prefix, cls, outer = todo.popleft()
            nodes = list(_definitions(body))
            # Functions defined inside a function are only known there and further in.
            known = outer
            if nodes and prefix and not cls:
                self.work -= len(outer) // 20
                known = {**outer, **{n.name: prefix + n.name for n in nodes}}
            for node in nodes:
                name = prefix + node.name
                if isinstance(node, ast.ClassDef):
                    self._class(node, name, known)
                    todo.append((node.body, name + ".", name, known))
                else:
                    inside = {n.name: f"{name}.{n.name}" for n in _definitions(node.body)}
                    self._function(node, name, cls, {**known, **inside} if inside else known)
                    todo.append((node.body, name + ".", "", known))

    def _class(self, node: ast.ClassDef, name: str, known: Dict[str, str]) -> None:
        cls = self.module.classes[name] = Class(name)
        lookup = _Walk(self, Function(self.source.path, name), "", {}, known)
        cls.bases = [r for r in (lookup.ref(b) for b in node.bases) if r]
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                cls.fields[stmt.target.id] = bool(_type_names(stmt.annotation) & _TEXT_TYPES)
                kind = lookup.type_of(stmt.annotation)
                if kind:
                    cls.attributes[stmt.target.id] = kind
            elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                kind = lookup.ref(stmt.value.func)
                for target in stmt.targets:
                    if kind and isinstance(target, ast.Name):
                        cls.attributes[target.id] = kind

    def _function(self, node: _FunctionNode, name: str, cls: str, known: Dict[str, str]) -> None:
        a = node.args
        params = [p.arg for p in a.posonlyargs + a.args]
        decorators = {_last_name(d) for d in node.decorator_list}
        record = Function(
            self.source.path, name, params + [p.arg for p in a.kwonlyargs], len(params),
            a.vararg.arg if a.vararg else "", a.kwarg.arg if a.kwarg else "",
            bound=bool(cls) and "staticmethod" not in decorators)
        walk = _Walk(self, record, cls, {}, known)
        walk.parameters(node)
        try:
            walk.block(node.body, 0)
        finally:
            self._finish_function(record, walk, node, cls)

    def _finish_function(self, record: Function, walk: "_Walk", node: _FunctionNode, cls: str) -> None:
        record.returns = _either(walk.returned)
        if walk.returned_items and len({len(i) for i in walk.returned_items}) == 1:
            record.items = [_either(same) for same in zip(*walk.returned_items)]
        record.returns_type = walk.type_of(node.returns) if node.returns else record.returns.cls
        self.module.functions[record.name] = record
        if cls:
            attributes = self.module.classes[cls].attributes
            for key, value in walk.env.items():
                if value.cls and key.startswith("self.") and key.count(".") == 1 and "[" not in key:
                    attributes.setdefault(key[5:], value.cls)


def _definitions(body: Sequence[ast.stmt]) -> Iterable[Union[_FunctionNode, ast.ClassDef]]:
    """Functions and classes in *body*, also inside if, try, with and loops."""
    todo: List[ast.AST] = list(reversed(body))
    while todo:
        node = todo.pop()
        if isinstance(node, (*_FUNCTIONS, ast.ClassDef)):
            yield node
        elif isinstance(node, (ast.stmt, ast.ExceptHandler)) or type(node).__name__ == "match_case":
            todo.extend(c for c in reversed(list(ast.iter_child_nodes(node))) if not isinstance(c, ast.expr))


def _last_name(node: Optional[ast.AST]) -> str:
    if isinstance(node, ast.Call):
        node = node.func
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _type_names(node: ast.AST) -> Set[str]:
    """Names in an annotation, which may itself be a string."""
    names: Set[str] = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            names.add(n.id)
        elif isinstance(n, ast.Attribute):
            names.add(n.attr)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str):
            names |= set(re.findall(r"[A-Za-z_]\w*", n.value[:200]))
    return names


def _constant(node: Optional[ast.AST]) -> Any:
    return node.value if isinstance(node, ast.Constant) else None


def _route_of(decorator: ast.expr) -> Optional[str]:
    """The path in ``@app.route("/users/<name>")``."""
    if not isinstance(decorator, ast.Call) or not isinstance(decorator.func, ast.Attribute) \
            or decorator.func.attr not in _ROUTES:
        return None
    route = _constant(decorator.args[0]) if decorator.args else next(
        (_constant(k.value) for k in decorator.keywords if k.arg in ("path", "rule")), None)
    return route[:2000] if isinstance(route, str) else None


def _chain(node: ast.AST) -> Optional[List[str]]:
    """``a.b.c`` as a list of names, if it is nothing else."""
    parts: List[str] = []
    while isinstance(node, ast.Attribute) and len(parts) < 8:
        parts.append(node.attr)
        node = node.value
    if not isinstance(node, ast.Name):
        return None
    parts.append(node.id)
    return parts[::-1]


class _Walk:
    """Goes through the statements of one function in order."""

    def __init__(self, reader: _Reader, function: Function, cls: str, env: Dict[str, Value], known: Dict[str, str]):
        self.reader, self.function, self.cls = reader, function, cls
        self.env = env
        self.known = known                          # functions defined inside this or an outer function
        self.requests: Set[str] = set()             # names that hold a request
        self.models: Dict[str, Ref] = {}            # parameters that hold a model made from a request
        self.nested: Set[str] = set()               # names with separately known members
        self.returned: List[Value] = []
        self.returned_items: List[List[Value]] = []

    # -- helpers -- #

    def spend(self, amount: int = 1) -> None:
        self.reader.work -= amount
        if self.reader.work < 0:
            raise _OutOfWork

    def place(self, node: ast.AST) -> Place:
        return self.function.path, getattr(node, "lineno", 0)

    def source_at(self, node: ast.AST) -> Value:
        place = self.place(node)
        return Value({("s", *place): Flow(steps=(place,))})

    def qualified(self, node: ast.AST) -> str:
        """Full name of an imported or built-in function, else ''."""
        parts = _chain(node)
        if not parts or parts[0] in self.env:
            return ""
        target = self.reader.module.imports.get(parts[0])
        if target is None:
            defined = parts[0] in self.known or parts[0] in self.reader.globals or parts[0] in self.reader.defined
            return "" if len(parts) > 1 or defined else parts[0]
        return ".".join([target[1], *parts[1:]]) if target[0] == 0 else ""

    def ref(self, node: ast.AST) -> Optional[Ref]:
        """How to find the function or class that *node* names, if it can be in this project."""
        self.spend()
        parts = _chain(node)
        if parts is None:
            return self._method_of_result(node)
        first, rest = parts[0], parts[1:]
        if first in ("self", "cls") and self.cls and self.function.bound:
            if not rest:
                return (-1, self.cls)
            return self._attributes((-1, self.cls), rest, "self")
        value = self.env.get(first)
        if value is not None:
            return self._attributes(value.cls, rest, first) if value.cls and rest else None
        if first in self.known:
            return (-1, ".".join([self.known[first], *rest]))
        target = self.reader.module.imports.get(first)
        if target is None:
            return (-1, ".".join(parts))
        if target[0] == 0 and target[1].partition(".")[0] not in self.reader.tops:
            return None
        return (target[0], ".".join([target[1], *rest]))

    def _method_of_result(self, node: ast.AST) -> Optional[Ref]:
        """``super().method`` and ``Class().method``."""
        if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Call):
            return None
        inner = node.value.func
        if isinstance(inner, ast.Name) and inner.id == "super" and self.cls:
            return ("super", (-1, self.cls), node.attr)
        kind = self.ref(inner) if _chain(inner) else None
        return ("attr", kind, node.attr) if kind else None

    def _attributes(self, kind: Ref, names: List[str], base: str) -> Ref:
        for n, name in enumerate(names):
            base = f"{base}.{name}"
            held = self.env.get(base)
            kind = held.cls if held is not None and held.cls and n < len(names) - 1 else ("attr", kind, name)
        return kind

    def type_of(self, annotation: Optional[ast.AST]) -> Optional[Ref]:
        """The class an annotation such as ``Repo``, ``"Repo"`` or ``Optional[Repo]`` names."""
        node = annotation
        for _ in range(4):
            if isinstance(node, ast.Subscript) and _last_name(node.value) in ("Optional", "Annotated", "Final"):
                node = node.slice.elts[0] if isinstance(node.slice, ast.Tuple) and node.slice.elts else node.slice
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.BitOr):
                node = node.left
            elif isinstance(node, ast.Constant) and isinstance(node.value, str) and len(node.value) < 200:
                try:
                    node = ast.parse(node.value, mode="eval").body
                except (SyntaxError, ValueError, RecursionError, MemoryError):
                    return None
        if node is None or not _chain(node) or _last_name(node) in _TEXT_TYPES:
            return None
        return self.ref(node)

    @staticmethod
    def key(node: ast.AST) -> str:
        """``self.a['b']`` as a key for the environment, else ''."""
        tail: List[str] = []
        while len(tail) < 6:
            if isinstance(node, ast.Name):
                return node.id + "".join(reversed(tail))
            if isinstance(node, ast.Attribute):
                tail.append("." + node.attr)
                node = node.value
            elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) \
                    and isinstance(node.slice.value, (str, int)):
                tail.append(f"[{str(node.slice.value)[:80]!r}]")
                node = node.value
            else:
                return ""
        return ""

    def store(self, key: str, value: Value) -> None:
        root = re.split(r"[.\[]", key, maxsplit=1)[0]
        if key == root and root in self.nested:
            self.spend(len(self.env) // 20)
            for k in [k for k in self.env if k.startswith((root + ".", root + "["))]:
                del self.env[k]
            self.nested.discard(root)
        self.env[key] = value
        if key != root:
            self.nested.add(root)
            whole = root + "[*]"
            if value.atoms:
                self.env[whole] = _either([self.env.get(whole, EMPTY), value.tainted_only()])

    # -- parameters -- #

    def parameters(self, node: _FunctionNode) -> None:
        a = node.args
        every = a.posonlyargs + a.args + a.kwonlyargs
        defaults: Dict[str, Optional[ast.expr]] = dict(zip([p.arg for p in (a.posonlyargs + a.args)][::-1], a.defaults[::-1]))
        defaults.update(zip([p.arg for p in a.kwonlyargs], a.kw_defaults))
        from_route = self._route_parameters(node, every, defaults)
        for p in every + [q for q in (a.vararg, a.kwarg) if q]:
            self.env[p.arg] = self._parameter(p, p.arg in from_route)
        for default in list(a.defaults) + [d for d in a.kw_defaults if d]:
            self.eval(default, 0)

    def _parameter(self, p: ast.arg, from_route: bool) -> Value:
        types = _type_names(p.annotation) if p.annotation else set()
        if types & _REQUEST_TYPES or p.arg == "request" and not types \
                or p.arg == "req" and "falcon" in self.reader.frameworks:
            self.requests.add(p.arg)
            return EMPTY
        if types and not types & _TEXT_TYPES and types <= _NUMBER_TYPES | _WRAPPER_TYPES:
            return EMPTY
        atoms: Dict[Origin, Flow] = {("p", p.arg): Flow()}
        if from_route:
            atoms.update(self.source_at(p).atoms)
        return Value(atoms, "", self.type_of(p.annotation) if p.annotation else None)

    def _route_parameters(self, node: _FunctionNode, params: List[ast.arg],
                          defaults: Dict[str, Optional[ast.expr]]) -> Set[str]:
        """Parameters that the web framework fills in from the URL or the body."""
        found: Set[str] = set()
        for d in node.decorator_list if self.reader.frameworks else ():
            route = _route_of(d)
            if route is None:
                continue
            found |= {name for kind, name in _FLASK_PART.findall(route) if kind in ("", "string", "path")}
            if self.reader.frameworks & _API_FRAMEWORKS:
                found |= {name for name, kind in _STARLETTE_PART.findall(route) if kind in ("", "path", "str")}
                for p in params:
                    self._typed_parameter(p, defaults.get(p.arg), found)
        return found

    def _typed_parameter(self, p: ast.arg, default: Optional[ast.expr], found: Set[str]) -> None:
        """FastAPI and its relatives read the annotation: text, a number, a model or something of their own."""
        types = _type_names(p.annotation) if p.annotation else set()
        if types & {"Depends", "Security"} or _last_name(default) in ("Depends", "Security"):
            found.discard(p.arg)
        elif types & _TEXT_TYPES:
            found.add(p.arg)
        elif types and not types & _REQUEST_TYPES:
            found.discard(p.arg)
            model = self.type_of(p.annotation)
            if model:
                self.models[p.arg] = model

    # -- statements -- #

    def block(self, body: Sequence[ast.stmt], depth: int) -> bool:
        """Follow *body*; True if what comes after it is never reached."""
        if depth > _MAX_DEPTH:
            self.reader.module.cut_short = True
            return False
        for stmt in body:
            self.spend()
            handler = _STATEMENTS.get(type(stmt).__name__)
            if handler:
                if handler(self, stmt, depth):
                    return True
            else:
                self._other(stmt, depth)
        return False

    def _branches(self, runs: List[Callable[[], bool]]) -> bool:
        """Follow alternatives from the same starting point and join what they leave behind."""
        before, ends = self.env, []
        for run in runs:
            self.spend(1 + len(before) // 20)
            self.env = dict(before)
            if not run():
                ends.append(self.env)
        if not ends:
            self.env = before
            return True
        self._join(ends)
        return False

    def _join(self, ends: List[Dict[str, Value]]) -> None:
        first = ends[0]
        for other in ends[1:]:
            self.spend(1 + len(other) // 20)
            for key, value in other.items():
                mine = first.get(key)
                if mine is None:
                    first[key] = value
                elif mine is not value:
                    first[key] = _either([mine, value])
        self.env = first

    def _guarded(self, keys: Set[str], body: Sequence[ast.stmt], depth: int) -> Callable[[], bool]:
        def run() -> bool:
            self.clean(keys)
            return self.block(body, depth + 1)
        return run

    def clean(self, keys: Iterable[str]) -> None:
        for key in keys:
            self.env[key] = self.env.get(key, EMPTY).cleaned(_ALL)

    def _if(self, stmt: ast.If, depth: int) -> bool:
        """An if with all its elif parts, which are nested in the syntax tree."""
        ends: List[Dict[str, Value]] = []
        while True:
            self.eval(stmt.test, 0)
            yes, no = self.guards(stmt.test)
            before = self.env
            self.spend(1 + len(before) // 10)
            self.env = dict(before)
            if not self._guarded(yes, stmt.body, depth)():
                ends.append(self.env)
            self.env = dict(before)
            self.clean(no)
            if len(stmt.orelse) == 1 and isinstance(stmt.orelse[0], ast.If):
                stmt = stmt.orelse[0]
                continue
            if not self.block(stmt.orelse, depth + 1):
                ends.append(self.env)
            break
        if not ends:
            return True
        self._join(ends)
        return False

    def _for(self, stmt: Any, depth: int) -> bool:
        items = self.eval(stmt.iter, 0)

        def run() -> bool:
            self.assign(stmt.target, items.tainted_only(), None)
            self.block(stmt.body, depth + 1)
            return False
        self._branches([run, lambda: False])
        return self.block(stmt.orelse, depth + 1)

    def _while(self, stmt: ast.While, depth: int) -> bool:
        self.eval(stmt.test, 0)
        yes, no = self.guards(stmt.test)

        def run() -> bool:
            self._guarded(yes, stmt.body, depth)()
            return False
        self._branches([run, lambda: False])
        self.clean(no)
        return self.block(stmt.orelse, depth + 1)

    def _with(self, stmt: Any, depth: int) -> bool:
        for item in stmt.items:
            value = self.eval(item.context_expr, 0)
            if item.optional_vars is not None:
                self.assign(item.optional_vars, value, None)
        return self.block(stmt.body, depth + 1)

    def _try(self, stmt: Any, depth: int) -> bool:
        before = dict(self.env)
        self.spend(1 + len(before) // 10)
        ended = self.block(stmt.body, depth + 1) or self.block(stmt.orelse, depth + 1)
        after = self.env
        ends = [] if ended else [after]
        middle = dict(before)
        for key, value in after.items():        # an error can happen before or after an assignment
            if before.get(key) is not value:
                middle[key] = _either([before.get(key, EMPTY), value])
        for handler in stmt.handlers:
            self.spend(1 + len(middle) // 20)
            self.env = dict(middle)
            if handler.name:
                self.env[handler.name] = EMPTY
            if not self.block(handler.body, depth + 1):
                ends.append(self.env)
        if ends:
            self._join(ends)
        else:
            self.env = middle
        return self.block(stmt.finalbody, depth + 1) or not ends

    def _match(self, stmt: Any, depth: int) -> bool:
        subject, key = self.eval(stmt.subject, 0), self.key(stmt.subject)

        def case(part: Any) -> Callable[[], bool]:
            def run() -> bool:
                literal = all(type(p).__name__ in ("MatchValue", "MatchOr", "MatchSingleton", "Constant", "Load",
                                                   "Attribute", "Name") for p in ast.walk(part.pattern))
                for p in ast.walk(part.pattern):
                    name = getattr(p, "name", None) or getattr(p, "rest", None)
                    if isinstance(name, str):
                        self.store(name, subject.tainted_only())
                if literal and key:
                    self.clean([key])
                if part.guard is not None:
                    self.eval(part.guard, 0)
                    self.clean(self.guards(part.guard)[0])
                return self.block(part.body, depth + 1)
            return run
        self._branches([case(c) for c in stmt.cases] + [lambda: False])
        return False

    def _return(self, stmt: ast.Return, depth: int) -> bool:
        if stmt.value is not None:
            self.returned.append(self.eval(stmt.value, 0))
            items = stmt.value.elts if isinstance(stmt.value, ast.Tuple) else []
            plain = len(items) <= 20 and not any(isinstance(i, ast.Starred) for i in items)
            self.returned_items.append([self.quiet(i) for i in items] if plain else [])
        return True

    def _raise(self, stmt: ast.Raise, depth: int) -> bool:
        if stmt.exc is not None:
            self.eval(stmt.exc, 0)
        return True

    def _expression(self, stmt: ast.Expr, depth: int) -> bool:
        value: ast.expr = stmt.value.value if isinstance(stmt.value, ast.Await) else stmt.value
        self.eval(value, 0)
        if not isinstance(value, ast.Call):
            return False
        name = _last_name(value.func)
        if _CHECKER.search(name) or self.qualified(value.func) in _NUMBER_CALLS:
            self.clean(k for k in map(self.key, value.args) if k)       # it raises if the value is not allowed
        return name in _STOPS

    def _assert(self, stmt: ast.Assert, depth: int) -> bool:
        self.eval(stmt.test, 0)
        self.clean(self.guards(stmt.test)[0])
        return False

    def _assign(self, stmt: ast.Assign, depth: int) -> bool:
        value = self.eval(stmt.value, 0)
        for target in stmt.targets:
            self.assign(target, value, stmt.value)
        return False

    def _annotated(self, stmt: ast.AnnAssign, depth: int) -> bool:
        if stmt.value is not None:
            self.assign(stmt.target, self.eval(stmt.value, 0), stmt.value)
        return False

    def _augmented(self, stmt: ast.AugAssign, depth: int) -> bool:
        added, key = self.eval(stmt.value, 0), self.key(stmt.target)
        if key and isinstance(stmt.op, (ast.Add, ast.BitOr, ast.Mod)):
            self.store(key, self.concat([self.eval(stmt.target, 0), added], stmt))
        return False

    def _definition(self, stmt: Any, depth: int) -> bool:
        for d in stmt.decorator_list:
            self.eval(d, 0)
        self.env.pop(stmt.name, None)
        return False

    def _delete(self, stmt: ast.Delete, depth: int) -> bool:
        for target in stmt.targets:
            key = self.key(target)
            if key:
                self.store(key, EMPTY)
        return False

    def _other(self, stmt: ast.AST, depth: int) -> None:
        for child in ast.iter_child_nodes(stmt):
            if isinstance(child, ast.expr):
                self.eval(child, 0)

    def assign(self, target: ast.AST, value: Value, node: Optional[ast.AST], depth: int = 0) -> None:
        self.spend()
        if isinstance(target, (ast.Tuple, ast.List)) and depth < _MAX_DEPTH:
            for part, held, item in zip(target.elts, *self._unpacked(value, target.elts, node)):
                self.assign(part, held, item, depth + 1)
        elif isinstance(target, ast.Starred):
            self.store(self.key(target.value) or "*", value)
        elif isinstance(target, ast.Name):
            self._assign_name(target.id, value, node)
        elif self.key(target):
            self.store(self.key(target), value)
        elif isinstance(target, ast.Subscript) and value.atoms:       # d[name] = value
            base = self.key(target.value)
            if base:
                self.env[base] = _either([self.env.get(base, EMPTY), value.tainted_only()])

    def _assign_name(self, name: str, value: Value, node: Optional[ast.AST]) -> None:
        is_request = self._is_request(node)
        self.requests.discard(name)
        if is_request:
            self.requests.add(name)
        self.models.pop(name, None)
        if isinstance(node, ast.Dict) and 0 < len(node.keys) <= 200 \
                and all(isinstance(_constant(k), str) for k in node.keys):
            members = [(f"{name}[{str(_constant(k))[:80]!r}]", self.quiet(v)) for k, v in zip(node.keys, node.values)]
            self.store(name, EMPTY)
            for key, member in members:
                self.store(key, member)
            return
        self.store(name, value)

    def _unpacked(self, value: Value, targets: List[ast.expr],
                  node: Optional[ast.AST]) -> Tuple[List[Value], Sequence[Optional[ast.AST]]]:
        """What each of *targets* gets from ``a, b = value``, and the expressions behind it if they are known."""
        nothing: List[Optional[ast.AST]] = [None] * len(targets)
        if isinstance(node, (ast.Tuple, ast.List)) and len(node.elts) == len(targets):
            return [self.quiet(i) for i in node.elts], node.elts
        if isinstance(node, ast.Await):
            node = node.value
        if not isinstance(node, ast.Call) or any(isinstance(t, ast.Starred) for t in targets):
            return [value.tainted_only()] * len(targets), nothing
        return [Value({(*o, n) if o[0] == "c" and len(o) == 2 else o: f for o, f in value.atoms.items()})
                for n in range(len(targets))], nothing

    def quiet(self, node: ast.AST) -> Value:
        """Evaluate again without recording calls and sinks a second time."""
        calls, sinks = self.function.calls, self.function.sinks
        self.function.calls, self.function.sinks = list(calls), []
        try:
            value = self.eval(node, 0)
            if len(self.function.calls) > len(calls):
                calls.extend(self.function.calls[len(calls):])      # their numbers are in the value
            return value
        finally:
            self.function.calls, self.function.sinks = calls, sinks

    # -- conditions -- #

    def guards(self, test: ast.AST, depth: int = 0) -> Tuple[Set[str], Set[str]]:
        """Names that hold a checked value if *test* is true, and if it is false."""
        nothing: Tuple[Set[str], Set[str]] = (set(), set())
        if depth > 10:
            return nothing
        self.spend()
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            yes, no = self.guards(test.operand, depth + 1)
            return no, yes
        if isinstance(test, ast.BoolOp):
            parts = [self.guards(v, depth + 1) for v in test.values[:50]]
            yes_all, no_all = [p[0] for p in parts], [p[1] for p in parts]
            if isinstance(test.op, ast.And):
                return set().union(*yes_all), set.intersection(*no_all)
            return set.intersection(*yes_all), set().union(*no_all)
        if isinstance(test, ast.NamedExpr):
            return self.guards(test.value, depth + 1)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            return self._comparison(test.left, test.ops[0], test.comparators[0])
        if isinstance(test, ast.Call):
            return self._checked(test), set()
        return nothing

    def _comparison(self, left: ast.expr, op: ast.cmpop, right: ast.expr) -> Tuple[Set[str], Set[str]]:
        while isinstance(left, ast.Call) and isinstance(left.func, ast.Attribute) \
                and left.func.attr in ("lower", "upper", "strip") and not left.args:
            left = left.func.value                              # name.lower() in ALLOWED
        key = self.key(left)
        if not key:
            return set(), set()
        if isinstance(right, ast.Constant) and right.value is None:
            return set(), set()
        listed = isinstance(op, (ast.In, ast.NotIn))
        if any(origin[0] == "s" or not listed for origin in self.quiet(right).atoms):
            return set(), set()                                 # compared with another input
        if isinstance(op, (ast.In, ast.Eq)):
            return {key}, set()
        if isinstance(op, (ast.NotIn, ast.NotEq)):
            return set(), {key}
        return set(), set()

    def _checked(self, call: ast.Call) -> Set[str]:
        name = _last_name(call.func)
        if isinstance(call.func, ast.Attribute):
            if name in _CHECK_METHODS:
                return {self.key(call.func.value)} - {""}
            if name in ("match", "fullmatch"):
                return self._matched(call, name)
        if name == "isinstance" and len(call.args) == 2:
            types = _type_names(call.args[1])
            return {self.key(call.args[0])} - {""} if types and types <= {"int", "float", "bool", "UUID"} else set()
        if _CHECKER.search(name):
            return {self.key(a) for a in call.args} - {""}
        return set()

    def _matched(self, call: ast.Call, name: str) -> Set[str]:
        module = self.qualified(call.func) in ("re.match", "re.fullmatch", "regex.match", "regex.fullmatch")
        pattern = _constant(call.args[0]) if module and call.args else None
        if name == "match" and isinstance(pattern, str) and not pattern.endswith(("$", r"\Z", "$)", r"\Z)")):
            return set()                            # says nothing about the end of the text
        return {self.key(a) for a in call.args[1 if module else 0:][:1]} - {""}

    # -- expressions -- #

    def eval(self, node: Optional[ast.AST], depth: int) -> Value:
        self.spend()
        if node is None:
            return EMPTY
        if depth > _MAX_DEPTH:
            self.reader.module.cut_short = True
            return EMPTY
        handler = _EXPRESSIONS.get(type(node).__name__)
        if handler:
            return handler(self, node, depth + 1)
        self._visit(node, depth)
        return EMPTY

    def _visit(self, node: ast.AST, depth: int) -> None:
        """Look for calls inside something whose own value does not matter."""
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                self.eval(child, depth + 1)
            elif isinstance(child, (ast.keyword, ast.comprehension)):
                self._visit(child, depth + 1)

    def concat(self, values: Sequence[Value], node: ast.AST) -> Value:
        """Strings put together."""
        atoms: Dict[Origin, Flow] = {}
        for v in values:
            _merge_into(atoms, v.atoms)
        text = "".join(v.text or "\0" for v in values)[:_MAX_TEXT]
        if atoms and _SQL_TEXT.search(text):
            here = self.place(node)
            for origin, flow in atoms.items():
                if flow.built and flow.built[2] == self.function.name:
                    continue                        # more text added to the same statement
                steps = flow.steps if flow.steps[-1:] == (here,) else (flow.steps + (here,))[:_MAX_STEPS]
                atoms[origin] = flow._replace(sql=True, built=(*here, self.function.name), steps=steps)
        return Value(atoms, text)

    def _constant_value(self, node: ast.Constant, depth: int) -> Value:
        return Value(None, node.value[:_MAX_TEXT]) if isinstance(node.value, str) and node.value else EMPTY

    def _name(self, node: ast.Name, depth: int) -> Value:
        value = self.env.get(node.id)
        if value is None:
            return self.reader.globals.get(node.id, EMPTY)
        whole = self.env.get(node.id + "[*]") if node.id in self.nested else None
        return _either([value, whole]) if whole else value

    def _is_request(self, node: Optional[ast.AST]) -> bool:
        if isinstance(node, ast.Name):
            target = self.reader.module.imports.get(node.id) if node.id not in self.env else None
            return node.id in self.requests or target is not None and target[0] == 0 \
                and target[1].endswith(".request") and target[1].partition(".")[0] in _FRAMEWORKS
        if isinstance(node, ast.Attribute) and node.attr == "request":
            if isinstance(node.value, ast.Name) and node.value.id == "self":
                return "self.request" not in self.env
            return self.qualified(node) in ("flask.request", "bottle.request", "quart.request", "cherrypy.request")
        return False

    def _reads_request(self, node: ast.Attribute) -> bool:
        if not self._is_request(node.value):
            return False
        if node.attr in _REQUEST_CLEAR:
            return True
        own = isinstance(node.value, ast.Name)
        return node.attr in _REQUEST_OWN and (own or bool(self.reader.frameworks)) \
            or node.attr in _REQUEST_MORE and bool(self.reader.frameworks)

    def _attribute(self, node: ast.Attribute, depth: int) -> Value:
        key = self.key(node)
        known = self.env.get(key) if key else None
        if known is not None:
            return known
        if self._reads_request(node):
            return self.source_at(node)
        if isinstance(node.value, ast.Name) and node.value.id in self.models and node.value.id in self.env:
            place = self.place(node)
            return Value({("m", self.models[node.value.id], node.attr, *place): Flow(steps=(place,))})
        base = self.eval(node.value, depth)
        kind = self.ref(node) if key and self.cls and key.startswith("self.") else None
        if base.atoms and node.attr in _PASS_FIELDS:
            return Value(base.atoms, "", kind)
        return Value(None, "", kind) if kind else EMPTY

    def _subscript(self, node: ast.Subscript, depth: int) -> Value:
        key = self.key(node)
        known = self.env.get(key) if key else None
        if known is not None:
            return known
        if isinstance(node.slice, ast.Constant):
            if node.slice.value in _SERVER_KEYS:
                return EMPTY
            if isinstance(node.value, ast.Name) and node.value.id in self.env:
                return self.env[node.value.id].tainted_only()       # not what other keys hold
        else:
            self.eval(node.slice, depth)            # ALLOWED[name] gives one of the values of ALLOWED
        return self.eval(node.value, depth).tainted_only()

    def _joined(self, node: ast.JoinedStr, depth: int) -> Value:
        return self.concat([self.eval(v, depth) for v in node.values], node)

    def _formatted(self, node: ast.FormattedValue, depth: int) -> Value:
        value = self.eval(node.value, depth)
        spec = node.format_spec
        if isinstance(spec, ast.JoinedStr) and spec.values and _NUMBER_SPEC.search(str(_constant(spec.values[-1]) or "")):
            return EMPTY
        return value

    def _operation(self, node: ast.BinOp, depth: int) -> Value:
        # A long a + b + c ... is a deep tree, so take it apart without recursion.
        parts: List[Value] = []
        left: ast.expr = node
        while isinstance(left, ast.BinOp) and isinstance(left.op, ast.Add):
            self.spend()
            parts.append(self.eval(left.right, depth))
            left = left.left
        if parts:
            parts.append(self.eval(left, depth))
            if not any(p.atoms or p.text for p in parts):
                return EMPTY
            return self.concat(parts[::-1], node)
        if isinstance(node.op, ast.Mod):
            return self._percent(node, depth)
        first, second = self.eval(node.left, depth), self.eval(node.right, depth)
        if isinstance(node.op, ast.BitOr):
            return _either([first, second])
        return first.tainted_only() if isinstance(node.op, ast.Div) and "Path" in str(first.cls) else EMPTY

    def _percent(self, node: ast.BinOp, depth: int) -> Value:
        template = self.eval(node.left, depth)
        items = node.right.elts if isinstance(node.right, ast.Tuple) else [node.right]
        values = [self.eval(i, depth) for i in items]
        specs = [m for m in _FORMAT_SPEC.findall(template.text) if m[1] != "%"]
        if specs and len(specs) == len(values):
            values = [EMPTY if kind in "diouxXeEfFgGc" else v for (_, kind), v in zip(specs, values)]
        elif specs and all(kind in "diouxXeEfFgG" for _, kind in specs):
            values = []
        elif not template.text and not template.atoms:
            return EMPTY                                # a number
        return self.concat([template, *values], node)

    def _boolean(self, node: ast.BoolOp, depth: int) -> Value:
        saved: Dict[str, Optional[Value]] = {}
        out = []
        for v in node.values:
            out.append(self.eval(v, depth))
            yes, no = self.guards(v)
            for key in yes if isinstance(node.op, ast.And) else no:
                saved.setdefault(key, self.env.get(key))
                self.clean([key])
        self._restore(saved)
        return _either(out)

    def _conditional(self, node: ast.IfExp, depth: int) -> Value:
        self.eval(node.test, depth)
        out = []
        for keys, part in zip(self.guards(node.test), (node.body, node.orelse)):
            saved = {k: self.env.get(k) for k in keys}
            self.clean(keys)
            out.append(self.eval(part, depth))
            self._restore(saved)
        return _either(out)

    def _restore(self, saved: Dict[str, Optional[Value]]) -> None:
        for key, value in saved.items():
            if value is None:
                self.env.pop(key, None)
            else:
                self.env[key] = value

    def _collection(self, node: Any, depth: int) -> Value:
        return _either([self.eval(e, depth).tainted_only() for e in node.elts])

    def _dict(self, node: ast.Dict, depth: int) -> Value:
        for k in node.keys:
            self.eval(k, depth)
        return _either([self.eval(v, depth).tainted_only() for v in node.values])

    def _comprehension(self, node: Any, depth: int) -> Value:
        names = {n.id for g in node.generators for n in ast.walk(g.target) if isinstance(n, ast.Name)}
        saved = {n: self.env.get(n) for n in names}
        for g in node.generators:
            self.assign(g.target, self.eval(g.iter, depth).tainted_only(), None)
            for test in g.ifs:
                self.eval(test, depth)
                self.clean(k for k in self.guards(test)[0] if k in names)
        if isinstance(node, ast.DictComp):
            result = _either([self.eval(node.key, depth), self.eval(node.value, depth)])
        else:
            result = self.eval(node.elt, depth)
        self._restore(saved)
        return result

    def _lambda(self, node: ast.Lambda, depth: int) -> Value:
        names = [p.arg for p in node.args.posonlyargs + node.args.args + node.args.kwonlyargs]
        saved = {n: self.env.get(n) for n in names}
        self.env.update(dict.fromkeys(names, EMPTY))
        self.eval(node.body, depth)
        self._restore(saved)
        return EMPTY

    def _inner(self, node: Any, depth: int) -> Value:
        return self.eval(node.value, depth)

    def _walrus(self, node: ast.NamedExpr, depth: int) -> Value:
        value = self.eval(node.value, depth)
        self.assign(node.target, value, node.value)
        return value

    # -- calls -- #

    def _call(self, node: ast.Call, depth: int) -> Value:
        args = [self.eval(a.value if isinstance(a, ast.Starred) else a, depth) for a in node.args]
        keywords = {k.arg: self.eval(k.value, depth) for k in node.keywords if k.arg}
        for k in node.keywords:
            if not k.arg:
                self.eval(k.value, depth)
        name = self.qualified(node.func)
        self._sinks(node, name, args, keywords)
        known = self._function_result(node, name, args, keywords)
        if known is not None:
            return known
        if isinstance(node.func, ast.Attribute):
            known = self._method(node, node.func, args, keywords, depth)
            owner = self.env.get(self.key(node.func.value)) if known is not None else None
            if owner is not None and owner.cls:     # an object of this project can have a get() of its own
                return _either([known or EMPTY, self._project_call(node, args, keywords)])
        return self._project_call(node, args, keywords) if known is None else known

    def _function_result(self, node: ast.Call, name: str, args: List[Value], keywords: Dict[str, Value]) -> Optional[Value]:
        """The result of a well-known function; None if *name* is not one."""
        if name in _PASS:
            result = _either(args + list(keywords.values()))
            if name in ("str", "sqlalchemy.text", "sqlalchemy.sql.text", "textwrap.dedent"):
                return result
            return Value(result.atoms, result.text, (0, "Path") if name == "pathlib.Path" else None)
        if name in ("re.sub", "regex.sub") and len(args) > 2:
            pattern = _constant(node.args[0])
            return EMPTY if isinstance(pattern, str) and "[^" in pattern else _either(args[1:3])
        if name in ("shlex.quote", "pipes.quote"):
            return args[0].cleaned(SHELL) if args else EMPTY
        if name in ("map", "functools.reduce") and len(args) > 1:
            clean = self.qualified(node.args[0]) in _NUMBER_CALLS or _ESCAPER.search(_last_name(node.args[0]))
            return EMPTY if clean else args[1]
        return None

    def _is_input_call(self, func: ast.Attribute) -> bool:
        """``request.get_json()`` and Tornado's ``self.get_argument()``."""
        if func.attr in _HANDLER_CALLS:
            return isinstance(func.value, ast.Name) and func.value.id == "self"
        return func.attr in _REQUEST_CALLS and self._is_request(func.value) \
            and (bool(self.reader.frameworks) or func.attr == "get_json")

    def _method(self, node: ast.Call, func: ast.Attribute, args: List[Value], keywords: Dict[str, Value],
                depth: int) -> Optional[Value]:
        """The result of a method of a string, a container or a request; None if it may be something else."""
        method = func.attr
        if self._is_input_call(func):
            return self.source_at(node)
        receiver = self.eval(func.value, depth)
        if not receiver.atoms and self.qualified(func):
            return None                             # a function of a module
        known = bool(receiver.atoms or receiver.text)
        if method == "join" and len(args) == 1:
            return self.concat([receiver, args[0]], node) if known or args[0].atoms or args[0].text else EMPTY
        if method in _GROWS:
            self._grow(self.key(func.value), args)
            if method != "setdefault" and (receiver.atoms or receiver.cls is None):
                return EMPTY
        return self._text_method(node, method, receiver, args, keywords) if known else None

    def _text_method(self, node: ast.Call, method: str, receiver: Value, args: List[Value],
                     keywords: Dict[str, Value]) -> Optional[Value]:
        if method == "format":
            return self.concat([receiver, *args, *keywords.values()], node)
        if method == "replace" and len(args) > 1:
            quotes = _constant(node.args[0]) in ("'", '"', "`", ";", "\\")
            return _either([receiver.cleaned(SQL) if quotes else receiver, args[1]])
        return self._passed_on(node, method, receiver, args) if method in _PASS_METHODS else None

    def _grow(self, key: str, args: List[Value]) -> None:
        """``parts.append(value)``"""
        if key and any(a.atoms for a in args):
            self.env[key] = _either([self.env.get(key, EMPTY), *[a.tainted_only() for a in args]])

    def _passed_on(self, node: ast.Call, method: str, receiver: Value, args: List[Value]) -> Value:
        if _constant(node.args[0] if node.args else None) in _SERVER_KEYS:
            return EMPTY
        chosen = next((k.value for k in node.keywords if k.arg == "type"), None)
        if chosen is not None and self.qualified(chosen) in _NUMBER_CALLS:
            return EMPTY                            # request.args.get("page", type=int)
        fallback = args[1:2] if method in ("get", "pop", "setdefault") else []
        return _either([Value(receiver.atoms, receiver.text), *fallback])

    def _project_call(self, node: ast.Call, args: List[Value], keywords: Dict[str, Value]) -> Value:
        ref = self.ref(node.func)
        if ref is None:
            return EMPTY
        if ref[0] == -1 and ref[1] in _BUILTINS and ref[1] not in self.known and ref[1] not in self.reader.defined:
            return EMPTY
        if any(isinstance(a, ast.Starred) for a in node.args):
            cut = next(n for n, a in enumerate(node.args) if isinstance(a, ast.Starred))
            args = args[:cut]                       # nobody knows which parameter gets what
        contexts = _ALL if _ESCAPER.search(_last_name(node.func)) else 0
        self.function.calls.append(Call(ref, node.lineno, args, keywords))
        return Value({("c", len(self.function.calls) - 1): Flow(clean=contexts)}, "", ref)

    # -- dangerous calls -- #

    def _sinks(self, node: ast.Call, name: str, args: List[Value], keywords: Dict[str, Value]) -> None:
        first = args[0] if args else next(iter(keywords.values()), EMPTY)
        if name in _DANGEROUS:
            self._sink(_DANGEROUS[name], node, first)
        elif name in _SUBPROCESS:
            self._process(node, args[0] if args else keywords.get("args", EMPTY))
        elif name in _YAML and not self._has_safe_loader(node):
            self._sink("PY-YAML", node, first)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_METHODS:
            value = args[0] if args else next((keywords[k] for k in _SQL_KEYWORDS if k in keywords), EMPTY)
            self._sink("PY-SQLI", node, value, bool(_DATABASE.search(_last_name(node.func.value))))

    @staticmethod
    def _has_safe_loader(node: ast.Call) -> bool:
        loader = [k.value for k in node.keywords if k.arg == "Loader"] or node.args[1:2]
        return bool(loader) and _last_name(loader[0]) in _SAFE_YAML

    def _process(self, node: ast.Call, value: Value) -> None:
        """subprocess.run() and its relatives are only dangerous with a shell."""
        command = node.args[0] if node.args else None
        if _constant(next((k.value for k in node.keywords if k.arg == "shell"), None)) is True:
            self._sink("PY-SHELL", node, value)
        elif isinstance(command, (ast.List, ast.Tuple)) and len(command.elts) > 2 \
                and _constant(command.elts[0]) in _SHELLS \
                and str(_constant(command.elts[1])).lower() in ("-c", "/c", "-command", "-lc"):
            self._sink("PY-SHELL", node, self.quiet(command.elts[2]))

    def _sink(self, rule: str, node: ast.AST, value: Value, direct: bool = True) -> None:
        if value.atoms and len(self.function.sinks) < _MAX_SINKS:
            self.function.sinks.append(Sink(rule, self.place(node)[1], value, direct))


_BUILTINS = frozenset(dir(builtins))
_STATEMENTS: Dict[str, Callable[[_Walk, Any, int], bool]] = {
    "If": _Walk._if, "For": _Walk._for, "AsyncFor": _Walk._for, "While": _Walk._while,
    "With": _Walk._with, "AsyncWith": _Walk._with, "Try": _Walk._try, "TryStar": _Walk._try, "Match": _Walk._match,
    "Return": _Walk._return, "Raise": _Walk._raise, "Expr": _Walk._expression, "Assert": _Walk._assert,
    "Assign": _Walk._assign, "AnnAssign": _Walk._annotated, "AugAssign": _Walk._augmented,
    "FunctionDef": _Walk._definition, "AsyncFunctionDef": _Walk._definition, "ClassDef": _Walk._definition,
    "Delete": _Walk._delete,
    "Continue": lambda walk, stmt, depth: True, "Break": lambda walk, stmt, depth: True,
}
_EXPRESSIONS: Dict[str, Callable[[_Walk, Any, int], Value]] = {
    "Constant": _Walk._constant_value, "Name": _Walk._name, "Attribute": _Walk._attribute,
    "Subscript": _Walk._subscript, "JoinedStr": _Walk._joined, "FormattedValue": _Walk._formatted,
    "BinOp": _Walk._operation, "BoolOp": _Walk._boolean, "IfExp": _Walk._conditional,
    "List": _Walk._collection, "Tuple": _Walk._collection, "Set": _Walk._collection, "Dict": _Walk._dict,
    "ListComp": _Walk._comprehension, "SetComp": _Walk._comprehension, "GeneratorExp": _Walk._comprehension,
    "DictComp": _Walk._comprehension, "Lambda": _Walk._lambda, "NamedExpr": _Walk._walrus, "Call": _Walk._call,
    "Await": _Walk._inner, "Starred": _Walk._inner,
}


# --------------------------------------------------------------------------- #
# Finding what a name stands for
# --------------------------------------------------------------------------- #

_ROOT_FOLDERS = frozenset(("src", "lib", "python", "backend", "server", "app", "apps"))


def _module_name(path: str) -> str:
    name = path.rpartition(".")[0].replace("/", ".")
    return name[:-len(".__init__")] if name.endswith(".__init__") else "" if name == "__init__" else name


class _Names:
    """Looks up functions and classes by the names that files import."""

    def __init__(self, paths: Iterable[str]):
        self.paths: Dict[str, str] = {}                 # dotted name from the scanned folder -> file
        self.by_end: Dict[str, List[str]] = {}          # the last parts of a dotted name -> dotted names
        for path in paths:
            name = _module_name(path)
            if name in self.paths and not path.endswith("/__init__.py"):
                continue                                # a package goes before a module of the same name
            self.paths[name] = path
        for name in self.paths:
            tail = name
            for _ in range(12):
                self.by_end.setdefault(tail, []).append(name)
                _, dot, tail = tail.partition(".")
                if not dot:
                    break
        self.modules: Dict[str, Module] = {}            # by path
        self._found: Dict[Tuple[str, Ref], Any] = {}
        self._steps = 0

    def tops(self) -> Set[str]:
        """First parts of every name that an import could use for a file of this project."""
        return {part for name in self.paths for part in name.split(".")} - {""}

    def module_path(self, importer: str, name: str) -> Optional[str]:
        """The file that ``import name`` means inside *importer*."""
        candidates = self.by_end.get(name, [])[:200]
        if name.partition(".")[0] in _STDLIB:
            candidates = [name] if name in self.paths else []
        folder = importer.rpartition("/")[0].replace("/", ".") + "."
        best: List[Tuple[int, str]] = []
        for full in candidates:
            root = full[:-len(name) - 1] if full != name else ""
            if not root:
                best.append((0, full))
            elif folder.startswith(root + "."):
                best.append((len(root), full))
            elif root.rpartition(".")[2] in _ROOT_FOLDERS:
                best.append((-1, full))
        if not best:
            return None
        best.sort(reverse=True)
        if len(best) > 1 and best[0][0] == best[1][0]:
            return None                                 # could be either
        return self.paths[best[0][1]]

    def find(self, path: str, ref: Ref) -> Any:
        """The Function, Class or (for a module variable) type that *ref* means in *path*."""
        key = (path, ref)
        if key not in self._found:
            self._found[key] = None                     # in case it leads back here
            self._steps = _FIND_WORK
            self._found[key] = self._find(path, ref, 0)
        return self._found[key]

    def _find(self, path: str, ref: Ref, depth: int) -> Any:
        self._steps -= 1
        if depth > 12 or self._steps < 0:
            return None
        if ref[0] in ("attr", "super"):
            owner = self._type(path, ref[1], depth + 1)
            look = self._member if ref[0] == "attr" else self._inherited
            return look(*owner, ref[2], depth + 1) if owner else None
        level, dotted = ref
        parts = dotted.split(".")
        if level == -1:
            return self._symbol(path, parts, depth + 1)
        package = path.split("/")[:-1]
        if level - 1 > len(package):
            return None
        base = package[:len(package) - (level - 1)] if level else []
        for cut in range(min(len(parts), 8), -1 if level else 0, -1):
            name = ".".join(base + parts[:cut])
            target = self.paths.get(name) if level else self.module_path(path, name)
            if target not in self.modules:
                continue
            if cut == len(parts):
                return None                             # a module, not something in it
            found = self._symbol(str(target), parts[cut:], depth + 1)
            if found is not None:
                return found
        return None

    def _symbol(self, path: str, parts: List[str], depth: int) -> Any:
        module = self.modules.get(path)
        self._steps -= 1
        if module is None or depth > 12 or self._steps < 0:
            return None
        name = ".".join(parts)
        if name in module.functions:
            return module.functions[name]
        if name in module.classes:
            return module, module.classes[name]
        first, rest = parts[0], parts[1:]
        if first in module.classes and rest:
            return self._path_of(module, module.classes[first], rest, depth)
        if first in module.imports:
            level, base = module.imports[first]
            return self._find(path, (level, ".".join([base, *rest])), depth + 1)
        if first in module.objects:
            kind = module.objects[first]
            for n in rest:
                kind = ("attr", kind, n)
            return self._find(path, kind, depth + 1) if rest else None
        for level, base in module.stars[:20]:
            found = self._find(path, (level, f"{base}.{name}" if base else name), depth + 1)
            if found is not None:
                return found
        return None

    def _path_of(self, module: Module, cls: Class, names: List[str], depth: int) -> Any:
        found = self._member(module, cls, names[0], depth)
        for name in names[1:]:
            if not isinstance(found, tuple):
                return None
            found = self._member(found[0], found[1], name, depth)
        return found

    def _type(self, path: str, ref: Ref, depth: int) -> Optional[Tuple[Module, Class]]:
        """The class of the object that calling or holding *ref* gives."""
        found = self._find(path, ref, depth)
        for _ in range(4):
            if not isinstance(found, Function):
                break
            if found.returns_type is None:
                return None
            found = self._find(found.path, found.returns_type, depth + 1)
        return found if isinstance(found, tuple) else None

    def _member(self, module: Module, cls: Class, name: str, depth: int) -> Any:
        for owner, c in self._bases(module, cls, depth):
            method = owner.functions.get(f"{c.name}.{name}")
            if method:
                return method
            kind = c.attributes.get(name)
            if kind:
                return self._type(owner.path, kind, depth + 1)
        return None

    def _inherited(self, module: Module, cls: Class, name: str, depth: int) -> Any:
        for owner, c in self._bases(module, cls, depth)[1:]:
            method = owner.functions.get(f"{c.name}.{name}")
            if method:
                return method
        return None

    def _bases(self, module: Module, cls: Class, depth: int) -> List[Tuple[Module, Class]]:
        """The class and what it inherits from, nearest first."""
        out, seen = [(module, cls)], {(module.path, cls.name)}
        for owner, c in out:                            # grows while it is read
            for base in c.bases[:10]:
                found = self._find(owner.path, base, depth + 1)
                if isinstance(found, tuple) and (found[0].path, found[1].name) not in seen and len(out) < 30:
                    seen.add((found[0].path, found[1].name))
                    out.append(found)
        return out

    def callee(self, path: str, ref: Ref) -> Tuple[Optional[Function], int]:
        """The function that a call runs, and how many of its parameters the caller does not write."""
        found = self.find(path, ref)
        if isinstance(found, tuple):
            made = self._member(found[0], found[1], "__init__", 0)
            return (made, 1) if isinstance(made, Function) else (None, 0)
        if not isinstance(found, Function):
            return None, 0
        # Class.method(obj, x) writes all of them, obj.method(x) does not.
        return found, int(found.bound and not (isinstance(ref[0], int) and self._named_class(path, ref)))

    def _named_class(self, path: str, ref: Ref) -> bool:
        owner = ref[1].rpartition(".")[0]
        return bool(owner) and isinstance(self.find(path, (ref[0], owner)), tuple)

    def field(self, path: str, ref: Ref, name: str) -> bool:
        """True if *name* is a field of a model class that can hold text."""
        found = self.find(path, ref)
        if not isinstance(found, tuple):
            return False
        return next((c.fields[name] for _, c in self._bases(found[0], found[1], 0) if name in c.fields), False)


# --------------------------------------------------------------------------- #
# Combining the records
# --------------------------------------------------------------------------- #

class Reached(NamedTuple):
    """Request data arriving at a dangerous call."""

    rule: str
    path: str               # of the dangerous call
    line: int
    function: str
    flow: Flow


_SinkKey = Tuple[str, str, str, int, str, bool]         # parameter, rule, file, line, function, direct


class _Project:
    """Passes what is known about each function on to its callers until nothing changes."""

    def __init__(self, names: _Names):
        self.names = names
        self.functions = [f for path in sorted(names.modules) for f in names.modules[path].functions.values()]
        self.results: Dict[int, Dict[Origin, Flow]] = {id(f): {} for f in self.functions}
        self.items: Dict[int, List[Dict[Origin, Flow]]] = {id(f): [{} for _ in f.items] for f in self.functions}
        self.sinks: Dict[int, Dict[_SinkKey, Flow]] = {id(f): {} for f in self.functions}
        self.targets: Dict[int, List[Tuple[Optional[Function], int]]] = {}
        self.callers: Dict[int, List[Function]] = {}
        self.reached: Dict[Tuple[Any, ...], Reached] = {}
        self.work = _JOIN_WORK
        self.cut_short = False

    def solve(self) -> List[Reached]:
        for f in self.functions:
            self.targets[id(f)] = [self.names.callee(f.path, c.ref) for c in f.calls]
            for callee, _ in self.targets[id(f)]:
                if callee is not None:
                    self.callers.setdefault(id(callee), []).append(f)
        waiting: Deque[Function] = deque(self._callees_first())
        queued = {id(f) for f in waiting}
        while waiting:
            if self.work <= 0:
                self.cut_short = True
                break
            f = waiting.popleft()
            queued.discard(id(f))
            if self._update(f):
                for caller in self.callers.get(id(f), ()):
                    if id(caller) not in queued:
                        queued.add(id(caller))
                        waiting.append(caller)
        return list(self.reached.values())

    def _callees_first(self) -> List[Function]:
        """Functions in an order in which most are ready when their turn comes."""
        out: List[Function] = []
        seen: Set[int] = set()
        for start in self.functions:
            if id(start) in seen:
                continue
            seen.add(id(start))
            stack = [(start, iter(self.targets[id(start)]))]
            while stack:
                f, rest = stack[-1]
                for callee, _ in rest:
                    if callee is not None and id(callee) not in seen:
                        seen.add(id(callee))
                        stack.append((callee, iter(self.targets[id(callee)])))
                        break
                else:
                    out.append(f)
                    stack.pop()
        return out

    def _update(self, f: Function) -> bool:
        """Work out *f* again; True if its callers need to know."""
        results: Dict[Tuple[int, ...], Dict[Origin, Flow]] = {}     # by call, and by call and item
        changed = False
        self.work -= 1
        for n, (call, (callee, skipped)) in enumerate(zip(f.calls, self.targets[id(f)])):
            self.work -= 1
            if callee is not None:
                via = (f.path, call.line)
                given: Dict[str, Dict[Origin, Flow]] = {}
                for i, returned in enumerate([self.results[id(callee)], *self.items[id(callee)]]):
                    result = results[(n, i - 1) if i else (n,)] = {}
                    for origin, flow in returned.items():
                        if origin[0] == "p":
                            for o, g in self._given(f, call, callee, skipped, origin[1], given, results).items():
                                _merge_into(result, {o: _then(g, flow, via)})
                        else:
                            _merge_into(result, {origin: _then(flow, Flow(), via)})
                for key, flow in list(self.sinks[id(callee)].items()):
                    for o, g in self._given(f, call, callee, skipped, key[0], given, results).items():
                        changed |= self._arrive(f, o, key, _then(g, flow, via))
        for sink in f.sinks:
            here = Flow(steps=((f.path, sink.line),))
            for o, g in self._expand(f, sink.value, results).items():
                key = ("", sink.rule, f.path, sink.line, f.name, sink.direct)
                changed |= self._arrive(f, o, key, _then(g, here))
        for value, known in zip([f.returns, *f.items], [self.results[id(f)], *self.items[id(f)]]):
            changed |= _merge_into(known, self._expand(f, value, results))
        return changed

    def _given(self, f: Function, call: Call, callee: Function, skipped: int, name: str,
               given: Dict[str, Dict[Origin, Flow]], results: Dict[Tuple[int, ...], Dict[Origin, Flow]]) -> Dict[Origin, Flow]:
        """What *call* passes for the parameter *name*."""
        if name in given:
            return given[name]
        values: List[Value] = []
        if name == callee.rest:
            values = call.args[max(0, callee.positional - skipped):]
        elif name == callee.named:
            values = [v for k, v in call.keywords.items() if k not in callee.params]
        elif name in call.keywords:
            values = [call.keywords[name]]
        elif name in callee.params[:callee.positional]:
            at = callee.params.index(name) - skipped
            values = call.args[at:at + 1] if at >= 0 else []
        out: Dict[Origin, Flow] = {}
        for value in values:
            _merge_into(out, self._expand(f, value, results))
        given[name] = out
        return out

    def _expand(self, f: Function, value: Value,
                results: Dict[Tuple[int, ...], Dict[Origin, Flow]]) -> Dict[Origin, Flow]:
        """Replace the results of calls in *value* by what those calls return."""
        out: Dict[Origin, Flow] = {}
        for origin, flow in value.atoms.items():
            self.work -= 1
            if origin[0] == "c":
                whole = results.get((origin[1],), {})
                _merge_into(out, {o: _then(g, flow) for o, g in results.get(origin[1:], whole).items()})
            elif origin[0] != "m":
                _merge_into(out, {origin: flow})
            elif self.names.field(f.path, origin[1], origin[2]):
                _merge_into(out, {("s", *origin[3:]): flow})
        return out

    def _arrive(self, f: Function, origin: Origin, key: _SinkKey, flow: Flow) -> bool:
        _, rule, path, line, function, direct = key
        if flow.clean & RULES[rule][0]:
            return False
        if origin[0] == "p":
            known = self.sinks[id(f)]
            mine = (origin[1], *key[1:])
            if mine not in known and len(known) >= _MAX_SINKS:
                return False
            return _merge_into(known, {mine: flow})     # type: ignore[arg-type, dict-item]
        if rule != "PY-SQLI" or flow.sql or direct:
            place = flow.built[:2] if flow.built else ()
            found = (rule, path, line, origin, place)
            old = self.reached.get(found)
            if old is None or (len(flow.steps), flow.steps) < (len(old.flow.steps), old.flow.steps):
                self.reached[found] = Reached(rule, path, line, function, flow)
        return False


# --------------------------------------------------------------------------- #
# The result
# --------------------------------------------------------------------------- #

class ProjectFlow:
    """Collects the files of one project, then says where request data ends up."""

    def __init__(self, sources: Sequence[SourceFile]):
        self.sources = {s.path: s for s in sources if not s.is_test}    # what a test sends is no request data
        used = self.sources.values()
        # A library without any request handling, or without anything dangerous, needs none of this.
        self.wanted = any(_HAS_INPUT.search(s.text) for s in used) and any(_HAS_SINK.search(s.text) for s in used)
        self.names = _Names(self.sources) if self.wanted else _Names(())
        self._tops = self.names.tops()
        self._work = _TOTAL_WORK
        self.notes: List[str] = []
        self._cut: List[str] = []
        self._left_out = 0

    def add(self, source: SourceFile, tree: Optional[ast.Module]) -> None:
        if not self.wanted or tree is None or source.path not in self.sources:
            return
        if self._work <= 0:
            self._left_out += 1
            return
        reader = _Reader(source, tree, self._tops)
        try:
            module = reader.read()
        except RecursionError:                      # must not cost the findings of the other files
            module = reader.module
            module.cut_short = True
        self._work -= _FILE_WORK - max(0, reader.work)
        self.names.modules[source.path] = module
        if module.cut_short:
            self._cut.append(source.path)

    def finish(self, findings: List[AgentFinding]) -> List[AgentFinding]:
        """New findings. Those already in *findings* get the way the data took added instead."""
        if not self.wanted:
            return []
        project = _Project(self.names)
        reached = project.solve()
        self._explain_limits(project.cut_short)
        known: Dict[Tuple[str, str, int], List[AgentFinding]] = {}
        for f in findings:
            known.setdefault((f.rule, f.path, f.line), []).append(f)
        out: List[AgentFinding] = []
        for (rule, path, line), flows in sorted(self._places(reached, known).items()):
            note = self._note(flows)
            if (rule, path, line) not in known:
                _, message, fix, cwe = RULES[rule]
                out.append(AgentFinding(rule, Severity.HIGH, message + note, path, line,
                                        self.sources[path].line_at(line)[:160], fix, cwe))
            elif _crosses(flows):
                for f in known[rule, path, line]:
                    f.message += note
        return out

    def _explain_limits(self, cut_short: bool) -> None:
        if self._cut:
            more = f" and {len(self._cut) - 3} more" if len(self._cut) > 3 else ""
            self.notes.append(f"{', '.join(self._cut[:3])}{more}: too tangled to follow request data through completely")
        if self._left_out or cut_short:
            self.notes.append("the project is too large to follow request data through all of it"
                              + (f"; {self._left_out} file(s) were only checked by themselves" if self._left_out else ""))

    @staticmethod
    def _places(reached: List[Reached], known: Container[Tuple[str, str, int]]) -> Dict[Tuple[str, str, int], List[Flow]]:
        """Where to report what: several ways to one place make one finding."""
        places: Dict[Tuple[str, str, int], List[Flow]] = {}
        for r in reached:
            place, built = (r.rule, r.path, r.line), r.flow.built
            # Where a helper only runs the statement it is given, the caller that builds it needs the fix.
            if r.rule == "PY-SQLI" and place not in known and built and built[::2] != (r.path, r.function):
                place = (r.rule, built[0], built[1])
            places.setdefault(place, []).append(r.flow)
        return places

    @staticmethod
    def _note(flows: List[Flow]) -> str:
        shortest = min(flows, key=_length)
        way = " -> ".join(f"{path}:{line}" for path, line in shortest.steps)
        others = len({f.steps[0] for f in flows}) - 1
        return f"{PATH_NOTE}{way}" + (f", and from {others} other place(s)." if others else ".")


def _length(flow: Flow) -> Tuple[int, Tuple[Place, ...]]:
    return len(flow.steps), flow.steps


def _crosses(flows: List[Flow]) -> bool:
    return any(len({path for path, _ in f.steps}) > 1 for f in flows)
