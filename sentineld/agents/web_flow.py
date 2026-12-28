"""Follows request input between the files of a JavaScript, TypeScript or PHP project,
to SQL, shell commands, code and unserialize().

polyglot.py walks through one file. Here a second walk starts in the files that read
request input. Where it meets a call to a function of the project, it goes through the
body of that function with the values that are passed, and brings back what it returns.
The same is done for a PHP file that is included. Only input that really arrives counts,
so this never reports a value that is merely unknown.

Scanned files are untrusted: the way a call leads through functions is limited in depth,
a function is walked for a limited number of different inputs, and all steps are counted.
"""

from __future__ import annotations

import copy
import posixpath
import re
from collections import Counter, OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Set, Tuple

from .base import AgentFinding, SourceFile
from .polyglot import (_ALL, _NUMERIC_CASTS, _CONST, _RULES, _UNKNOWN, _WORK, _Flow, _Frame, _JsFlow, _PhpFlow, _PHP_SQL_TEXT, _SQL_START, _Val, flow_for)
from .python_flow import PATH_NOTE

_TOTAL_WORK = 25_000_000        # steps of the walk, for the whole project
# Paths, addresses, redirects and HTML are left to the walk through one file. Whether those are safe is mostly
# decided by checks that are spread over the program, so across files nearly all of them were false alarms.
_FOLLOWED = frozenset(("JS-SQLI", "JS-SHELL", "JS-EVAL", "PHP-SQLI", "PHP-EXEC", "PHP-UNSERIALIZE"))
_MAX_DEPTH = 6                  # calls inside calls
_MAX_INPUTS = 20                # different inputs for one function
_MAX_STEPS = 10                 # places named in a message
_CACHE_TOKENS = 400_000         # tokens kept in memory at a time

_READS_INPUT = {
    "js": re.compile(r"\b(?:_?req|request|ctx|context)\b\s*(?:\??\.|\[)|\bevent\.|\(\s*\{[^}]{0,200}\}\s*(?::[^,)]{0,60})?,\s*_?res\b"),
    "php": re.compile(r"\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|\$HTTP_|php://input|filter_input")}
_JS_ENDINGS = ("", ".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx", "/index.js", "/index.ts", "/index.mjs")
_NOT_A_NAME = frozenset(("if", "for", "while", "switch", "catch", "with", "function", "return", "constructor"))

_SUPERGLOBALS = frozenset(("$_GET", "$_POST", "$_REQUEST", "$_COOKIE"))
_FILTERS = re.compile(r"(?i)saniti|clean|filter|escape|secur|xss|strip_tags|htmlspecialchars|htmlentities")

_APPROVES = re.compile(r"(?i)exists?$|^is_?(?:an?_?)?\w*(?:file|plugin|theme|page|user|name|id|key|type|url|path|dir|slug)$|^is_an?_")
_PHP_BUILT_IN = frozenset("file_exists is_file is_dir is_link is_a class_exists function_exists method_exists "
                          "property_exists interface_exists is_uploaded_file".split())

Place = Tuple[str, int]


@dataclass(eq=False)
class Function:
    """Where a function is, as token numbers of its file."""

    path: str
    params: Tuple[int, int]
    body: Tuple[int, int]
    expression: bool = False            # x => value
    owner: str = ""                     # the class it belongs to
    walked: int = 0


@dataclass
class Index:
    """What a file offers to others and takes from them."""

    language: str
    functions: Dict[str, Function] = field(default_factory=dict)
    members: Dict[str, Dict[str, Function]] = field(default_factory=dict)      # class or object -> its functions
    parents: Dict[str, str] = field(default_factory=dict)
    ranges: List[Tuple[int, int, str]] = field(default_factory=list)            # where the body of a class is
    imports: Dict[str, Tuple[str, str]] = field(default_factory=dict)           # name -> module and name there
    exports: Dict[str, str] = field(default_factory=dict)
    passed_on: List[Tuple[str, str, str]] = field(default_factory=list)         # exported, module, name there
    instances: Dict[str, str] = field(default_factory=dict)                     # variable -> class
    globals: Dict[str, _Val] = field(default_factory=dict)                      # at the end of the file
    includes: List[str] = field(default_factory=list)
    routes: List[Tuple[str, bool]] = field(default_factory=list)                # part of a URL, limited to a pattern
    filtered: List[str] = field(default_factory=list)                           # $_GET = clean($_GET)


class Trace(NamedTuple):
    steps: Tuple[Place, ...]
    built: Optional[Tuple[Place, str]] = None       # where a whole SQL statement was handed over, and its text


# --------------------------------------------------------------------------- #
# Reading what a file defines
# --------------------------------------------------------------------------- #

class _JsReader:
    def __init__(self, flow: _Flow, path: str):
        self.flow, self.path = flow, path
        self.kind, self.text, self.mate, self.size = flow.kind, flow.text, flow.mate, flow.size
        self.index = Index("js")

    def word(self, i: int) -> str:
        return self.text[i] if 0 <= i < self.size and self.kind[i] in "iov()" else ""

    def read(self) -> Index:
        # "=" of a declaration with a type -> the name
        self.typed = self.flow.typed
        for i in range(self.size):
            if self.kind[i] == "s":
                self._module(i)
                if self.text[i][:1] == "/" and ":" in self.text[i]:
                    self._route(i)
            elif self.text[i] == "new" and self.kind[i] == "i" and i > 1 and self.word(i - 1) == "=":
                key = self.flow._target(i - 2)[0]
                if key and i + 1 < self.size and self.kind[i + 1] == "i":
                    known = self.index.instances.setdefault(key, self.text[i + 1])
                    if known != self.text[i + 1]:
                        self.index.instances[key] = ""          # not always the same class
        i = 0
        while i < self.size:
            i = max(i + 1, self._statement(i))
        return self.index

    def _route(self, i: int) -> None:
        """``"/file/:id([0-9a-f]+)"`` and ``"/file/:id${PATTERN}"``: Express checks the value itself."""
        text = self.text[i][:500]
        for m in re.finditer(r":(\w+)", text):
            checked = text[m.end():m.end() + 1] == "(" or m.end() == len(text) and self.text[i + 1:i + 2] == ["${"]
            self.index.routes.append((m[1], checked))

    def _module(self, i: int) -> None:
        """``require('./x')``, ``import ... from './x'`` and ``export ... from './x'``"""
        name = self.text[i]
        if not name.startswith("."):
            return
        if self.word(i - 1) == "from":
            self._from(i - 2, name)
        elif self.word(i - 1) == "(" and self.word(i - 2) == "require" and self.word(i - 3) == "=":
            wanted = self.text[i + 3] if self.word(i + 2) == "." and i + 3 < self.size else "*"
            j = i - 4
            if self.word(j) == "}":
                self._names(self.mate[j], name, self.index.imports)
            elif j >= 0 and self.kind[j] == "i":
                self.index.imports[self.text[j]] = (name, wanted)

    def _names(self, opener: int, module: str, into: Dict[str, Tuple[str, str]]) -> None:
        if opener < 0:
            return
        for a, b in self.flow.args(opener):
            if self.text[a] == "type":
                a += 1
            if a < b <= a + 3 and self.kind[a] == "i" and self.kind[b - 1] == "i":
                into[self.text[b - 1]] = (module, self.text[a])

    def _from(self, j: int, module: str) -> None:
        if self.word(j) == "}":
            opener = self.mate[j]
            found: Dict[str, Tuple[str, str]] = {}
            self._names(opener, module, found)
            if self.word(opener - 1) == "export":
                self.index.passed_on += [(name, module, there) for name, (_, there) in found.items()]
                return
            self.index.imports.update(found)
            j = opener - 2 if self.word(opener - 1) == "," else -1
        if self.word(j) == "*" and self.word(j - 1) == "export":
            self.index.passed_on.append(("*", module, "*"))
        elif j > 1 and self.word(j - 1) == "as" and self.word(j - 2) == "*":
            self.index.imports[self.text[j]] = (module, "*")
        elif j >= 0 and self.kind[j] == "i":
            self.index.imports[self.text[j]] = (module, "default")

    # -- definitions outside of functions -- #

    def _statement(self, i: int) -> int:
        """Read what is defined at *i*; the token to go on with."""
        t = self.word(i)
        if t in ("function", "async") and self.word(i - 1) not in ("=", "default"):
            return self._named_function(i)
        if t == "class" and self.word(i - 1) != "default":
            return self._class(i, self.word(i + 1))
        if t == "export":
            return self._export(i)
        if t == "=" and i:
            key = self.text[self.typed[i]] if i in self.typed else self.flow._target(i - 1)[0]
            return self._assigned(key, i + 1) if key else i + 1
        return self.mate[i] + 1 if self.kind[i] == "(" else i + 1

    def _named_function(self, i: int) -> int:
        at = i + 1 if self.text[i] == "async" else i
        at += 2 if self.word(at + 1) == "*" else 1
        made = self.function(i)
        if made is None:
            return i + 1
        name = self.word(at)
        if name and name != "(":
            self._define(name, made)
        return made.body[1] + 1

    def _define(self, name: str, made: Function) -> None:
        self.index.functions[name] = made
        # function Dao(db) { this.find = function (x) {...} }
        members: Dict[str, Function] = {}
        for j in range(made.body[0], made.body[1]):
            if self.text[j] == "=" and self.kind[j] == "o" and self.word(j - 2) == "." and self.word(j - 3) == "this":
                inner = self.function(j + 1)
                if inner:
                    inner.owner = name
                    members[self.text[j - 1]] = inner
        if members:
            self.index.members[name] = members
            self.index.ranges.append((*made.body, name))

    def _export(self, i: int) -> int:
        t = self.word(i + 1)
        if t == "default":
            return self._assigned("module.exports.default", i + 2)
        if t in ("const", "let", "var", "class", "abstract", "function", "async"):
            at = i + 2 if t != "async" else i + 3
            at += self.word(at) in ("class", "*")
            name = self.word(at)
            if name:
                self.index.exports[name] = name
            return i + 1
        if t == "{" and self.word(self.mate[i + 1] + 1) != "from":
            for a, b in self.flow.args(i + 1):
                if a < b <= a + 3:
                    self.index.exports[self.text[b - 1]] = self.text[a]
            return self.mate[i + 1] + 1
        return i + 1

    def _assigned(self, key: str, i: int) -> int:
        """``key = value`` with the value at *i*."""
        while self.word(i) in ("module", ".", "exports", "="):          # a = module.exports = b
            i += 1
        name = exported = ""
        if key.startswith(("module.exports", "exports")):
            key = key.replace("module.exports", "exports", 1)
            exported = key[8:] or "*"
            self.index.exports[exported] = key
        elif "." in key:
            return self._prototype(key, i)
        name = key
        made = self.function(i)
        if made:
            self._define(name, made)
            return made.body[1] + 1
        t = self.word(i)
        if t in ("class", "{"):
            return self._class(i, name) if t == "class" else self._object(i, name)
        if t == "new" and i + 1 < self.size:
            self.index.instances[name] = self.text[i + 1]
        elif exported and i < self.size and self.kind[i] == "i" and self.word(i + 1) not in (".", "("):
            self.index.exports[exported] = self.text[i]
        return i

    def _prototype(self, key: str, i: int) -> int:
        """``Dao.prototype.find = function (x) {...}``"""
        owner, _, member = key.partition(".prototype.")
        made = self.function(i) if member and "." not in member else None
        if made is None:
            return i
        made.owner = owner
        self.index.members.setdefault(owner, {})[member] = made
        return made.body[1] + 1

    def _object(self, opener: int, name: str) -> int:
        """``{ find(x) {...}, all: function () {...}, other, more: fn }``"""
        members = self.index.members.setdefault(name, {})
        for a, b in self.flow.args(opener):
            a += self.word(a) == "async"
            if a >= b or self.kind[a] not in "is":
                continue
            key = self.text[a]
            made = self.function(a + 1) if self.word(a + 1) == "(" else \
                self.function(a + 2) if self.word(a + 1) == ":" else None
            if made:
                made.owner = name
                members[key] = made
                if name == "exports":
                    self.index.functions[f"exports.{key}"] = made
                    self.index.exports.setdefault(key, f"exports.{key}")
            elif b - a in (1, 3) and self.kind[b - 1] == "i" and name == "exports":
                self.index.exports[key] = self.text[b - 1]
        self.index.ranges.append((opener, self.mate[opener], name))
        return self.mate[opener] + 1

    def _class(self, i: int, name: str) -> int:
        j = i + 1
        while j < min(self.size, i + 40) and self.word(j) != "{":
            if self.word(j) == "extends" and j + 1 < self.size:
                self.index.parents[name] = self.text[j + 1]
            j = self.mate[j] + 1 if self.kind[j] == "(" else j + 1
        if self.word(j) != "{" or not name:
            return i + 1
        end = min(self.mate[j], self.size)
        self.index.ranges.append((j, end, name))
        members = self.index.members.setdefault(name, {})
        k = j + 1
        while k < end:
            made = None
            if self.kind[k] == "i" and self.text[k] not in _NOT_A_NAME and self.word(k + 1) in ("(", "="):
                made = self.function(k + 1 if self.text[k + 1] == "(" else k + 2)
            if made:
                made.owner = name
                members[self.text[k]] = made
                k = max(k, made.body[1]) + 1
            else:
                k = self.mate[k] + 1 if self.kind[k] == "(" else k + 1
        return end + 1

    def function(self, i: int) -> Optional[Function]:
        """The function that starts at *i*: ``function f(a) {``, ``(a) => x``, ``a => x`` or, for a method, ``(a) {``."""
        i += self.word(i) == "async"
        if self.word(i) == "function":
            while i < self.size and self.word(i) != "(" and (self.kind[i] == "i" or self.text[i] == "*"):
                i += 1
        if i >= self.size:
            return None
        if self.kind[i] == "i" and self.word(i + 1) == "=>":
            params, j = (i, i + 1), i + 1
        elif self.word(i) == "(" and self.kind[i] == "(":
            params, j = (i + 1, min(self.mate[i], self.size)), self.mate[i] + 1
        else:
            return None
        if self.word(j) == ":":
            j = self._after_type(j + 1)
        arrow = self.word(j) == "=>"
        j += arrow
        if self.word(j) == "{":
            return Function(self.path, params, (j + 1, min(self.mate[j], self.size)))
        return Function(self.path, params, (j, self.flow.expr_end(j)), True) if arrow and j < self.size else None


    def _after_type(self, first: int) -> int:
        """Where the type of what a function returns ends."""
        j = first
        while j < min(self.size, first + 40) and self.word(j) not in ("=>", ";", ",") \
                and not (self.word(j) == "{" and j > first and self.word(j - 1) not in ("|", "&")):
            j = self.mate[j] + 1 if self.kind[j] == "(" else j + 1
        return j


class _PhpReader:
    def __init__(self, flow: _Flow, path: str):
        self.flow, self.path = flow, path
        self.kind, self.text, self.mate, self.size = flow.kind, flow.text, flow.mate, flow.size
        self.index = Index("php")

    def read(self) -> Index:
        for i in range(self.size):
            if self.kind[i] == "v":
                self._variable(i)
            elif self.kind[i] == "i":
                t = self.text[i].lower()
                if t in ("class", "trait") and i + 1 < self.size and self.text[i - 1] != "::":
                    self._class(i)
                elif t == "function":
                    self._function(i)
                elif t == "new" and i > 1 and self.text[i - 1] == "=" and i + 1 < self.size:
                    self._typed(self.flow._target(i - 2)[0], self.text[i + 1])
        return self.index

    def _variable(self, i: int) -> None:
        if self.text[i] in _SUPERGLOBALS and self.text[i + 1:i + 2] == ["="]:
            end = self.flow.expr_end(i + 2)
            if any(_FILTERS.search(t) for t in self.text[i + 2:end] if t):
                self.index.filtered.append(self.text[i])
        elif i and self.kind[i - 1] == "i" and self.text[i - 1][:1].isupper():
            self._typed(self.text[i], self.text[i - 1])                 # function f(Dao $dao)

    def _typed(self, key: str, name: str) -> None:
        name = _last(name)
        if key and self.index.instances.setdefault(key, name) != name:
            self.index.instances[key] = ""

    def _class(self, i: int) -> None:
        name = _last(self.text[i + 1])
        j = i + 1
        while j < min(self.size, i + 40) and self.text[j] not in ("{", ";"):
            if self.text[j].lower() == "extends" and j + 1 < self.size:
                self.index.parents[name] = _last(self.text[j + 1])
            j += 1
        if j < self.size and self.text[j] == "{":
            self.index.ranges.append((j, min(self.mate[j], self.size), name))
            self.index.members.setdefault(name, {})

    def _function(self, i: int) -> None:
        at = i + 1 + (self.text[i + 1:i + 2] == ["&"])
        if at + 1 >= self.size or self.kind[at] != "i" or self.text[at + 1] != "(":
            return                                              # an anonymous one
        end = self.mate[at + 1]
        j = end + 1
        while j < min(self.size, end + 16) and self.text[j] not in ("{", ";"):
            j += 1
        if j >= self.size or self.text[j] != "{":
            return
        owner = _owner(self.index, i)
        made = Function(self.path, (at + 2, end), (j + 1, min(self.mate[j], self.size)), owner=owner)
        into = self.index.members[owner] if owner else self.index.functions
        into[self.text[at].lower()] = made


def _last(name: str) -> str:
    return name.rpartition("\\")[2]


def _owner(index: Index, token: int) -> str:
    """The class whose body holds *token*; the innermost one."""
    if len(index.ranges) > 2000:
        return ""
    best, size = "", -1
    for a, b, name in index.ranges:
        if a < token < b and (size < 0 or b - a < size):
            best, size = name, b - a
    return best


# --------------------------------------------------------------------------- #
# The walk through the project
# --------------------------------------------------------------------------- #

class WebFlow:
    """Collects the files of one project, then says where request input ends up in other files."""

    def __init__(self, sources: Iterable[SourceFile]):
        self.sources = {s.path: s for s in sources if not s.is_test}
        self.index: Dict[str, Index] = {}
        self.work = _TOTAL_WORK
        self.cut_short = False
        self.found: Dict[Tuple[str, str, int], Tuple[Place, ...]] = {}
        self.traces: List[Trace] = []
        self._ids: Dict[Trace, int] = {}
        self._flows: "OrderedDict[str, _Flow]" = OrderedDict()
        self._tokens = 0
        self._results: Dict[Any, Tuple[_Val, str, int]] = {}
        self._included: Dict[Any, Dict[str, _Val]] = {}
        self._times: Counter[str] = Counter()           # how often a file was walked as an included one
        self.filtered: Set[str] = set()                 # request variables that the project cleans as a whole
        self.routes: Dict[str, bool] = {}               # True if every route limits this part to a pattern
        self._patterns: Dict[str, Dict[str, str]] = {}
        self.notes: List[str] = []
        # Without any file that reads input there is nothing to follow.
        self.wanted = any(_READS_INPUT["php" if s.path.endswith((".php", ".phtml", ".inc")) else "js"].search(s.text)
                          for s in self.sources.values())
        self._depth = 0
        self._php_functions: Dict[str, List[Function]] = {}
        self._php_classes: Dict[str, List[str]] = {}

    def add(self, source: SourceFile, flow: Optional[_Flow]) -> None:
        """Remember what a file that was just walked defines."""
        if not self.wanted or flow is None or source.path not in self.sources or flow.budget <= 0:
            return
        flow.budget = _WORK * flow.size + 20_000
        reader = _JsReader(flow, source.path) if isinstance(flow, _JsFlow) else _PhpReader(flow, source.path)
        index = self.index[source.path] = reader.read()
        index.includes = flow.included[:200]
        if index.language == "js":
            index.globals = {k: v for k, v in list(flow.env.items())[:5000] if not v.level and v != _UNKNOWN}
            for name, checked in index.routes:
                self.routes[name] = checked and self.routes.get(name, True)
            return
        self.filtered.update(index.filtered)
        for name, made in index.functions.items():
            self._php_functions.setdefault(name, []).append(made)
        for name in index.members:
            self._php_classes.setdefault(name.lower(), []).append(source.path)

    # -- tokens of files, read again when they are needed -- #

    def flow(self, path: str) -> Optional[_Flow]:
        known = self._flows.get(path)
        if known is not None:
            self._flows.move_to_end(path)
            return known
        made = flow_for(self.sources[path])
        if made is None:
            return None
        self.work -= made.size
        made.project = self
        self._flows[path] = made
        self._tokens += made.size
        while self._tokens > _CACHE_TOKENS and len(self._flows) > 1:
            self._tokens -= self._flows.popitem(last=False)[1].size
        return made

    def _fresh(self, path: str, env: Dict[str, _Val], a: int, b: int) -> Optional[_Flow]:
        """A walker for the tokens [a, b) of a file."""
        base = self.flow(path)
        if base is None:
            return None
        flow = copy.copy(base)
        flow.env, flow.members = {}, {}
        for key, value in env.items():
            flow._put(key, value)
        flow.frames = [_Frame(flow.size + 1, True)]
        flow.bodies, flow.settled, flow.typed, flow.nonempty = {}, {}, {}, {}
        flow.found, flow.used = {}, set()
        flow.returned = []
        flow.budget = min(self.work, _WORK * (b - a) + 2000)
        if isinstance(flow, _PhpFlow):
            flow.uses, flow.unread, flow.part, flow.upload_checked = {}, {}, None, False
        return flow

    def _walk(self, flow: _Flow, a: int, b: int) -> None:
        before = flow.budget
        flow.walk(a, b)
        self.work -= max(0, before - flow.budget) + b - a
        if isinstance(flow, _PhpFlow):
            for (rule, born), (token, value) in list(flow.unread.items()):
                if rule == "PHP-SQLI" and born < -1 and (rule, born) not in flow.used:
                    self.reached(flow, rule, token, value)
        if self.work <= 0:
            self.cut_short = True

    # -- where input came from -- #

    def trace_of(self, flow: _Flow, value: _Val) -> Trace:
        if value.born < -1:
            return self.traces[-2 - value.born]
        return Trace(((flow.source.path, flow.line(value.born)),))

    def name_trace(self, trace: Trace) -> int:
        """The number that stands for *trace* in a value."""
        if trace not in self._ids:
            self._ids[trace] = -2 - len(self.traces)
            self.traces.append(trace)
        return self._ids[trace]

    def _handed_over(self, flow: _Flow, value: _Val, token: int) -> _Val:
        """*value* as a parameter of a function that is called at *token*."""
        if not value.level:
            return _UNKNOWN if value.dyn else _CONST
        trace, here = self.trace_of(flow, value), (flow.source.path, flow.line(token))
        built = trace.built if trace.built and trace.built[1] == value.text else None
        if built is None and value.built and (_SQL_START.match(value.text) or _PHP_SQL_TEXT.search(value.text)):
            built = here, value.text
        return value._replace(born=self.name_trace(Trace(_longer(trace.steps, here), built)))

    def reached(self, flow: _Flow, rule: str, token: int, value: _Val) -> None:
        """Input from elsewhere arrived at a dangerous call."""
        if rule not in _FOLLOWED:
            return
        if flow.kind[token] == "v" and (value.text[:1] != "\1" or flow.text[flow._target(token)[1] - 1] == "new"):
            return                              # $f() can only be a function whose name starts as the program says
        trace = self.trace_of(flow, value)
        here = flow.source.path, flow.line(token)
        flow.used.add((rule, value.born))
        steps, place = _longer(trace.steps, here), here
        if rule.endswith("-SQLI") and trace.built and trace.built[1] == value.text:
            place = trace.built[0]              # a helper only runs what it is given
        key = (rule, *place)
        old = self.found.get(key)
        if old is None or (len(steps), steps) < (len(old), old):
            self.found[key] = steps

    # -- which function a call means -- #

    def callee(self, flow: _Flow, i: int) -> Optional[Function]:
        """The function of this project that the call at token *i* runs, if that is certain."""
        path, first = flow._target(i)
        before = flow.text[first - 1] if first > 0 else ""
        if not path or before in ("new", "function") or before in flow.member:
            return None
        index = self.index.get(flow.source.path)
        if index is None:
            return None
        names = path.split(".")
        if index.language == "php":
            return self._php_callee(flow, index, names, first)
        return self._js_callee(flow, index, names, first)

    def _js_callee(self, flow: _Flow, index: Index, names: List[str], token: int) -> Optional[Function]:
        here = flow.source.path
        owner, name = ".".join(names[:-1]), names[-1]
        if not owner:
            if name in flow.env and name not in index.functions and name not in index.imports:
                return None
            return self._js_named(here, name, 0)
        if owner == "this":
            return self._js_member(here, _owner(index, token), name, 0)
        kind = index.instances.get(owner)
        if kind:
            return self._js_member(here, kind, name, 0)
        if len(names) == 2:
            return self._js_member(here, owner, name, 0)
        return None

    def _js_module(self, path: str, module: str) -> Optional[str]:
        base = posixpath.normpath(posixpath.join(posixpath.dirname(path), module))
        if base.startswith(".."):
            return None
        plain = re.sub(r"\.(?:js|mjs|cjs|jsx)$", "", base)
        for name in [base + e for e in _JS_ENDINGS] + [plain + e for e in (".ts", ".tsx")]:
            if name in self.index:
                return name
        return None

    def _js_exported(self, path: str, name: str, depth: int) -> Tuple[str, str]:
        """File and local name of what *path* exports as *name*."""
        index = self.index[path]
        if name in index.exports:
            return path, index.exports[name]
        for exported, module, there in index.passed_on[:50] if depth < 6 else ():
            target = self._js_module(path, module) if exported in (name, "*") else None
            if target:
                found = self._js_exported(target, name if exported == "*" else there, depth + 1)
                if found[1]:
                    return found
        return path, ""

    def _js_import(self, path: str, name: str, depth: int) -> Tuple[str, str]:
        """Follow the import of *name* in *path*: the file, and the name there ('*' for the whole module)."""
        module, wanted = self.index[path].imports[name]
        target = self._js_module(path, module)
        if target is None:
            return path, ""
        if wanted == "*":
            return target, "*"
        found = self._js_exported(target, wanted, depth)
        if not found[1]:
            found = target, ""
        if not found[1] and wanted == "default" and "*" in self.index[target].exports:
            return target, "*"
        return found

    def _js_named(self, path: str, name: str, depth: int) -> Optional[Function]:
        index = self.index[path]
        if name in index.functions:
            return index.functions[name]
        if name not in index.imports or depth > 8:
            return None
        target, there = self._js_import(path, name, depth)
        whole = self.index[target].exports.get("*", "")
        if there == "*":
            return self._js_named(target, whole, depth + 1) if whole else None
        if there:
            return self._js_named(target, there, depth + 1)
        # const { find } = require("./dao"), which has module.exports = dao
        return self._js_member(target, whole, index.imports[name][1], depth + 1) if whole and target != path else None

    def _js_member(self, path: str, owner: str, name: str, depth: int) -> Optional[Function]:
        """``owner.name`` where *owner* is a class, an object, a module or a variable of *path*."""
        index = self.index[path]
        for _ in range(6):
            if name in index.members.get(owner, {}):
                return index.members[owner][name]
            if owner in index.parents and index.parents[owner] != owner:
                owner = index.parents[owner]
                continue
            break
        if depth > 8:
            return None
        kind = index.instances.get(owner)
        if kind and kind != owner:
            return self._js_member(path, kind, name, depth + 1)
        if owner not in index.imports:
            return None
        target, there = self._js_import(path, owner, depth)
        if there != "*":
            return self._js_member(target, there, name, depth + 1) if there else None
        source, exported = self._js_exported(target, name, 0)
        if exported:
            return self._js_named(source, exported, depth + 1) or self.index[source].functions.get(exported)
        whole = self.index[target].exports.get("*")             # module.exports = something
        return self._js_member(target, whole, name, depth + 1) if whole else None

    def _php_callee(self, flow: _Flow, index: Index, names: List[str], token: int) -> Optional[Function]:
        name = _last(names[-1]).lower()
        if len(names) == 1:
            if flow.kind[token] != "i":
                return None
            known = self._php_functions.get(name, [])
            return known[0] if len(known) == 1 else index.functions.get(name)
        owner = ".".join(names[:-1])
        if owner in ("$this", "self", "static", "parent"):
            kind = _owner(index, token)
            if owner == "parent":
                kind = index.parents.get(kind, "")
        elif owner[:1] == "$":
            kind = index.instances.get(owner, "")
        else:
            kind = _last(owner)
        return self._php_member(flow.source.path, kind, name)

    def _php_member(self, path: str, kind: str, name: str) -> Optional[Function]:
        for _ in range(8):
            if not kind:
                return None
            if kind not in self.index[path].members:
                known = self._php_classes.get(kind.lower(), [])
                if len(known) != 1:
                    return None
                path = known[0]
            index = self.index[path]
            self.work -= len(index.members)
            cls = next((c for c in index.members if c.lower() == kind.lower()), "")
            if name in index.members.get(cls, {}):
                return index.members[cls][name]
            kind = index.parents.get(cls, "")
        return None

    # -- calls -- #

    def on_call(self, flow: _Flow, i: int) -> None:
        """A call that the walk comes across, whether or not its result is used."""
        if self._depth < _MAX_DEPTH and self.work > 0:
            made = self.callee(flow, i)
            if made is not None:
                self._run(flow, made, i)

    def result(self, flow: _Flow, opener: int, guess: _Val) -> _Val:
        """What the call with the bracket *opener* returns. *guess* is what the name of the function suggests."""
        i = opener - 1
        if i < 0 or flow.kind[i] not in "iv" or self._depth >= _MAX_DEPTH or self.work <= 0:
            return guess
        made = self.callee(flow, i)
        if made is None:
            return guess
        value = self._run(flow, made, i)
        return value.cleaned(guess.tclean) if value.level and guess != _UNKNOWN else value

    @staticmethod
    def guards(flow: _Flow, i: int) -> List[Tuple[str, int]]:
        """Variables that a check with a name of the project has approved: ``Users::exists($name)``, ``isValidId($id)``."""
        name = flow.fold(flow.text[i])
        if not isinstance(flow, _PhpFlow) or name in _PHP_BUILT_IN or name != "isset" and not _APPROVES.search(name):
            return []
        a, b = (flow.args(i + 1) or [(0, 0)])[0]
        variables = [j for j in range(a, min(b, a + 40)) if flow.kind[j] == "v"]
        if name == "isset":                     # isset(PAGES[$name])
            keys = [flow.text[j] for j in variables if flow.text[j - 1] == "[" and flow.kind[j - 2] == "i"]
        else:
            keys = [flow.path_of(j, end) for j in variables for end in (j + 1, j + 4) if end <= b]
        return [(key, _ALL) for key in keys if key]

    def is_checked(self, path: str) -> bool:
        owner, _, name = path.rpartition(".")
        return owner.endswith(".params") and self.routes.get(name, False)

    @staticmethod
    def on_count(flow: _Flow, i: int) -> None:
        """``$i++`` makes a number of whatever it was."""
        key = flow._target(i - 1)[0] or flow.path_of(i + 1, i + 2)
        if key and key in flow.env:
            flow.assign(key, _CONST)

    def pattern(self, flow: _Flow, name: str) -> str:
        """The regular expression that a constant of this file holds."""
        path = flow.source.path
        if path not in self._patterns:
            self._patterns[path] = {flow.text[i - 2]: flow.text[i] for i in range(2, flow.size)
                                    if flow.kind[i] == "r" and flow.text[i - 1] == "=" and flow.kind[i - 2] == "i"}
        return self._patterns[path].get(name, "")

    def _run(self, flow: _Flow, made: Function, i: int) -> _Val:
        bound = self._bind(flow, made, i)
        key = made, frozenset((k, v._replace(born=0)) for k, v in bound.items() if v.level)
        if key not in self._results:
            if made.walked >= _MAX_INPUTS:
                return _UNKNOWN
            made.walked += 1
            self._results[key] = _UNKNOWN, "", 0                # for a function that calls itself
            self._depth += 1
            try:
                self._results[key] = self._walk_function(made, bound)
            except RecursionError:
                self.cut_short = True
            finally:
                self._depth -= 1
        value, parameter, line = self._results[key]
        if not value.level:
            return value
        # The input may have come another way when this was worked out, so take the way of this call.
        origin = bound[parameter].born if parameter else value.born
        steps = _longer(self.traces[-2 - origin].steps, (made.path, line))
        return value._replace(born=self.name_trace(Trace(_longer(steps, (flow.source.path, flow.line(i))))))

    def _walk_function(self, made: Function, bound: Dict[str, _Val]) -> Tuple[_Val, str, int]:
        """What the function returns, the parameter that this input came from, if it was one, and the line."""
        a, b = made.body
        flow = self._fresh(made.path, {}, a, b)
        if flow is None:
            return _UNKNOWN, "", 0
        if isinstance(flow, _JsFlow):
            for key, value in self.index[made.path].globals.items():
                flow._put(key, value)
        for key, value in bound.items():
            flow.assign(key, value, "let")
        self._walk(flow, a, b)
        values = [(a, flow.value(a, b))] if made.expression else flow.returned or []
        tainted = [(at, v) for at, v in values if v.level]
        if not tainted:
            return _UNKNOWN, "", 0
        at, value = max(tainted, key=lambda r: (r[1].tclean != _ALL, r[1].level, -r[1].tclean))
        trace = self.trace_of(flow, value)
        parameter = next((k for k, v in bound.items() if v.level and self.trace_of(flow, v).steps[0] == trace.steps[0]), "")
        return value._replace(born=self.name_trace(trace)), parameter, flow.line(at)

    def _bind(self, flow: _Flow, made: Function, i: int) -> Dict[str, _Val]:
        """Names of the parameters and the values that the call at *i* gives them."""
        target = self.flow(made.path)
        if target is None:
            return {}
        given = flow.args(i + 1)
        in_objects = isinstance(flow, _JsFlow)
        bound: Dict[str, _Val] = {}
        wanted = "v(" if isinstance(target, _PhpFlow) else "i("
        for n, (a, b) in enumerate(target.split(*made.params)[:30]):
            name = self._parameter(target, a, b, wanted)
            if name < 0:
                continue
            values = [self._handed_over(flow, flow.value(*g), i) for g in given[n:None if target.text[a] == "..." else n + 1]]
            value = max(values, key=lambda v: v.level, default=_CONST)
            members = self._members(flow, given[n], i) if len(values) == 1 and in_objects else {}
            if target.kind[name] == "(":
                bound.update(self._taken_apart(target, name, value, members))
            else:
                bound[target.text[name]] = value
                bound.update({f"{target.text[name]}.{key}": v for key, v in members.items()})
        return bound

    @staticmethod
    def _parameter(target: _Flow, a: int, b: int, wanted: str) -> int:
        """The token that names a parameter; -1 if there is none or, as in ``f(int $page)``, it only takes numbers."""
        name = next((j for j in range(a, b) if target.kind[j] in wanted), -1)
        return -1 if wanted == "v(" and _NUMERIC_CASTS & {t.lower() for t in target.text[a:max(a, name)]} else name

    @staticmethod
    def _taken_apart(target: _Flow, opener: int, value: _Val, members: Dict[str, _Val]) -> Dict[str, _Val]:
        """What ``function f({ id, name })`` binds."""
        out = {}
        for a, b in target.args(opener) if target.text[opener] == "{" else ():
            name, key, _ = target._pattern_item(a, b)
            if name:
                out[name] = members.get(key, value._replace(level=2) if value.level else _UNKNOWN)
        return out

    def _members(self, flow: _Flow, given: Tuple[int, int], i: int) -> Dict[str, _Val]:
        """The parts of ``{ id: req.query.id, limit: 10 }``."""
        a, b = given
        if flow.text[a] != "{" or flow.kind[a] != "(" or flow.mate[a] != b - 1:
            return {}
        out = {}
        for x, y in flow.args(a)[:40]:
            if flow.kind[x] in "is" and (y == x + 1 or flow.text[x + 1] == ":"):
                value = flow.value(x if y == x + 1 else x + 2, y)
                out[flow.text[x]] = self._handed_over(flow, value, i)
        return out

    # -- PHP files that include each other -- #

    def included_file(self, path: str, text: str) -> Optional[str]:
        """The file that ``include`` reads; *text* has \\0 for the parts that are not constant."""
        name = text.rpartition("\0")[2].replace("\\", "/")
        if not name.endswith((".php", ".inc", ".phtml")) or "\1" in text:
            return None
        folder = posixpath.dirname(path)
        for base in (folder, ""):
            full = posixpath.normpath(posixpath.join(base, name.lstrip("/")))
            if full in self.index and full != path:
                return full
        return None

    def on_include(self, flow: _Flow, i: int, value: _Val) -> None:
        target = self.included_file(flow.source.path, value.text)
        if target is None or self._depth >= _MAX_DEPTH or self.work <= 0:
            return
        given = {k: self._handed_over(flow, v, i) for k, v in flow.env.items() if k[:1] == "$" and v.level}
        key = target, frozenset((k, v._replace(born=0)) for k, v in given.items())
        after = self._included.get(key)
        if after is None:
            if self._times[target] >= _MAX_INPUTS:
                return
            self._times[target] += 1
            self._included[key] = {}
            self._depth += 1
            try:
                after = self._included[key] = self._walk_file(target, given)
            except RecursionError:
                after, self.cut_short = {}, True
            finally:
                self._depth -= 1
        for name, got in after.items():
            if name not in flow.env:
                steps = _longer(self.traces[-2 - got.born].steps, (flow.source.path, flow.line(i)))
                flow.assign(name, got._replace(born=self.name_trace(Trace(steps))))

    def _walk_file(self, path: str, given: Dict[str, _Val]) -> Dict[str, _Val]:
        """Walk an included file; the variables with input that it leaves behind."""
        base = self.flow(path)
        flow = self._fresh(path, given, 0, base.size) if base else None
        if flow is None:
            return {}
        self._walk(flow, 0, flow.size)
        return {k: v._replace(born=self.name_trace(self.trace_of(flow, v)))
                for k, v in flow.env.items() if v.level and k[:1] == "$" and k not in given}

    # -- all of it -- #

    def _starts(self) -> List[str]:
        """Files that read input themselves, or get it from an include or from a function that reads it."""
        reads = {p for p, x in self.index.items() if _READS_INPUT[x.language].search(self.sources[p].text)}
        php = [p for p, x in self.index.items() if x.language == "php" and p not in reads]
        helpers = self._input_helpers(reads)
        if helpers:
            called = re.compile(rf"(?i)(?<![\w$>:])(?:{'|'.join(helpers[:500])})\s*\(")
            reads |= {p for p in php if called.search(self.sources[p].text)}
        for _ in range(4):
            reads |= {p for p in php if any(self.included_file(p, text) in reads for text in self.index[p].includes)}
        return sorted(reads)

    def _input_helpers(self, reads: Set[str]) -> List[str]:
        """Patterns for PHP functions and static methods that read input themselves, such as ``Request::get``."""
        out = [re.escape(name) for name, made in self._php_functions.items()
               if len(made) == 1 and made[0].path in reads and self._reads_input(made[0])]
        for path in sorted(reads):
            index = self.index[path]
            for cls, members in index.members.items() if index.language == "php" else ():
                out += [rf"{re.escape(cls)}\s*::\s*{re.escape(name)}" for name, made in members.items()
                        if self._reads_input(made)]
        return sorted(out)

    def _reads_input(self, made: Function) -> bool:
        return bool(_READS_INPUT["php"].search(self._body(made)))

    def _body(self, made: Function) -> str:
        flow = self.flow(made.path)
        at = flow.lx.at if flow else []
        a, b = made.body
        return self.sources[made.path].text[at[a]:at[b] if b < len(at) else None] if a < len(at) else ""

    def finish(self, findings: List[AgentFinding]) -> List[AgentFinding]:
        """New findings. Those in *findings* that did not know the input get the way it took added instead."""
        for path in self._starts():
            if self.work <= 0:
                self.cut_short = True
                break
            try:
                base = self.flow(path)
                flow = self._fresh(path, {}, 0, base.size) if base else None
                if flow is not None:
                    flow.returned = None
                    self._walk(flow, 0, flow.size)
            except RecursionError:
                self.cut_short = True
        if self.cut_short:
            self.notes.append("the project is too large or too tangled to follow request input through all of it")
        known: Dict[Tuple[str, str, int], List[AgentFinding]] = {}
        for f in findings:
            known.setdefault((f.rule, f.path, f.line), []).append(f)
        out: List[AgentFinding] = []
        for (rule, path, line), steps in sorted(self.found.items()):
            note = PATH_NOTE + " -> ".join(f"{p}:{n}" for p, n in steps) + "."
            spec = _RULES[rule]
            if (rule, path, line) in known:
                for f in known[rule, path, line]:
                    if f.message == spec.message and len({p for p, _ in steps}) > 1:
                        f.message += note
                continue
            out.append(AgentFinding(rule, spec.confirmed, spec.confirmed_message + note, path, line,
                                    self.sources[path].line_at(line)[:160], spec.fix, spec.cwe))
        return out


def _longer(steps: Tuple[Place, ...], place: Place) -> Tuple[Place, ...]:
    if steps[-1:] == (place,):
        return steps
    steps += (place,)
    half = _MAX_STEPS // 2
    return steps if len(steps) <= _MAX_STEPS else steps[:half] + steps[-half:]
