"""Quick ways through a Python syntax tree. ast.walk visits a lot that no check looks at."""
from __future__ import annotations

import ast
from collections import deque
from typing import Deque, Dict, Iterator, List, Tuple

# Fields that hold names, numbers or operators, never something to look into.
_PLAIN = {"ctx", "op", "ops", "id", "attr", "arg", "names", "module", "level", "kind", "asname", "lineno", "conversion",
          "simple", "is_async", "type_comment", "type_ignores"}
_BLOCKS = {"body", "orelse", "finalbody", "handlers", "cases"}
_EXPRESSIONS = tuple(ast.expr.__subclasses__())
_FIELDS: Dict[type, Tuple[str, ...]] = {}
_STATEMENT_FIELDS: Dict[type, Tuple[str, ...]] = {}


def children(node: ast.AST) -> List[ast.AST]:
    """Like ast.iter_child_nodes, without contexts, operators and the parts of an import."""
    kind = type(node)
    fields = _FIELDS.get(kind)
    if fields is None:
        fields = _FIELDS[kind] = tuple(f for f in kind._fields if f not in _PLAIN)
    out: List[ast.AST] = []
    for field in fields:
        value = getattr(node, field, None)
        if isinstance(value, list):
            out += [v for v in value if isinstance(v, ast.AST)]
        elif isinstance(value, ast.AST):
            out.append(value)
    return out


def blocks(node: ast.AST) -> List[ast.AST]:
    """The statements directly inside *node*, and its except and case parts."""
    kind = type(node)
    fields = _STATEMENT_FIELDS.get(kind)
    if fields is None:
        # The body of a lambda or of a conditional expression is no statement.
        fields = _STATEMENT_FIELDS[kind] = () if issubclass(kind, _EXPRESSIONS) else tuple(f for f in kind._fields if f in _BLOCKS)
    out: List[ast.AST] = []
    for field in fields:
        out += getattr(node, field, None) or []
    return out


def statements(tree: ast.AST) -> Iterator[ast.AST]:
    """Every statement of a file, in the order of ast.walk."""
    todo: Deque[ast.AST] = deque([tree])
    while todo:
        node = todo.popleft()
        todo.extend(blocks(node))
        yield node
