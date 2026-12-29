"""The quick ways through a syntax tree must not leave out anything that a check looks at."""
import ast
import gc
from pathlib import Path

import pytest

from sentineld.agents.syntax import children, statements
from sentineld.cli import main

SOURCES = sorted(Path(__file__).resolve().parent.parent.glob("*/**/*.py"))
SAMPLE = '''
import a.b as c
@d(1)
class K(L, metaclass=M):
    x: int = f(2)
    async def m(self, p: "T" = g(3), *q, r=h(4), **s) -> i(5):
        async with j(6) as k, l(7):
            import n
            return [o(u) async for u in v(8) if w(9)]
        try:
            from . import y
        except (E, F(10)) as e:
            from z import *
        else:
            del t[aa(11)]
        finally:
            while bb(12): yield {**cc(13), "k": dd(14)}
for i in ee(15):
    if (n := ff(16)) and not gg(17) or 1 < hh(18) < 3: raise ii(19) from jj(20)
    elif kk(21): x += ll(22)[mm(23):nn(24)]
    else: assert oo(25), pp(26)
s = lambda a=qq(27): rr(28) if ss(29) else f"{tt(30)!r:>{uu(31)}}"
'''


def reached(tree):
    todo, out = [tree], []
    while todo:
        node = todo.pop()
        out.append(node)
        todo += children(node)
    return out


def kinds(nodes, *wanted):
    return sorted((n.lineno, n.col_offset) for n in nodes if isinstance(n, wanted))


@pytest.mark.parametrize("text", [SAMPLE, *(p.read_text(encoding="utf-8") for p in SOURCES[::4])])
def test_nothing_is_left_out(text):
    tree = ast.parse(text)
    nodes = reached(tree)
    assert kinds(nodes, ast.expr, ast.stmt) == kinds(ast.walk(tree), ast.expr, ast.stmt)
    walked = [n for n in ast.walk(tree) if isinstance(n, ast.stmt)]
    assert [n for n in statements(tree) if isinstance(n, ast.stmt)] == walked


def test_a_run_leaves_the_garbage_collector_as_it_was(tmp_path, capsys):
    (tmp_path / "a.py").write_text("eval(x)\n")
    before = gc.get_threshold()
    main(["agents", "run", str(tmp_path)])
    assert gc.get_threshold() == before and "PY-EVAL" in capsys.readouterr().out
