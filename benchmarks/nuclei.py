"""
How much of what the Nuclei scanner sends does sentineld notice?

    git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates
    python -m benchmarks.nuclei nuclei-templates --split dev --misses

Reads the requests out of the templates and passes them to the detector as text. Nothing is
sent anywhere. A template counts as noticed if one of its requests raises a finding at MEDIUM
or above. Needs PyYAML, which sentineld itself does not.

Two views: ``log`` sees what an access log holds (target, referrer, user agent), ``request``
sees headers and body too. The hash of a template's ID decides the split, half and half.
"""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterator, List, NamedTuple, Optional

from sentineld.signatures import Finding, Severity, scan_request

# Tags that name an attack visible in a request. "rce" says what is gained, not how it looks.
CLASSES = ("sqli", "xss", "lfi", "ssti", "xxe", "ssrf", "redirect", "crlf", "rce")
_VARIABLE = re.compile(r"\{\{(.*?)\}\}|§(.*?)§", re.DOTALL)
_KNOWN = {"baseurl": "", "rooturl": "", "hostname": "example.com", "host": "example.com", "port": "443", "path": "",
          "file": "", "scheme": "https", "interactsh-url": "d1k2m3n4p5q6.oast.fun", "interactsh_url": "d1k2m3n4p5q6.oast.fun"}


class Request(NamedTuple):
    target: str
    headers: Dict[str, str]
    body: str


class Template(NamedTuple):
    name: str
    kind: str           # the first of CLASSES among its tags, or "" if it has none
    folder: str
    requests: List[Request]


def _fill(text: Any, variables: Dict[str, str]) -> str:
    """Puts something in for each variable; what a function would compute becomes a plain word."""
    def value(m: "re.Match[str]") -> str:
        name = (m[1] or m[2] or "").strip()
        if name in variables:
            return variables[name]
        if name.lower() in _KNOWN:
            return _KNOWN[name.lower()]
        inner = re.match(r"(?:url_encode|urlencode|base64|html_escape|to_lower|to_upper|concat)\((.*)\)$", name, re.DOTALL)
        literal = re.search(r"\"([^\"]*)\"|'([^']*)'", inner[1]) if inner else None
        if literal:
            return literal[1] or literal[2] or ""
        return "84217" if "int" in name or "num" in name else "kqzvbt"
    out = str(text)
    for _ in range(3):
        out = _VARIABLE.sub(value, out)
    return out


def _raw(text: str) -> Optional[Request]:
    head, _, body = text.replace("\r\n", "\n").lstrip().partition("\n\n")
    first, *lines = head.split("\n")
    m = re.match(r"\s*[A-Za-z]+\s+(\S.*?)(?:\s+HTTP/[\d.]+)?\s*$", first)
    if not m:
        return None
    headers = {k.strip(): v.strip() for k, sep, v in (line.partition(":") for line in lines if not line.startswith("@")) if sep}
    return Request(re.sub(r"^https?://[^/?#]*", "", m[1]) or "/", headers, body)


def _requests(block: Dict[str, Any], variables: Dict[str, str]) -> Iterator[Request]:
    payloads = block.get("payloads") or {}
    known = dict(variables)
    for name, values in payloads.items() if isinstance(payloads, dict) else ():
        if isinstance(values, list) and values:
            known[name] = str(values[0])
    for raw in block.get("raw") or ():
        found = _raw(_fill(raw, known))
        if found:
            yield found
    headers = {str(k): _fill(v, known) for k, v in (block.get("headers") or {}).items()}
    for path in block.get("path") or ():
        target = _fill(path, known)
        yield Request(target if target.startswith("/") else "/" + target, headers, _fill(block.get("body") or "", known))


def load(root: Path) -> List[Template]:
    try:
        import yaml
    except ImportError:
        sys.exit("This benchmark needs PyYAML: pip install pyyaml")
    out = []
    for file in sorted((root / "http").rglob("*.yaml")):
        try:
            data = yaml.load(file.read_text(encoding="utf-8"), Loader=yaml.CSafeLoader)
        except yaml.YAMLError:
            continue
        blocks = data.get("http") if isinstance(data, dict) else None
        if not isinstance(blocks, list):
            continue
        variables = {str(k): str(v) for k, v in (data.get("variables") or {}).items()}
        tags = {t.strip() for t in str(data["info"].get("tags", "")).split(",")}
        requests = [r for b in blocks if isinstance(b, dict) for r in _requests(b, variables)]
        if requests:
            out.append(Template(data["id"], next((c for c in CLASSES if c in tags), ""), file.relative_to(root / "http").parts[0], requests))
    return out


def split_of(name: str) -> str:
    return "dev" if hashlib.sha256(name.encode()).digest()[0] < 128 else "holdout"


def noticed(request: Request, view: str) -> List[Finding]:
    headers, body = request.headers, request.body
    if view == "log":
        headers, body = {k: v for k, v in headers.items() if k.lower() in ("referer", "user-agent")}, ""
    return [f for f in scan_request("GET", request.target, headers=headers, body=body) if f.severity >= Severity.MEDIUM]


def _list_misses(templates: List[Template], view: str, kind: str) -> None:
    for t in templates:
        if t.kind and kind in ("*", t.kind) and not any(noticed(r, view) for r in t.requests):
            print(f"{t.kind}\t{t.name}")
            for r in t.requests:
                print(f"\t{r.target[:300]!r}" + (f" BODY {r.body[:300]!r}" if r.body else ""))


def _table(templates: List[Template]) -> None:
    total: Counter = Counter()
    seen: Dict[str, Counter] = {"log": Counter(), "request": Counter()}
    plain: Dict[str, Counter] = defaultdict(Counter)
    for t in templates:
        if not t.kind:
            plain[t.folder].update(all=1, hit=any(noticed(r, "request") for r in t.requests))
            continue
        for kind in (t.kind, "total"):
            total[kind] += 1
            for view, hits in seen.items():
                hits[kind] += any(noticed(r, view) for r in t.requests)
    print(f"{'class':<10}{'templates':>10}{'log':>9}{'request':>9}")
    for kind in filter(total.get, (*CLASSES, "total")):
        n = total[kind]
        print(f"{kind:<10}{n:>10}{seen['log'][kind] / n:>9.1%}{seen['request'][kind] / n:>9.1%}")
    print("\nTemplates without such a tag, mostly plain requests (request view):")
    for folder, c in sorted(plain.items(), key=lambda x: -x[1]["all"])[:8]:
        print(f"{folder:<20}{c['all']:>7}{c['hit'] / c['all']:>9.1%}")


def main(argv: Optional[List[str]] = None) -> int:
    p = argparse.ArgumentParser(prog="python -m benchmarks.nuclei", description="Measure detection on Nuclei's requests.")
    p.add_argument("templates", type=Path, help="a clone of projectdiscovery/nuclei-templates")
    p.add_argument("--split", choices=["dev", "holdout", "all"], default="all")
    p.add_argument("--view", choices=["log", "request"], default="request", help="which misses to list")
    p.add_argument("--misses", metavar="CLASS", nargs="?", const="*", help="list missed templates of a class, or of all")
    args = p.parse_args(argv)
    templates = [t for t in load(args.templates) if args.split in ("all", split_of(t.name))]
    if args.misses:
        _list_misses(templates, args.view, args.misses)
    _table(templates)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
