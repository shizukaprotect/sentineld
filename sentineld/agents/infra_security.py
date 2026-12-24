"""Agents for configuration, dependencies, file integrity, logs and the host,
plus the two that combine what the others found."""

from __future__ import annotations

import functools
import hashlib
import ipaddress
import json
import os
import re
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ..host_scan import scan_host
from ..log_analyzer import LogAnalyzer
from ..signatures import Severity
from .base import SKIP_DIRS, Agent, AgentContext, AgentFinding, AgentOutput, SourceFile

H, M, L, C = Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.CRITICAL


# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

# These two walk the line piece by piece. As single patterns they took quadratic
# time, and one long line in a scanned project could occupy the CPU for hours.
_DOWNLOADER = re.compile(r"\b(?:curl|wget)\b")
_SHELL = re.compile(r"\s*(?:sudo\s+)?(?:ba|z|da)?sh\b")
_UNTRUSTED = re.compile(
    r"github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit|pages|commits)"
    r"[\w.*\[\]]{0,200})\s*$")


def _pipes_to_shell(line: str) -> bool:
    """``curl ... | sh`` with no other command in between."""
    parts = re.split(r"([|;])", line)
    return any(parts[i] == "|" and _SHELL.match(parts[i + 1]) and _DOWNLOADER.search(parts[i - 1])
               for i in range(1, len(parts), 2))


def _pastes_untrusted(line: str) -> bool:
    """``${{ ... github.event.issue.title }}``"""
    pos = line.find("${{")
    while pos >= 0:
        end = line.find("}}", pos)
        if end < 0:
            return False
        if _UNTRUSTED.search(line[max(pos, end - 400):end]):
            return True
        pos = line.find("${{", end)
    return False


_COMPOSE_RULES = [
    ("CFG-PRIVILEGED", H, re.compile(r"^\s*(?:-\s*)?privileged:\s*true\b"), "Privileged container.",
     "Drop it and add only the capabilities needed.", "CWE-250"),
    ("CFG-DOCKER-SOCK", H, re.compile(r"/var/run/docker\.sock"), "The Docker socket gives root on the host.",
     "Remove the mount or use a filtering proxy.", "CWE-250"),
    ("CFG-HOST-NET", M, re.compile(r"^\s*(?:network_mode:\s*[\"']?host\b|hostNetwork:\s*true\b|hostPID:\s*true\b)"),
     "Container shares the host namespace.", "Use an isolated network.", "CWE-653"),
    ("CFG-ESCALATE", M, re.compile(r"^\s*allowPrivilegeEscalation:\s*true\b"), "Privilege escalation allowed.",
     "Set it to false.", "CWE-250"),
]
_NGINX_RULES = [
    ("CFG-OLD-TLS", H, re.compile(r"^\s*ssl_protocols\b[^;]{0,300}\b(?:SSLv[23]|TLSv1(?:\.1)?)(?=[\s;])"),
     "Obsolete TLS version enabled.", "Use ssl_protocols TLSv1.2 TLSv1.3;", "CWE-326"),
    ("CFG-AUTOINDEX", M, re.compile(r"^\s*autoindex\s+on\b"), "Directory listing enabled.", "autoindex off;", "CWE-548"),
]
_TF_RULES = [
    ("CFG-PUBLIC-BUCKET", H, re.compile(r"^\s*acl\s*=\s*\"public-read(?:-write)?\""), "Publicly readable bucket.",
     "Use a private ACL and block public access.", "CWE-732"),
]


def _by_line(source: SourceFile, rules) -> Iterable[AgentFinding]:
    for number, line in enumerate(source.lines, 1):
        if line.lstrip().startswith("#"):
            continue
        for rule, sev, rx, message, fix, cwe in rules:
            if rx.search(line):
                yield AgentFinding(rule, sev, message, source.path, number, line.strip()[:160], fix, cwe)


def _at_line(source: SourceFile, rule, sev, number, message, fix, cwe) -> AgentFinding:
    return AgentFinding(rule, sev, message, source.path, number, source.line_at(number)[:160], fix, cwe)


def _is_unpinned(image: str) -> bool:
    if not image or image == "scratch" or "$" in image or "@" in image:
        return False
    tag = image.rsplit("/", 1)[-1]          # a colon before the slash is a registry port
    return ":" not in tag or tag.endswith(":latest")


def _docker_instruction(source: SourceFile, number: int, line: str) -> Iterable[AgentFinding]:
    """Problems visible in one instruction, whatever stage it is in."""
    words = line.split()
    op = words[0].upper()
    if op == "ADD" and re.search(r"\bhttps?://", line) and "--checksum" not in line:
        yield _at_line(source, "CFG-DOCKER-ADD", M, number, "ADD downloads a file without checking it.",
                       "Use ADD --checksum=sha256:... or verify in RUN.", "CWE-494")
    elif op in ("ENV", "ARG") and re.search(r"(?i)(?:passw|secret|token|api_?key)\w{0,60}[= ]\s*[^\s$=]{4,}", line):
        finding = _at_line(source, "CFG-DOCKER-SECRET", H, number, "Secret stored in an image layer.",
                           "Use RUN --mount=type=secret or runtime configuration.", "CWE-538")
        finding.evidence = f"{op} {re.split('[= ]', words[1])[0]}"      # never the value
        yield finding
    if _pipes_to_shell(line):
        yield _at_line(source, "CFG-PIPE-SHELL", H, number, "Downloads a script and runs it unchecked.",
                       "Verify a checksum before running.", "CWE-494")


def _from_instruction(words: List[str]) -> Tuple[str, str]:
    """(image, stage name) of ``FROM [--flag] image [AS stage]``; '' for what is missing."""
    args = [w for w in words[1:] if not w.startswith("--")]
    named = len(args) >= 3 and args[1].lower() == "as"
    return args[0] if args else "", args[2] if named else ""


def _runs_as_root(user: Optional[str]) -> bool:
    return user is None or user.split(":")[0] in ("root", "0")


def _dockerfile(source: SourceFile) -> Iterable[AgentFinding]:
    user: Optional[str] = None      # set by the last USER of the current stage
    stages: Set[str] = set()
    last_from = 0
    for number, line in enumerate(source.lines, 1):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        op = words[0].upper()
        if op == "FROM":
            image, stage = _from_instruction(words)
            user, last_from = None, number
            if image not in stages and _is_unpinned(image):
                yield _at_line(source, "CFG-DOCKER-TAG", L, number, f"Base image {image!r} is not pinned.",
                               "Pin a version, ideally a digest.", "CWE-1357")
            if stage:
                stages.add(stage)
        elif op == "USER" and len(words) > 1:
            user = words[1]
        yield from _docker_instruction(source, number, line)
    if last_from and _runs_as_root(user):
        yield _at_line(source, "CFG-DOCKER-ROOT", M, last_from, "The final image runs as root.",
                       "Add a non-root USER.", "CWE-250")


def _workflow(source: SourceFile) -> Iterable[AgentFinding]:
    hit = functools.partial(_at_line, source)
    risky_trigger = re.search(r"(?m)^[^#\n]*\bpull_request_target\b", source.text)
    run_indent: Optional[int] = None
    for number, line in enumerate(source.lines, 1):
        text = line.strip()
        if not text or text.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if run_indent is not None and indent <= run_indent:
            run_indent = None
        m = re.match(r"^(\s*(?:-\s+)?)run:\s*(.*)$", line)
        if m:
            run_indent = len(m[1])
        if run_indent is not None and _pastes_untrusted(line):
            yield hit("CI-INJECTION", C, number, "Attacker-controlled text is pasted into a shell script.",
                      "Pass it through env: and quote the variable.", "CWE-94")
        if risky_trigger and re.search(r"\bref:.*github\.(?:event\.pull_request\.head|head_ref)", line):
            yield hit("CI-PWN-REQUEST", C, number,
                      "pull_request_target checks out the pull request's code with repository secrets.",
                      "Use pull_request, or do not run code from the fork.", "CWE-829")
        if re.match(r"permissions:\s*write-all\b", text):
            yield hit("CI-PERMISSIONS", M, number, "The workflow token can write everything.",
                      "Grant only the scopes each job needs.", "CWE-250")
        m = re.match(r"(?:-\s+)?uses:\s*[\"']?([\w.-]+)/([\w./-]+)@([\w./-]+)", text)
        if m and m[1] not in ("actions", "github") and not re.fullmatch(r"[0-9a-f]{40}", m[3]):
            yield hit("CI-UNPINNED", L, number, f"Third-party action {m[1]}/{m[2]} is pinned to a movable ref.",
                      "Pin the full commit SHA.", "CWE-1357")


def scan_config(source: SourceFile) -> List[AgentFinding]:
    name, path = source.name, source.path
    if name == "Dockerfile" or name.startswith("Dockerfile.") or name.endswith(".dockerfile"):
        return list(_dockerfile(source))
    if path.startswith(".github/workflows/") and path.endswith((".yml", ".yaml")):
        return list(_workflow(source))
    for suffixes, rules in (((".yml", ".yaml"), _COMPOSE_RULES), ((".tf",), _TF_RULES), ((".conf",), _NGINX_RULES)):
        if path.endswith(suffixes):
            return list(_by_line(source, rules))
    return []


class ConfigAgent(Agent):
    name = "config-security"
    team = "security"
    description = "Dockerfile, Compose/Kubernetes, GitHub Actions, nginx and Terraform settings"

    def run(self, ctx: AgentContext) -> AgentOutput:
        return AgentOutput([f for s in ctx.files for f in scan_config(s)])


# --------------------------------------------------------------------------- #
# Dependencies
# --------------------------------------------------------------------------- #

_POPULAR = {
    "PyPI": {"requests", "numpy", "pandas", "django", "flask", "urllib3", "boto3", "botocore", "setuptools",
             "cryptography", "pyyaml", "jinja2", "pillow", "sqlalchemy", "scipy", "pytest", "psutil", "fastapi",
             "pydantic", "selenium", "tensorflow", "colorama", "paramiko", "matplotlib", "beautifulsoup4"},
    "npm": {"react", "lodash", "express", "axios", "chalk", "webpack", "typescript", "eslint", "commander",
            "moment", "jquery", "mongoose", "dotenv", "electron", "puppeteer", "cross-env", "discord.js"},
}
_REQ = re.compile(r"^([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*([^;#]*)")


def _one_edit(a: str, b: str) -> bool:
    """True if one insertion, deletion, substitution or adjacent swap apart."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    i = 0
    while i < min(len(a), len(b)) and a[i] == b[i]:
        i += 1
    if len(a) == len(b):
        return a[i + 1:] == b[i + 1:] or (a[i:i + 2] == b[i:i + 2][::-1] and a[i + 2:] == b[i + 2:])
    return a[i + 1:] == b[i:] if len(a) > len(b) else a[i:] == b[i + 1:]


def _normal(name: str, ecosystem: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name.lower()


def _release(version: str) -> Tuple[int, ...]:
    m = re.match(r"v?(\d+(?:\.\d+)*)", version)
    parts = [int(p) for p in m[1].split(".")] if m else [0]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def _affected(version: str, entry: Dict[str, Any]) -> bool:
    if version in entry.get("versions", []):
        return True
    have = _release(version)
    for rng in entry.get("ranges", []):
        if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
            continue
        start: Optional[Tuple[int, ...]] = None
        for event in rng.get("events", []):
            if "introduced" in event:
                start = _release(event["introduced"])
            elif start is not None and "fixed" in event:
                if start <= have < _release(event["fixed"]):
                    return True
                start = None
            elif start is not None and "last_affected" in event:
                if start <= have <= _release(event["last_affected"]):
                    return True
                start = None
        if start is not None and have >= start:
            return True
    return False


def _load_advisories(path: Path) -> List[Dict[str, Any]]:
    files = sorted(path.rglob("*.json")) if path.is_dir() else [path]
    out: List[Dict[str, Any]] = []
    for f in files:
        data = json.loads(f.read_text(encoding="utf-8"))
        out += data if isinstance(data, list) else data.get("vulns", [data])
    return out


# (ecosystem, name, exact version or '', file, line)
Dependency = Tuple[str, str, str, SourceFile, int]


def _requirements(s: SourceFile, out: List[AgentFinding]) -> List[Dependency]:
    deps: List[Dependency] = []
    for number, line in enumerate(s.lines, 1):
        text = line.strip()
        if re.search(r"--trusted-host|(?:--index-url|--extra-index-url|-i)[ =]http://", text):
            out.append(AgentFinding("DEP-INDEX", H, "Packages fetched without TLS protection.", s.path,
                                    number, text[:160], "Use an https index.", "CWE-494"))
        if text.startswith(("git+", "-e git+")) and not re.search(r"@[0-9a-f]{40}\b", text):
            out.append(AgentFinding("DEP-GIT", M, "Git dependency not pinned to a commit.", s.path,
                                    number, text[:160], "Append @<full commit sha>.", "CWE-1357"))
        m = _REQ.match(text)
        if not m or "://" in text:
            continue
        exact = re.match(r"===?\s*([^\s,*]+)\s*(?:$|--hash|\\)", m[2])
        deps.append(("PyPI", m[1], exact[1] if exact else "", s, number))
        if not exact and s.name.endswith(".txt"):
            out.append(AgentFinding("DEP-UNPINNED", L, f"{m[1]} is not pinned to an exact version.",
                                    s.path, number, text[:160], "Pin with == and ideally --hash.",
                                    "CWE-1357"))
    return deps


def _package_json(root: Path, s: SourceFile, out: List[AgentFinding]) -> List[Dependency]:
    try:
        data = json.loads(s.text)
        groups = [data.get(k) or {} for k in ("dependencies", "devDependencies", "optionalDependencies")]
        pairs = [(n, str(v)) for g in groups for n, v in g.items()]
    except (ValueError, AttributeError):
        out.append(AgentFinding("DEP-MANIFEST", L, "package.json could not be parsed.", s.path))
        return []
    deps: List[Dependency] = []
    for n, v in pairs:
        number = next((i for i, x in enumerate(s.lines, 1) if f'"{n}"' in x), 0)
        deps.append(("npm", n, v if re.fullmatch(r"\d+\.\d+\.\d+\S*", v) else "", s, number))
    folder = s.path[: -len("package.json")]
    locks = ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "bun.lock", "bun.lockb")
    if pairs and not any((root / folder / x).exists() for x in locks):
        out.append(AgentFinding("DEP-NO-LOCK", L, "No lock file next to package.json.", s.path, 0, "",
                                "Commit the lock file.", "CWE-1357"))
    return deps


def _lookalikes(deps: List[Dependency]) -> Iterable[AgentFinding]:
    for eco, name, _, s, number in deps:
        n = _normal(name, eco)
        if n in _POPULAR[eco] or len(n) <= 4:
            continue
        twin = next((p for p in sorted(_POPULAR[eco]) if _one_edit(n, p)), None)
        if twin:
            yield AgentFinding("DEP-LOOKALIKE", H, f"{name!r} is one character away from {twin!r}.",
                               s.path, number, name, "Confirm the name is intended.", "CWE-1357")


def _known_advisories(deps: List[Dependency], advisories: Path) -> Iterable[AgentFinding]:
    index = defaultdict(list)
    for adv in _load_advisories(advisories):
        for a in adv.get("affected", []):
            pkg = a.get("package", {})
            eco = pkg.get("ecosystem", "")
            index[(eco, _normal(pkg.get("name", ""), eco))].append((adv, a))
    for eco, name, version, s, number in deps:
        for adv, a in index.get((eco, _normal(name, eco)), []) if version else []:
            if not adv.get("withdrawn") and _affected(version, a):
                yield AgentFinding(
                    "DEP-ADVISORY", H, f"{name} {version}: {adv.get('id', '?')} {adv.get('summary', '')}".strip(),
                    s.path, number, f"{name}=={version}", "Upgrade to a fixed version.", "CWE-1395")


class DependencyAgent(Agent):
    name = "dependencies"
    team = "security"
    description = "Unpinned or look-alike packages, unsafe indexes, known advisories (offline OSV files)"

    @staticmethod
    def _collect(ctx: AgentContext, out: List[AgentFinding]) -> List[Dependency]:
        """Every dependency; problems with how they are declared go to *out*."""
        deps: List[Dependency] = []
        for s in ctx.files:
            if re.fullmatch(r"(?:requirements|constraints)[\w.-]*\.(?:txt|in)", s.name):
                deps += _requirements(s, out)
            elif s.name == "package.json":
                deps += _package_json(ctx.root, s, out)
        return deps

    def run(self, ctx: AgentContext) -> AgentOutput:
        out: List[AgentFinding] = []
        deps = self._collect(ctx, out)
        out += _lookalikes(deps)
        notes = []
        if ctx.advisories:
            out += _known_advisories(deps, ctx.advisories)
            unpinned = sum(1 for d in deps if not d[2])
            if unpinned:
                notes.append(f"{unpinned} dependency(ies) without an exact version were not checked against advisories")
        elif deps:
            notes.append("known vulnerabilities were not checked; pass --advisories with OSV JSON files")
        return AgentOutput(out, notes=notes)


# --------------------------------------------------------------------------- #
# File integrity
# --------------------------------------------------------------------------- #

def hash_tree(root: Path, exclude: Iterable[Path] = ()) -> Dict[str, str]:
    skip = {p.resolve() for p in exclude}
    out: Dict[str, str] = {}
    for folder, dirs, names in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        links = [d for d in dirs if (Path(folder) / d).is_symlink()]
        for name in names + links:
            full = Path(folder) / name
            if not full.is_symlink() and full.resolve() in skip:
                continue
            rel = full.relative_to(root).as_posix()
            if full.is_symlink():
                out[rel] = "link:" + os.readlink(full)
            elif full.is_file():
                digest = hashlib.sha256()
                with open(full, "rb") as fh:
                    for chunk in iter(lambda: fh.read(1 << 20), b""):
                        digest.update(chunk)
                out[rel] = digest.hexdigest()
    return out


class IntegrityAgent(Agent):
    name = "integrity"
    team = "security"
    description = "Files added, changed or removed since a recorded snapshot"

    def skip_reason(self, ctx):
        return None if ctx.integrity_db else "no snapshot given (--integrity-db)"

    def run(self, ctx: AgentContext) -> AgentOutput:
        db = ctx.integrity_db
        assert db is not None
        old = json.loads(db.read_text(encoding="utf-8"))["files"]
        new = hash_tree(ctx.root, exclude=[db])
        out = []
        for path in sorted(old.keys() | new.keys()):
            if old.get(path) == new.get(path):
                continue
            kind = "added" if path not in old else "removed" if path not in new else "changed"
            out.append(AgentFinding(f"INT-{kind.upper()}", M if kind != "changed" else H,
                                    f"File {kind} since the snapshot.", path, 0, "",
                                    "If this was expected, record a new snapshot.", "CWE-353"))
        return AgentOutput(out)


# --------------------------------------------------------------------------- #
# Live signals: logs and host
# --------------------------------------------------------------------------- #

class LogAgent(Agent):
    name = "log-hunter"
    team = "security"
    description = "Attack traffic in web access logs, grouped per source address"

    def skip_reason(self, ctx):
        return None if ctx.logs else "no access log given (--log)"

    def run(self, ctx: AgentContext) -> AgentOutput:
        analyzer = LogAnalyzer()
        for path in ctx.logs:
            with open(path, encoding="utf-8", errors="replace") as fh:
                analyzer.feed_lines(fh)
        groups: Dict[Tuple[str, str, str], list] = defaultdict(list)
        for f in analyzer.summary():
            ip = next((t[3:] for t in f.tags if t.startswith("ip:")), "many addresses")
            groups[(ip, f.category, f.technique)].append(f)
        out: List[AgentFinding] = []
        categories: Dict[str, set] = defaultdict(set)
        worst: Dict[str, Severity] = {}
        for (ip, category, technique), hits in groups.items():
            top = max(hits, key=lambda f: f.severity)
            out.append(AgentFinding(f"LOG-{category.upper()}", top.severity,
                                    f"{ip}: {technique}, {len(hits)} distinct hit(s). {top.description}",
                                    evidence=top.evidence))
            categories[ip].add(category)
            worst[ip] = max(worst.get(ip, top.severity), top.severity)
        notes = []
        if analyzer.unparsed_lines:
            notes.append(f"{analyzer.unparsed_lines} log line(s) were in no known format and were not analysed")
        data = {"sources": {ip: {"categories": sorted(c), "worst": worst[ip].name}
                            for ip, c in sorted(categories.items())},
                "lines": analyzer.parsed_lines}
        return AgentOutput(out, notes=notes, data=data)


class HostAgent(Agent):
    name = "host-inspector"
    team = "security"
    description = "Offensive tooling and listeners on this machine (read-only)"

    def skip_reason(self, ctx):
        return None if ctx.scan_host else "not requested (--host-scan)"

    def run(self, ctx: AgentContext) -> AgentOutput:
        return AgentOutput([AgentFinding(f"HOST-{i.kind.upper()}", i.severity, i.description, evidence=i.detail)
                            for i in scan_host()])


# --------------------------------------------------------------------------- #
# Synthesis
# --------------------------------------------------------------------------- #

# log category -> code rules for the weakness those requests look for
_TARGETS = {
    "sqli": ("PY-SQLI", "JS-SQLI", "PHP-SQLI"),
    "cmdi": ("PY-SHELL", "PY-EVAL", "JS-SHELL", "JS-EVAL", "PHP-EXEC", "SH-PIPE", "SH-EVAL"),
    "xss": ("PY-AUTOESCAPE", "JS-HTML", "PHP-XSS"),
    "traversal": ("PY-TAR", "PHP-INCLUDE", "JS-PATH", "PHP-PATH"),
    "ssti": ("PY-AUTOESCAPE", "PY-EVAL"),
    "ssrf": ("JS-SSRF", "PHP-SSRF"),
}
_SCANNERS = ("secrets", "python-security", "polyglot-security", "config-security", "dependencies",
             "integrity", "log-hunter", "host-inspector")


class CorrelatorAgent(Agent):
    name = "correlator"
    team = "security"
    description = "Links attacks seen in the logs to matching weaknesses in the code"
    after = _SCANNERS

    def skip_reason(self, ctx):
        return None if "log-hunter" in ctx.results else "needs log-hunter results"

    def run(self, ctx: AgentContext) -> AgentOutput:
        sources = ctx.results["log-hunter"].data["sources"]
        out = []
        for category, rules in _TARGETS.items():
            ips = [ip for ip, s in sources.items() if category in s["categories"]]
            weak = [f for r in ctx.results.values() for f in r.findings if f.rule in rules]
            if ips and weak:
                where = ", ".join(sorted({f"{f.path}:{f.line}" for f in weak})[:5])
                out.append(AgentFinding(
                    "COR-TARGETED", C,
                    f"{category} attempts from {len(ips)} address(es), and the code has a matching weakness: {where}.",
                    evidence=", ".join(ips[:5]), fix="Fix these first. The match is by type; it does not prove a request reached that code."))
        for ip, s in sources.items():
            attacks = [c for c in s["categories"] if c not in ("recon", "evasion")]
            if len(attacks) >= 2:
                out.append(AgentFinding("COR-CAMPAIGN", H, f"{ip} tried several attack types: {', '.join(attacks)}.",
                                        evidence=ip, fix="Review everything this address requested."))
        return AgentOutput(out)


class ResponderAgent(Agent):
    name = "responder"
    team = "security"
    description = "Suggests a blocklist from the logs; never applies it"
    after = ("log-hunter", "correlator")

    def skip_reason(self, ctx):
        return None if "log-hunter" in ctx.results else "needs log-hunter results"

    def run(self, ctx: AgentContext) -> AgentOutput:
        allowed = [ipaddress.ip_network(a, strict=False) for a in ctx.allow_ips]
        block, held = [], []
        for ip, s in ctx.results["log-hunter"].data["sources"].items():
            if Severity[s["worst"]] < H or not set(s["categories"]) - {"recon", "evasion"}:
                continue
            try:
                address = ipaddress.ip_address(ip)
            except ValueError:
                continue        # a hostname, or text a client injected into the log
            if address.is_loopback or address.is_link_local or any(
                    address.version == n.version and address in n for n in allowed) or (
                    address.is_private and not _documentation(address)):
                held.append(ip)
            else:
                block.append(str(address))
        notes = []
        if block:
            notes.append(f"suggested blocklist (not applied): {', '.join(block)}")
        if held:
            notes.append(f"attack traffic from internal or allow-listed addresses, not suggested for blocking: {', '.join(held)}")
        return AgentOutput(notes=notes, data={"blocklist": block, "held_back": held})


def _documentation(address) -> bool:
    """RFC 5737/3849 example ranges, which ipaddress counts as private."""
    nets = ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
    return any(address in n for n in map(ipaddress.ip_network, nets) if n.version == address.version)
