"""
Host scanner — surface signals that automated offensive tooling may be running
on, or installed on, a machine. Intended for incident responders inspecting a
host they own.

It is entirely read-only: it lists processes, listening sockets and files. It
never kills a process, deletes a file, or touches the network.

Signals checked (all data-driven and configurable):

  - Listening sockets on ports associated with attack frameworks / control
    channels (e.g. Metasploit RPC).
  - Running processes whose command line matches known offensive tooling or a
    headless-browser automation driver.
  - Suspicious artifact directories under the user's home (recon workspaces,
    screenshot sandboxes, credential caches) supplied via `extra_artifacts`.

All matchers are generic by default; extend them for your environment.
"""

from __future__ import annotations

import glob
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .signatures import Severity

# Default ports that offensive frameworks / control channels listen on. Add your
# own via scan_host(extra_ports=...).
_SUSPECT_PORTS = {
    55553: "Metasploit msgrpc / RPC control channel",
    4444: "Common Metasploit/reverse-shell handler port",
    1337: "Frequently used listener/backdoor port",
}

# Default process command-line patterns. Generic offensive tools + automation.
_SUSPECT_PROC = [
    (re.compile(r"\bmsfrpcd?\b|msgrpc|metasploit", re.I), Severity.HIGH,
     "Metasploit RPC/daemon process."),
    (re.compile(r"\bsqlmap\b", re.I), Severity.HIGH, "sqlmap scanner process."),
    (re.compile(r"\b(nuclei|ffuf|gobuster|nikto|masscan)\b", re.I), Severity.HIGH,
     "Web/port scanner process."),
    (re.compile(r"playwright|puppeteer|--headless(=new)?\b.*chrom", re.I), Severity.MEDIUM,
     "Headless-browser automation driver."),
    (re.compile(r"chrom(e|ium).*--headless", re.I), Severity.MEDIUM,
     "Headless Chromium instance."),
]


@dataclass
class HostIOC:
    kind: str          # "port", "process", "artifact"
    severity: Severity
    description: str
    detail: str = ""
    tags: List[str] = field(default_factory=list)

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.severity.name:<8} {self.kind}: {self.description} ({self.detail})"


# --------------------------------------------------------------------------- #
# Collectors (best-effort, degrade gracefully if a source is unavailable)
# --------------------------------------------------------------------------- #

def _listening_ports() -> List[int]:
    """Return listening TCP ports. Uses psutil if present, else parses /proc."""
    ports: set[int] = set()
    try:
        import psutil  # type: ignore
        for c in psutil.net_connections(kind="tcp"):
            if c.status == psutil.CONN_LISTEN and c.laddr:
                ports.add(c.laddr.port)
        return sorted(ports)
    except Exception:
        pass
    # Fallback: parse /proc/net/tcp{,6} (Linux).
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            with open(proc) as fh:
                next(fh, None)  # header
                for line in fh:
                    parts = line.split()
                    if len(parts) > 3 and parts[3] == "0A":  # 0A = LISTEN
                        local = parts[1]
                        port_hex = local.rsplit(":", 1)[-1]
                        ports.add(int(port_hex, 16))
        except Exception:
            continue
    return sorted(ports)


def _processes() -> List[str]:
    """Return process command lines. Uses psutil if present, else /proc."""
    cmds: List[str] = []
    try:
        import psutil  # type: ignore
        for p in psutil.process_iter(["pid", "cmdline"]):
            if p.info["pid"] == os.getpid():
                continue  # our own arguments may name a tool
            cl = p.info.get("cmdline") or []
            if cl:
                cmds.append(" ".join(cl))
        return cmds
    except Exception:
        pass
    proc_root = Path("/proc")
    if proc_root.is_dir():
        for pid_dir in proc_root.iterdir():
            if not pid_dir.name.isdigit() or int(pid_dir.name) == os.getpid():
                continue
            try:
                raw = (pid_dir / "cmdline").read_bytes()
                if raw:
                    cmds.append(raw.replace(b"\x00", b" ").decode("utf-8", "ignore").strip())
            except Exception:
                continue
    return cmds


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #

def _artifacts(patterns: list, base: Path) -> List[HostIOC]:
    """Files matching *patterns*: globs, absolute or relative to *base*."""
    out = []
    for pattern in patterns:
        found = glob.glob(str(pattern)) or [pattern] if os.path.isabs(pattern) else base.glob(pattern)
        out += [HostIOC("artifact", Severity.MEDIUM, "Suspicious artifact present.", str(c), tags=["artifact"])
                for c in map(Path, found) if c.exists()]
    return out


def scan_host(
    extra_ports: Optional[dict] = None,
    extra_procs: Optional[list] = None,
    extra_artifacts: Optional[list] = None,
    home: Optional[str] = None,
) -> List[HostIOC]:
    """
    Scan the local host and return a list of :class:`HostIOC`.

    Parameters let you tailor detection to your environment:
      extra_ports     : {port:int -> description:str} merged with defaults.
      extra_procs     : [(compiled_regex, Severity, description), ...] appended.
      extra_artifacts : [path_or_glob:str, ...] directories/files to flag if present.
      home            : override the home directory (useful for testing).
    """
    iocs: List[HostIOC] = []

    ports = dict(_SUSPECT_PORTS)
    if extra_ports:
        ports.update(extra_ports)
    listening = set(_listening_ports())
    for port, desc in ports.items():
        if port in listening:
            iocs.append(HostIOC("port", Severity.HIGH, desc, f"TCP/{port} LISTEN",
                                tags=[f"port:{port}"]))

    proc_sigs = list(_SUSPECT_PROC)
    if extra_procs:
        proc_sigs += extra_procs
    cmdlines = _processes()
    for cmd in cmdlines:
        for rx, sev, desc in proc_sigs:
            if rx.search(cmd):
                iocs.append(HostIOC("process", sev, desc, cmd[:160]))
                break

    iocs += _artifacts(extra_artifacts or [], Path(home) if home else Path.home())
    iocs.sort(key=lambda i: i.severity, reverse=True)
    return iocs
