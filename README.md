# sentineld

**A passive, defensive detection library for spotting automated web attacks and reconnaissance.**

`sentineld` is a blue-team toolkit. It helps you *notice* the footprints that
automated scanners, fuzzers, scraping bots and autonomous offensive agents leave
behind — in HTTP requests, access logs, on your hosts, and on unused ports.

It is **detection only**. There is no exploit code, no payload generation and no
outbound attack traffic anywhere in this project. Every component is read-only or
passive.

---

## Why

Modern attack tooling automates reconnaissance and exploitation: it mutates
payloads to dodge WAFs, drives headless browsers, enumerates subdomains and
fuzzes endpoints at machine speed. `sentineld` gives defenders small, composable,
dependency-light building blocks to detect that activity and wire it into their
own alerting.

## Install

```bash
git clone https://github.com/shizukaprotect/sentineld.git
cd sentineld
pip install -e .            # core has zero runtime dependencies
pip install -e ".[host,dev]"  # optional: psutil + pytest
```

Python 3.9+. The core library uses only the standard library.

## Components

| Module | What it detects |
|--------|-----------------|
| `signatures`   | SQLi / XSS / command-injection / traversal / SSTI payloads, plus the **evasion tricks** mutators use (multi-layer URL encoding, versioned `/*!50000*/` SQL comments, null bytes, mixed-case keywords, hex/unicode, whitespace splitting). |
| `log_analyzer` | Scanner user-agents, missing/bare UAs, malicious requests, request **bursts**, path **enumeration** and 404 fuzzing — from Apache/Nginx Common & Combined logs. |
| `host_scan`    | Local **IOCs**: suspicious listening ports (e.g. Metasploit RPC), offensive-tool processes, headless-browser drivers, and any artifact paths you supply. For incident response on hosts you own. |
| `net_sentry`   | A passive **decoy-port sentry**: binds unused ports and records every inbound connection (a strong port-scan signal). Sends only a static banner, then closes. |

## Quick start

### As a library

```python
from sentineld import scan_request, LogAnalyzer, scan_host

# 1. Inspect a single request (e.g. in WSGI/ASGI middleware)
for f in scan_request("GET", "/item?id=1%2527%2520OR%25201=1"):
    print(f.severity, f.category, f.technique, "-", f.description)

# 2. Analyze an access log
a = LogAnalyzer()
with open("/var/log/nginx/access.log") as fh:
    a.feed_lines(fh)
for f in a.summary():
    print(f)
print("Top offenders:", a.top_offenders())

# 3. Check a host you own
for ioc in scan_host(extra_artifacts=[".cache/recon", "*.scan"]):
    print(ioc)
```

### Decoy-port sentry

```python
from sentineld import NetSentry

with NetSentry(ports=[23, 2323, 3389], on_event=print) as sentry:
    input("Sentry running. Press Enter to stop...\n")
print(sentry.offenders())
```

### Command line

```bash
# Analyze a log (exits 1 if anything at/above the threshold is found — good for cron/CI)
sentineld --min-severity MEDIUM logs examples/sample_access.log

# Scan one request
sentineld scan GET "/login?u=admin'/*!50000UNION*/select" --header "User-Agent: sqlmap/1.7"

# Inspect the local host
sentineld host --artifact ".cache/recon" --port 55553:RPC

# Run a decoy sentry
sentineld sentry --ports 23,2323,3389
```

Add `--json` to any command for machine-readable output.

## Integration ideas

- **WSGI/ASGI middleware** — call `scan_request` on each request; log or block on `CRITICAL`.
- **Log pipeline** — run `sentineld logs - --json` over streamed logs and ship findings to your SIEM.
- **Honeypot / blocklist** — feed `NetSentry` events into fail2ban or a firewall ipset.
- **IR triage** — run `sentineld host --json` during incident response on a suspect box.

> **Blocking note:** signature matching is a *signal*, not a verdict. Alert first,
> tune thresholds against your own traffic, and only then consider blocking, to
> avoid false positives on legitimate users.

## Testing

```bash
pytest -q
```

## Scope & ethics

`sentineld` is intended for defending systems **you own or are authorized to
protect**. It detects and reports; it does not attack, exploit or retaliate.

## License

MIT — see [LICENSE](LICENSE).
