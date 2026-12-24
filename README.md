# sentineld

**A passive, defensive detection library for spotting automated web attacks and reconnaissance.**

`sentineld` is a blue-team toolkit. It helps you *notice* the footprints that
automated scanners, fuzzers, scraping bots and autonomous offensive agents leave
behind — in HTTP requests, access logs, on your hosts, and on unused ports.

It is **detection only**. There is no exploit code, no payload generation and no
outbound attack traffic anywhere in this project. Every component is read-only or
passive unless you ask otherwise: `--apply` writes fixes to your project,
`--run-tests` runs its test suite, and `sentineld dev` sends files to a model API.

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
| `signatures`   | SQLi / XSS / command-injection / traversal / SSTI / JNDI / NoSQL / LDAP / XXE / SSRF / CRLF payloads, plus the **evasion tricks** mutators use (multi-layer URL encoding, versioned `/*!50000*/` SQL comments, null bytes, mixed-case keywords, hex/unicode, whitespace splitting). |
| `log_analyzer` | Scanner user-agents, missing/bare UAs, malicious requests (path, referer and user-agent), malformed requests, request **bursts**, path **enumeration** and 404 fuzzing — from Apache/Nginx Common & Combined logs. |
| `host_scan`    | Local **IOCs**: suspicious listening ports (e.g. Metasploit RPC), offensive-tool processes, headless-browser drivers, and any artifact paths you supply. For incident response on hosts you own. |
| `net_sentry`   | A passive **decoy-port sentry**: binds unused ports and records every inbound connection (a strong port-scan signal). Sends only a static banner, then closes. |
| `agents`       | A **team of 15 agents** that scan a project, link log attacks to weak code, and propose reviewed patches. A separate model-backed team implements tasks you describe. |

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

# The default, 127.0.0.1, only sees this machine. 0.0.0.0 listens on all interfaces.
with NetSentry(ports=[23, 2323, 3389], on_event=print, bind_host="0.0.0.0") as sentry:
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

# Run a decoy sentry (without --host it only sees connections from this machine)
sentineld sentry --ports 23,2323,3389 --host 0.0.0.0
```

Add `--json` to any command for machine-readable output. Exit codes: 0 clean,
1 findings at or above `--min-severity`, 2 error or incomplete scan.

## Continuous monitoring

```bash
sentineld --min-severity MEDIUM logs /var/log/nginx/access.log --follow --json
journalctl -fu nginx -o cat | sentineld logs - --follow
```

`--follow` starts at the end of the file, survives log rotation and reports each
finding as soon as its line arrives. Without it, a log is read to the end first.
Memory stays bounded: the 20,000 most recent addresses are remembered, an address
starts afresh after 30 minutes of silence, and the same technique from the same
address is repeated at most every 5 minutes. To run it as a service:

```ini
# /etc/systemd/system/sentineld.service
[Service]
ExecStart=/usr/local/bin/sentineld --min-severity MEDIUM logs /var/log/nginx/access.log --follow --json
Restart=always
DynamicUser=yes
SupplementaryGroups=adm
[Install]
WantedBy=multi-user.target
```

In Python, use `sentineld.live.LiveAnalyzer` and `sentineld.live.follow`. Behind a
proxy or CDN, have the web server log the real client address; `X-Forwarded-For` is
not read.

## The agent team

```bash
sentineld agents list
sentineld agents run .                                   # everything that applies
sentineld agents run . --log access.log                  # correlate attacks with code
sentineld agents run . --patch fixes.patch --run-tests   # write tested fixes as a patch
sentineld agents run . --format sarif --output out.sarif # for code-scanning tools
```

| Team | Agent | Job |
|------|-------|-----|
| security | `secrets` | Hard-coded keys, tokens and passwords (always shown redacted) |
| security | `python-security` | Injection, unsafe deserialisation, TLS, weak crypto, via the syntax tree |
| security | `polyglot-security` | JavaScript/TypeScript, PHP and shell: injection, XSS, SSRF, path traversal and more, following request input to the call |
| security | `config-security` | Dockerfile, Compose/Kubernetes, GitHub Actions, nginx, Terraform |
| security | `dependencies` | Unpinned and look-alike packages; known advisories from local OSV files |
| security | `integrity` | Files changed since `sentineld agents snapshot` |
| security | `log-hunter` | Attack traffic in access logs |
| security | `host-inspector` | `scan_host` on this machine (`--host-scan`) |
| security | `correlator` | Matches attack types in the logs with weaknesses in the code |
| security | `responder` | Suggests a blocklist; never applies it, and holds back internal and `--allow-ip` addresses |
| dev | `code-reviewer` | Complexity, bare except, mutable defaults, unused imports |
| dev | `test-planner` | Public code that no test mentions |
| dev | `fixer` | Patches for `yaml.load`, missing `requests` timeouts and mutable defaults |
| dev | `patch-reviewer` | Rejects patches that do not parse, add a weakness or change the public API |
| dev | `test-runner` | Runs pytest before and after; drops patches that break it (`--run-tests`) |

Agents run in parallel, each after the ones it depends on. One that fails or
times out is reported, the rest continue, and the exit code is 2.

**Living with findings.** Put `# sentineld: ignore[RULE]` on a line, or record the
current state with `--write-baseline base.json` and pass `--baseline base.json`
to see only what is new.

**Your own agent:**

```python
from sentineld import Severity
from sentineld.agents import Agent, AgentContext, AgentFinding, AgentOutput, Orchestrator, select_agents

class TodoAgent(Agent):
    name, team, description = "todo", "dev", "Finds TODO comments"

    def run(self, ctx):
        return AgentOutput([AgentFinding("TODO", Severity.INFO, "Open TODO", f.path, i, line.strip())
                            for f in ctx.files for i, line in enumerate(f.lines, 1) if "TODO" in line])

report = Orchestrator([*select_agents(), TodoAgent()]).run(AgentContext.for_path("."))
```

### Model-backed development team

```bash
export ANTHROPIC_API_KEY=...
sentineld dev "Add an --exclude option to the logs command" . \
    --allow-upload --run-tests --patch change.patch
```

An architect plans, a coder implements, a test author writes tests and a security
reviewer judges the diff; objections go back to the coder for up to `--rounds`
rounds. Between them sits a gate of ordinary code that the model cannot overrule:
it refuses paths outside the project, files that run by themselves (CI, dotfiles,
`setup.py`, `pyproject.toml`, `package.json`, `conftest.py`, ...), new secrets, new
weaknesses, code that does not parse and, with `--run-tests`, failing tests. Tests
run only after the reviewer approved, so change those files yourself.

- **Files leave your machine.** The file list and relevant files go to the API, so
  `--allow-upload` is required. `.env*` files and files where a secret is found
  are withheld, but detection is not perfect.
- **API use is billed.** `--max-calls` caps it (default 20). The model is
  `claude-opus-5-6` unless you set `--model` or `SENTINELD_MODEL`.
- Any object with a `complete(role, system, prompt, schema)` method can replace
  the client: `DevTeam(path, provider)`.

### Limits

- `--run-tests` executes the project's code. It works on a copy and passes
  on only harmless environment variables, but it is **not a sandbox**: do not use it
  on code you do not trust.
  The code under test can also cheat: it can forge its own passing report or weaken a
  test. Read a patch before you trust it.
- One file that keeps the CPU busy for 30 s without a pause ends the whole run (POSIX);
  the exit status is then neither 0, 1 nor 2.
- Static analysis misses things and raises false alarms. A clean report is not
  proof of safety. Values are followed within one file only, and `correlator` matches by type, not by tracing a request.
- Advisory matching needs exact versions and ignores pre-release suffixes.
- Files over 1 MB and folders such as `node_modules`, `vendor`, `build` and
  `dist` are not scanned.

## Integration ideas

- **WSGI/ASGI middleware** — call `scan_request` on each request; log or block on `CRITICAL`.
- **Log pipeline** — `sentineld logs access.log --follow --json` writes one JSON object per
  finding, as it happens, for your SIEM. See [Continuous monitoring](#continuous-monitoring).
- **Honeypot / blocklist** — feed `NetSentry` events into fail2ban or a firewall ipset.
- **IR triage** — run `sentineld host --json` during incident response on a suspect box.

> **Blocking note:** signature matching is a *signal*, not a verdict. Alert first,
> tune thresholds against your own traffic, and only then consider blocking, to
> avoid false positives on legitimate users. Alert from `--min-severity MEDIUM`; LOW
> findings are context and do occur in ordinary traffic. Measured detection and
> false-positive rates, and what is missed, are in [benchmarks/README.md](benchmarks/README.md).

## Testing

```bash
pytest -q
```

## Scope & ethics

`sentineld` is intended for defending systems **you own or are authorized to
protect**. It detects and reports; it does not attack, exploit or retaliate.

## License

MIT — see [LICENSE](LICENSE).
