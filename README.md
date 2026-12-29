<div align="center">

<img src="docs/assets/readme/hero.jpg" width="100%" alt="sentineld: spots web attacks in requests, logs and code. Shizu the seal leans back in sunglasses and headphones.">

**English** · [Türkçe](README.tr.md)

**Python 3.9+**  ·  **Standard library only**  ·  **15 agents**  ·  **Passive by default**  ·  **MIT**

### [Try the live demo →](https://shizukaprotect.github.io/sentineld/)

[In action](#in-action) · [Highlights](#highlights) · [Install](#install) · [Use](#use) · [Monitoring](#monitoring) · [Agents](#agents) · [Measured](#measured) · [Limits](#limits) · [Changelog](CHANGELOG.md)

[![CI](https://github.com/shizukaprotect/sentineld/actions/workflows/ci.yml/badge.svg)](https://github.com/shizukaprotect/sentineld/actions/workflows/ci.yml)

</div>

sentineld notices the footprints that scanners, fuzzers, bots and automated attack tools leave behind: in HTTP
requests, in access logs, on your own hosts, on unused ports and in your source code. **Shizu** keeps watch, and
only watches.

> **Detection only.** There is no exploit code and no attack traffic in this project. It changes, runs or sends
> something only when you ask: `--apply` writes fixes, `--run-tests` runs your test suite, `--notify`
> sends a summary of alerts to your webhook, and `sentineld dev` sends files to a model API. Use it on systems you own or are authorised to protect.

<a id="in-action"></a>

<img src="docs/assets/readme/h-01.png" width="100%" alt="01 In action">

<img src="docs/assets/readme/logs.png" width="100%" alt="sentineld logs: a sqlmap scanner, SQL injection, XSS and directory traversal found in the sample log">

<img src="docs/assets/readme/agents.png" width="100%" alt="sentineld agents run: the correlator links SQL injection attempts in the log to a weak query in app.py, and the fixer has an approved patch">

<sub>Real output for the sample log and a seven-line demo app, shortened to the main findings.</sub>

<a id="highlights"></a>

<img src="docs/assets/readme/h-02.png" width="100%" alt="02 Highlights">

<img src="docs/assets/readme/highlights.jpg" width="100%" alt="Detect: field by field. Follow: as it happens. Agents: 15 on the team. Dev: writes, then proves.">

**Detecting**

- **Web attacks.** SQL, NoSQL, LDAP and command injection, XSS, path traversal, SSTI, JNDI (Log4Shell), XXE, SSRF, CRLF, unsafe
  deserialisation and prototype pollution.
- **Through disguises.** Layered URL encoding, HTML entities, SQL comments, overlong UTF-8, null bytes and mixed case.
- **Every field on its own.** Query parameters, form fields and JSON strings are scanned one by one.
- **One verdict per request.** With `--score`, several weak signs in one request add up.
- **Leaks in responses.** Database errors, stack traces, directory listings, source code and private keys in a response you saved.
- **Behaviour in logs.** Scanner user agents, bursts, path enumeration and 404 fuzzing.
- **Decoy ports and hosts.** Records who knocks on unused ports, and looks for offensive tools on your machine.

**Protecting your code**

- **15 agents in parallel.** One that fails is reported and the rest carry on.
- **From attack to weak spot.** SQL injection attempts in the log point to the unsafe query in the code.
- **Patches you can trust more.** Each is reviewed, and with `--run-tests` it must also pass your tests.
- **Fits in.** JSON, Markdown and SARIF reports, baselines and exit codes for CI.

<a id="install"></a>

<img src="docs/assets/readme/h-03.png" width="100%" alt="03 Install">

```sh
git clone https://github.com/shizukaprotect/sentineld
cd sentineld
pip install .              # no other packages needed
pip install ".[host]"      # optional: psutil, for richer host scans
```

Versions after 1.4.0 come with a wheel on the [releases page](https://github.com/shizukaprotect/sentineld/releases). Download it
together with `SHA256SUMS`, then:

```sh
sha256sum --check --ignore-missing SHA256SUMS
pip install ./sentineld-*.whl
```

`python -m sentineld` does the same as `sentineld`, for when the command is not on your `PATH`.

<a id="use"></a>

<img src="docs/assets/readme/h-04.png" width="100%" alt="04 Use">

```sh
sentineld logs access.log --min-severity MEDIUM        # analyse a log
sentineld scan GET "/?user=admin'--&page=1"            # inspect one request
sentineld scan GET "/?id=1" --score                    # judge the request as a whole
sentineld response page.html                           # what does a saved response give away?
sentineld host                                         # look over this machine
sentineld sentry --ports 23,2323,3389 --host 0.0.0.0   # decoy ports, on every interface
sentineld agents run . --log access.log                # scan a project and link it to a log
```

Add `--json` to any command. Exit codes: `0` clean, `1` findings, `2` error or incomplete scan. With `scan --score`,
`1` means that the request as a whole is suspicious. `response` reads a file and requests nothing.

Look at a part of a log only, with an age, a date or a time. Without an offset such as `+03:00`, a time is read as the log
writes it, and `--until` with a date includes that day:

```sh
sentineld logs access.log --since 24h
sentineld logs access.log --since 2026-12-01 --until 2026-12-03T14:30
```

Is a hit on your site known to be harmless? Leave it out, if you like for one page or parameter only. A mistake in an
entry is an error, and the ignored hits are counted:

```sh
sentineld logs access.log --ignore "sqli/quote_comment path=/search param=q"   # or --ignore-file FILE
```

No rule matched, but it still looks like an attack? With `--ml`, a small trained model also judges those query, form
and JSON values:

```sh
sentineld logs access.log --ml           # also for scan; in Python: scan_request(..., ml=True)
```

Its findings are called `model/attack_like_value` and always `MEDIUM`. It runs on your machine, needs no other
package and is off by default, because it also raises more false alarms: see [Measured](#measured).

```python
from sentineld import NetSentry, scan_request

for f in scan_request("POST", "/login", {"User-Agent": "Mozilla/5.0"}, '{"user": "admin\'--"}'):
    print(f.severity.name, f.category, f.technique)      # MEDIUM sqli quote_comment

# The default, 127.0.0.1, only sees this machine.
with NetSentry(ports=[2323], on_event=print, bind_host="0.0.0.0"):
    input("Press Enter to stop\n")
```

`scan_request` also accepts bytes, as ASGI servers pass them.

> **Alert first, block later.** A match is a signal, not a verdict. Start from `--min-severity MEDIUM`, watch your own
> traffic, and only then think about blocking.

### In a container

There is no ready-made image; build it from this repository. Only its Python base image is downloaded:

```sh
docker build -t sentineld https://github.com/shizukaprotect/sentineld.git
docker run --rm --init -v "$PWD:/logs:ro" sentineld logs /logs/access.log
docker run --rm --init -v /var/log/nginx:/logs:ro sentineld logs access.log --follow      # mount the folder, not the file
```

It runs as an ordinary user, needs no network and writes nothing, so `--network none --read-only` works too. If it may not
read a log, add the log's group, for example `--group-add "$(stat -c %g access.log)"`. `host` and `panel` belong on the machine
itself: in a container, `host` sees only the container and the panel cannot be reached.

<a id="monitoring"></a>

<img src="docs/assets/readme/h-05.png" width="100%" alt="05 Monitoring">

```sh
sentineld --min-severity MEDIUM logs /var/log/nginx/access.log --follow --json
journalctl -fu nginx -o cat | sentineld logs - --follow
```

`--follow` starts at the end of the file, survives log rotation and writes one alert per line as it happens. Memory
stays bounded: the 20,000 most recent addresses are remembered, an address starts afresh after 30 minutes of silence,
and the same technique from the same address is repeated at most every 5 minutes. In Python, use `LiveAnalyzer` and
`follow` from `sentineld.live`.

### Alerts in your chat

```sh
export HOOK=https://hooks.example.com/...        # whoever has it can write there, so keep it out of the command line
sentineld logs /var/log/nginx/access.log --follow --min-severity HIGH --notify env:HOOK --notify-format slack
```

`--notify` sends a summary to a webhook, and nothing is sent without it. `--notify-format` is `json` (default), `slack`,
`discord` or `ntfy`. `file:PATH` reads the URL from a file. To try it out, pipe
[`examples/sample_access.log`](examples/sample_access.log) into `sentineld logs - --follow --notify ...`.

**This leaves your machine:** the time span, the number of alerts, their severities, and for up to ten kinds of attack the
name (such as `sqli/union_select`, or the name of your Sigma rule), the count and the number of addresses.
`--notify-addresses` adds up to three client addresses per kind, `--notify-name web-1` a name for the server. Paths, parameters,
user agents and log lines are never sent.

At most one message goes out per minute (`--notify-every`), with everything since the last one. If sending fails, the watch goes on,
you see a warning, and the alerts go into the next try. If sentineld is killed, those not yet sent are missing from the chat but not
from its output. The URL must be `https`, except on this machine, and redirects are not followed.

### Log formats

These formats are recognised by themselves:

- **Common and Combined:** Apache, Nginx, ingress-nginx, Traefik, Tomcat, Jetty, lighttpd, Varnish, Gunicorn and most others.
  The name of the site may stand in front (`vhost_combined`), and further fields behind.
- **Other text formats:** HAProxy (`option httplog` and `httpslog`), Envoy and Istio, Squid, Uvicorn, Caddy,
  Apache's `ssl_request_log`.
- **JSON,** one request per line: Nginx (`escape=json`), Caddy, Traefik, Istio, Cloudflare Logpush, Akamai DataStream 2, Fastly,
  Google Cloud load balancers, Azure Application Gateway and Front Door, AWS API Gateway. If yours come as one long
  list, split it first: `jq -c '.[]'`, or `jq -c '.records[]'` for Azure Event Hubs.
- **CloudFront** standard logs, also as JSON.
- **IIS** (W3C), with the columns named in its `#Fields:` line. It needs `c-ip`, `cs-uri-stem` and `sc-status`, which are
  on by default. Without that line, as a collector may leave it, the columns are told by their contents. IIS starts a file with a new name every day, and `--follow` stays with the one you gave it.
- **AWS Application and Classic Load Balancer.** AWS stores these as many compressed files: `sentineld logs *.log.gz`.

`logs` and `block` also take several logs, rotated ones included: `sentineld logs /var/log/nginx/access.log*`. They are read
as one log, in the order of their times. gzip, bzip2 and xz are unpacked on the way. A file that is damaged, or unpacks to
far more than a log would, is read in part only: that is reported, and the exit code is then `2`.

What syslog, journald, Docker or Kubernetes put in front of a line does not matter.

Some logs hold less than others:

- **Envoy** does not log the client's address, only `X-Forwarded-For`, and visitors can write anything into that. Name your
  proxies as described below, or all visitors appear as `-`, and nothing is counted per address. Istio logs the address.
- **HAProxy** logs the user agent only if you capture it: `http-request capture req.fhdr(User-Agent) len 200`.
- **Squid** cuts off the query, where most attacks are, unless you set `strip_query_terms off`.
- **API Gateway:** log `$context.path`. `$context.resourcePath` is only the pattern, such as `/{proxy+}`.

Behind a proxy or CDN, name its addresses with `--trusted-proxy 10.0.0.0/8` (repeatable). The client is then taken from
`X-Forwarded-For`, if the log holds it: the last address that is not one of yours, since anything further left can be
made up by the client.

Refused logins add up over 6 hours: 20 from one address is `password_guessing`; 20 addresses of which hardly any got in
is `credential_spray`. Change this with `--login-window` and `--login-failures`.

Many sites answer a wrong password with 200, or lead back to the login page. The log does not say then whether a login worked, so
sentineld concludes it, and says so: `likely_password_guessing` and `likely_credential_spray`. An answer looks like a refusal if it is
the login page once more, if its status is 400, 422 or 429, or if other visitors who got one of that size tried again, while those who
got in went on to other pages. An address that logs in over and over without opening another page stands out too. Attempts add
up over 14 days, so a few a day are noticed, also where they are answered with 401. If the attempts may just as well come from
a program of yours, such as a monitoring check, the finding is `LOW`.

### A log format of your own

If a text format is not recognised, name it the way your server's configuration does, as an Nginx `log_format` or an Apache
`LogFormat`. Use single quotes, so that the shell leaves `$` alone:

```sh
sentineld logs access.log --log-format '$remote_addr [$time_local] $host "$request" $status "$http_user_agent"'
sentineld logs access.log --log-format '%v %h %u %t "%r" %>s %D'         # also with --follow, block and panel
```

It needs the client's address, the status and the request; other variables are read over. Every line is then read in this
format only, and lines that do not fit are counted. Put quotes around what a visitor can write, such as `"$http_user_agent"`:
without them it can be unclear where a field ends, and then the status or address of that line is not used.

### A list of addresses to block

```sh
sentineld block access.log                                       # look at it first
sentineld block access.log --format nftables > block.nft         # or nginx, apache, --json
sudo nft -c -f block.nft && sudo nft -f block.nft                # yours to run; undo: nft delete table inet sentineld
```

`block` only prints; it never touches your firewall. An address is listed after 3 attacks within the last 24 hours of the log,
if at least a tenth of its requests were attacks, or when it guesses passwords. The suggested block starts at an hour and
doubles with every further attack, up to a week. The nftables list closes ports 80 and 443 only, so SSH stays open.

Private addresses, your proxies, the address you are logged in from over SSH and those you name with `--allow` are left out,
and so is one that sends most of the traffic, which is probably a proxy or CDN. What is left out is reported. Read the list
before you use it: one address can stand for a whole school or mobile network.

### A report to pass on

`--html` also writes a report in plain words, as one HTML file that loads nothing and runs no scripts. It says
what was tried, by whom, when, how the server answered and what to do. It holds visitors' addresses, so share it with care:

```sh
sentineld logs access.log --html report.html           # --lang tr for Turkish
```

### Your own Sigma rules

```sh
sentineld logs access.log --sigma rules/      # a file or a folder, also with --follow
```

Sigma is a shared format for detection rules. sentineld applies those for web servers, including
correlation rules such as "10 times from one address in 5 minutes" (`event_count`, `value_count`, `temporal`, with `gt` or
`gte`). No rules are bundled. A rule that an access log cannot answer is skipped, and the reason is printed.

### Inside your Python app

```python
from sentineld.middleware import ASGIMiddleware, WSGIMiddleware

app.wsgi_app = WSGIMiddleware(app.wsgi_app)              # Flask
application = WSGIMiddleware(get_wsgi_application())     # Django, in wsgi.py
app.add_middleware(ASGIMiddleware)                       # FastAPI, Starlette
```

An access log does not hold form fields and JSON; here they are scanned too. Findings from `MEDIUM` go to the `sentineld` logger,
or as a dictionary to a function of yours: `WSGIMiddleware(app, on_event=print)`. **It never blocks or changes a request,**
and there is no option for that.

- The scan runs in a thread of its own, so nobody waits for it, and an error in it does not reach your app. If your server
  runs no threads, pass `background=False`.
- An event names the page, the attack and the field, never the value sent, which may be a password. The page's path is
  included, so a secret link such as `/reset/TOKEN` is too.
- The first 64 KB of a body are read (`max_body`), as far as your app reads them. Uploaded files are not scanned, only their names.
- Behind a proxy, pass `trusted_proxies=["10.0.0.0/8"]`, or `["unix"]` if it connects over a Unix socket. `min_severity`,
  `ignore=IgnoreList([...])` and `score_threshold` work as on the command line.
- Each request is judged by itself. Bursts and password guessing need the log.

### Your own traffic, for your eyes only

```sh
sentineld panel                          # finds the log in the usual places
sentineld panel --log /path/access.log   # or say where it is
```

Open the link it prints and press **Check my own traffic**. The requests to your web server and their alerts appear
live. **Only you can see this:** the page is served on `127.0.0.1` alone, the link holds a secret key that changes on
every start, and nothing is sent anywhere. Do not share the link. The traffic on the demo website is fictional.

It reads a web server's log, not all internet traffic of your phone or computer. If the server is remote, connect with
`ssh -L 8642:127.0.0.1:8642 server` first, then open the link in your own browser.

<details>
<summary><b>Run it as a systemd service</b></summary>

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

</details>

<a id="agents"></a>

<img src="docs/assets/readme/h-06.png" width="100%" alt="06 Agents">

```sh
sentineld agents run .                                   # everything that applies
sentineld agents run . --patch fixes.patch --run-tests   # tested fixes as a patch
sentineld agents run . --format sarif --output out.sarif # for code scanning
```

| Team | Agent | Job |
|---|---|---|
| Security | `secrets` | Hard-coded keys, tokens and passwords, always shown redacted |
| Security | `python-security` | Injection, unsafe deserialisation, TLS and weak crypto, from the syntax tree. Follows request data across files |
| Security | `polyglot-security` | JavaScript/TypeScript, PHP and shell: follows request input to the dangerous call, also across files (not in shell scripts) |
| Security | `config-security` | Dockerfile, Compose/Kubernetes, GitHub Actions, nginx, Terraform |
| Security | `dependencies` | Unpinned and look-alike packages; known advisories from local OSV files |
| Security | `integrity` | Files changed since `sentineld agents snapshot` |
| Security | `log-hunter` | Attack traffic in access logs |
| Security | `host-inspector` | Offensive tools and listeners on this machine (`--host-scan`) |
| Security | `correlator` | Matches attack types in the log with weaknesses in the code |
| Security | `responder` | Suggests a blocklist and never applies it |
| Development | `code-reviewer` | Complexity, bare except, mutable defaults, unused imports |
| Development | `test-planner` | Public code that no test mentions |
| Development | `fixer` | Patches for `yaml.load`, missing `requests` timeouts and mutable defaults |
| Development | `patch-reviewer` | Rejects patches that do not parse, add a weakness or change the public API |
| Development | `test-runner` | Runs pytest before and after, drops patches that break it (`--run-tests`) |

To live with old findings, put `# sentineld: ignore[RULE]` on a line, or record them with `--write-baseline base.json`
and pass `--baseline base.json` to see only what is new.

### In GitHub Actions

This repository is also an action. It runs the agents on the checked-out project, writes a job summary and a SARIF file for
code scanning, and fails from the severity you choose:

```yaml
on: [push, pull_request]
permissions:
  contents: read
  security-events: write      # to upload the SARIF file
jobs:
  sentineld:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: shizukaprotect/sentineld@COMMIT      # the full SHA of a commit you have looked at
        id: sentineld
        with:
          fail-on: HIGH                            # or never
      - uses: github/codeql-action/upload-sarif@v4
        if: ${{ !cancelled() && steps.sentineld.outputs.sarif-file != '' }}
        with:
          sarif_file: ${{ steps.sentineld.outputs.sarif-file }}
```

The other inputs are `path`, `team` (`security`, `dev` or `all`), `min-severity`, `baseline` and `sarif-file`. A scan that could
not finish always fails. In a private repository, code scanning may need a paid plan; without the last step you still get the
summary.

### The model-backed team

```sh
export ANTHROPIC_API_KEY=...
sentineld dev "Add an --exclude option to the logs command" . --allow-upload --run-tests --patch change.patch
```

An architect plans, a coder writes, a test author adds tests and a security reviewer judges the diff. Ordinary code
stands between them and cannot be overruled: it refuses paths outside the project, files that run by themselves (CI,
dotfiles, `setup.py`, `package.json`, ...), new secrets and weaknesses, and failing tests. Nothing the model wrote runs
before the review.

- **Files leave your machine,** so `--allow-upload` is required. Files with a secret, or a name that suggests one, are
  held back, but detection is not perfect.
- **API use is billed.** `--max-calls` caps it (default 20). `--model` or `SENTINELD_MODEL` picks the model.
- It has been tested against a local stand-in for the API, not yet against the real one.

<details>
<summary><b>Write your own agent</b></summary>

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

`DevTeam(path, provider)` works with any object that has a `complete(role, system, prompt, schema)` method.

</details>

<a id="measured"></a>

<img src="docs/assets/readme/h-07.png" width="100%" alt="07 Measured">

Public data that was not looked at while tuning, at `MEDIUM` and above, measured on 28 December 2026:

| HttpParams data set | Values | Found |
|---|---:|---:|
| SQL injection | 10,852 | 99.4% |
| XSS | 532 | 80.5% |
| Command injection | 89 | 68.5% |
| Path traversal | 290 | 58.6% |
| Ordinary values | 19,304 | 0 false alarms |

Of 151,462 other ordinary texts that were not looked at either, 280 raised a false alarm (0.18%): none in 30,000 searches, questions
and chat messages, 15,000 addresses and 30,000 lines of real access logs, 0.4% in documentation, and 1.4% in pieces of program code.

With `--ml`, the four attack rows rise to 99.8%, 94.4%, 68.5% and 84.1%, still without a false alarm on the ordinary values of
the table. On the 151,462 texts, false alarms rise from 280 to 317. Values take 9 to 96% longer to scan, ordinary text the longest.

There is no production traffic in the attack rows. Method, more data and what is missed: [`benchmarks/`](benchmarks/README.md).

<a id="limits"></a>

<img src="docs/assets/readme/h-08.png" width="100%" alt="08 Limits">

- **`--run-tests` is not a sandbox.** It works on a copy and passes on only harmless environment variables, but it runs
  the project's code, which can also forge its own passing report. Do not use it on code you do not trust.
- **It misses things and raises false alarms.** A clean report is not proof of safety. Attack code quoted in a tutorial
  looks like an attack.
- **Python: request data is followed from file to file,** through imports, functions and methods, to SQL, shell commands,
  `eval` and unsafe loading; the message names the way. It gets lost in a database, a session, a global variable, an
  attribute set in another method, `*args` and `**kwargs`, callbacks, and code that picks a function by its name. It is
  recognised in the usual request objects of Flask, Django, FastAPI and similar frameworks, not in test files.
- **JavaScript, TypeScript and PHP: also from file to file,** through imports, functions, methods and PHP includes, but only to SQL,
  commands, code and `unserialize`. Paths, addresses, redirects and HTML are followed within one file: across files nearly
  every such report was a false alarm. Not resolved: import aliases such as `@/lib`, packages, callbacks, and functions
  or classes whose name exists more than once.
- **Shell scripts** are followed within one file. `correlator` matches by type, not by tracing a request.
- **Logs:** AWS load balancers do not record the referrer. Password guessing is known for certain only from status
  401 or 403 (and on WordPress) and otherwise concluded, which was
  [tested with made-up visitors only](benchmarks/README.md#password-guessing-that-the-status-does-not-show). Fewer than 20 tries in 14 days
  go unnoticed, as do attempts spread thinly over many addresses among many real logins. Where right and wrong passwords get answers
  of one status and size, a guesser who opens a page after each try looks like a visitor. A login inside a shared address such as
  `/graphql` is seen only if the URL names it.
- **Responses:** only common languages and databases are recognised, and a leak inside a code sample counts as `LOW`.
- **Log formats:** some servers write quotes and spaces as the visitor sent them, for example Envoy and Traefik. If that makes
  a line ambiguous, it is searched for attacks, but its status is not used. For Azure Front Door, the client is
  whoever connected (`socketIp`).
- **Advisories** need exact versions and OSV files you provide with `--advisories`.
- **Skipped:** files over 1 MB and folders such as `node_modules`, `vendor`, `build` and `dist`.
- **A stalled run is ended** after 30 s of CPU time on one file (POSIX). The exit status is then not 0, 1 or 2.

<a id="documentation"></a>

<img src="docs/assets/readme/h-09.png" width="100%" alt="09 Documentation">

- [`CHANGELOG.md`](CHANGELOG.md): what changed, including severities
- [`benchmarks/README.md`](benchmarks/README.md): how detection was measured, and its weak spots
- [`CONTRIBUTING.md`](CONTRIBUTING.md): report a false alarm or a missed attack, or change the code
- [`examples/sample_access.log`](examples/sample_access.log): a log to try it on

```sh
pip install -e ".[host,dev]"
python -m pytest -q                  # the tests, no internet needed
python -m benchmarks.evaluate        # the bundled benchmark
```

<a id="license"></a>

<img src="docs/assets/readme/h-10.png" width="100%" alt="10 License">

**Code.** MIT, see [`LICENSE`](LICENSE).

**Mascot.** The Shizu character, its artwork and the name "Shizu" are © 2026 shizukaprotect, all rights reserved, and
not covered by the MIT License. Modified versions need their own name and mascot, see
[`LICENSE-mascot.txt`](docs/assets/readme/LICENSE-mascot.txt).

**From the same family:** [hushhound](https://github.com/shizukaprotect/hushhound) finds leaked secrets,
[FrostKey](https://github.com/shizukaprotect/frostkey) encrypts in your browser,
[ShizukaProtect](https://github.com/shizukaprotect/shizukalab) works on Lua, and
[MediaShizu](https://github.com/shizukaprotect/mediashizu) is where Shizu swims.
