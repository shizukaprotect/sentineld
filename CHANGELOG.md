# Changelog

## 1.5.0

Logs that were clean before may show new findings: many more attack forms are known.

### Logs

- More log formats are recognised by themselves: HAProxy, Envoy and Istio, Squid, Uvicorn, Caddy's text output, CloudFront, and
  the JSON of Google Cloud and Azure load balancers, Azure Front Door, API Gateway, Akamai and Fastly; also behind what
  syslog, journald, Docker or Kubernetes put in front. Where a visitor could have written a status or an address into the
  line, it is not used.
- The log formats were tried on logs of real servers: 250,000 lines of public Apache and Nginx logs, sample lines of 14
  products, and 5,500 requests with attacks sent to Nginx, HAProxy, lighttpd and Uvicorn. New from that: IIS lines without
  their heading, Apache's `ssl_request_log`, a list of addresses behind the site's name, IPv6 clients that end in `::`, more JSON names
  (`response`, `routeKey`), and every header that HAProxy captures is searched. The advice for HAProxy is now `req.fhdr`, since
  `req.hdr` keeps only what follows the last comma.
- Lines that start with the site's name (`vhost_combined`) or came through syslog are no longer read with that name, or
  the month, as the client's address. Quotes that a server logged as they came, or a blank or very long
  user name, no longer make a line unreadable.
- `logs` and `block` read several logs as one, in the order of time, also rotated and compressed ones (gzip, bzip2, xz):
  `sentineld logs access.log*`. What a damaged or endless file left out is reported, with exit code 2. In Python: `LogFiles`.
- `logs --since` and `--until` look at a part of a log: `24h`, `7d`, `2026-12-01`, `2026-12-01T14:30+03:00`. In Python:
  `LogAnalyzer(period=...)`.
- `--log-format` for `logs`, `block` and `panel`: reads any other text log, described with the Nginx `log_format` or Apache
  `LogFormat` that wrote it. In Python: `LogAnalyzer(log_format=...)`.
- `logs --follow --notify URL`: a summary of the alerts for a webhook, as JSON or as text for Slack, Discord or ntfy, at most
  once a minute. Counts and kinds of attack are sent, addresses only with `--notify-addresses`, and nothing from the log's text.
- `logs --html report.html` also writes a report in plain words, in English or Turkish (`--lang tr`), as one file that loads
  nothing and runs no scripts. In Python: `sentineld.html_report.Report`.
- The HTML report says when a log could not be read to its end, and explains XPath injection and the findings of `--ml`.

### Password guessing

- Password guessing is also noticed where a wrong password is answered with 200, 400, 422 or 429, or with a redirect back to the login
  page: `likely_password_guessing` and `likely_credential_spray`, MEDIUM, or LOW if a program such as a monitoring check would look
  the same. The outcome is concluded from the answers and from what visitors do next. `block` lists the address at MEDIUM.
- Slow password guessing is noticed from 20 tries in 14 days, also where it is answered with 401 or 403.
- Logs joined out of order, such as `cat access.log access.log.1 | sentineld logs -`, no longer make requests of different
  hours or days look like a burst or like password guessing.

### Detection

- Fewer false alarms on text with code: the first line of a shown script, relative links and imports, whole SQL and MongoDB queries,
  event handlers of React, PHP programs that only calculate, PowerShell commands, .NET types and file names mentioned in a sentence.
- More SQL injection: stacked statements that run a procedure, copy files or change settings, slow queries without a delay function,
  conditions that compare a function, column or server variable with itself, `is null`, `between`, `in (…)`, `case when 4=4`, arithmetic
  after a quote (`'-0#`), and more system catalogues. New techniques: `heavy_query`, `quote_operator`; for NoSQL
  `query_operator` and `server_script`. A number followed by `'` is LOW.
- More script injection: leaving an attribute or a tag (`"><b>`), strings closed with `}` or a backtick, functions reached by an indirect
  spelling, and scripts that send away the cookie. New techniques: `markup_breakout`, `data_theft`.
- More command injection: short commands after an address or set off by brackets or quotes (`192.0.2.1||id`, `a;(id)`), a parameter such as
  `cmd` or `exec` that holds a command (`command_parameter`, MEDIUM), more Unix, Windows and PowerShell tools after a separator, scripts
  started by name, server-side includes, a written-out `\n` before a command, and PHP calls inside a string.
- More paths and files: `..` and `/` behind `%%32%%66`, `0x2e`, control characters or longer UTF-8, encoded dots in a request path,
  full paths of settings, log and source files on Linux, macOS and Windows, network shares, shell histories, and `jar:`, `classpath:`
  and more `file:` addresses. New techniques: `server_file`, `windows_file` and `encoded_dot_segment`, all MEDIUM.
- More paths: `/etc/./passwd`, folders of Windows servers, one `../` that leads to a settings file, and copies such as `index.php.bak`.
- More disguises: names put together from pieces (`'al'+'ert'`), names left behind by a filter (`scrscriptipt`), entities encoded twice,
  SVG animations, and serialised PHP, .NET and Python objects in Base64 (`dotnet_object`, `python_object`).
- Remote file inclusion: a parameter such as `template` or `file` that names a script on another server is MEDIUM. `?url=`, `?next=`
  and `?page=` with an ordinary address are left alone.
- More template expressions (`template_object`): Jinja, Twig, Smarty, ERB, Pug, Freemarker, Velocity, Spring, OGNL, Razor, Mako, Template
  Toolkit and Jelly, when they reach for the server's objects, files or commands. `{{ user.name }}` stays LOW.
- Program code as a value (`code_injection`): PHP, Python, JavaScript, Ruby, Groovy, Lua, ASP and ColdFusion, and formulas that
  start a program from a spreadsheet. Server-side and edge-side includes have one name, `server_side_include`.
- XInclude under any prefix and XSLT stylesheets that read files or call functions (`stylesheet_injection`), and a new class `xpath`.
- A header after a line break in the path, or after a written-out `\r\n`, and one more form of LDAP filters.
- Other request headers are also checked for markup that runs scripts and for paths that leave a directory.
- `--ml` for `scan` and `logs`, `ml=True` in Python: a small trained model also judges the values that no signature
  reported. Off by default. See [`ml/`](ml/README.md).

### Source code

- `agents run` follows request data through Python code from file to file: from `views.py` through imports, helpers and methods to
  the SQL statement, shell command, `eval` or unsafe loading in `db.py`. The message names the way, `views.py:4 -> db.py:9`.
  The same goes for the functions of one file, and for a statement that is put together in several steps.
  A finding that was there before keeps its place, severity and fingerprint and only gets the way added, so baselines stay valid.
  Together with that, the scan of Python code takes no longer than before.
- The same for JavaScript, TypeScript and PHP, through `require`, `import`, functions, classes and PHP includes, to SQL, commands, code and
  `unserialize`. Paths, addresses, redirects and HTML are still followed within one file.

### Speed

- Scanning is 1.4 to 1.6 times as fast as in 1.4.0 on addresses, user agents, log lines and searches, although many signatures were
  added. Long text is about as fast as before.
- Large JSON bodies are scanned in pieces, up to twice as fast as in 1.4.0, with the same findings. When a name is given twice
  in an object, both values are scanned on their own.
- Watching a log needs far less memory when one address asks for many long paths or sends many requests at once.

### Running it

- `sentineld.middleware`: watches the requests of a Flask, Django, FastAPI or other WSGI or ASGI app from the inside, form
  fields and JSON included. It writes to the log or calls a function of yours, and never blocks or changes a request.
- The repository is a GitHub action: it scans the checked-out project, writes SARIF and a job summary, and fails from a chosen severity.
- A `Dockerfile`: builds a small image that runs as an ordinary user, without network or write access. No image is published.
- `python -m sentineld` works.
- Releases get a wheel, an sdist and `SHA256SUMS`.
- `CONTRIBUTING.md` and forms for false alarms, missed attacks and bugs.

### Fixed

- `logs --follow` no longer loses the lines that a server writes to the old file while a log is being rotated.
- Stopping `logs --follow` right after it started no longer ends in an error on an IIS log.
- `block` no longer warns about the unused end of a log that IIS is still writing.

## 1.4.0

The first version published as a release. Requests, logs and responses that were clean before may show new
findings, because many attack forms were added.

### Commands and options
- `sentineld block`: lists the addresses to block, worked out from an access log, as plain text, JSON or for nftables, Nginx or
  Apache. It applies nothing. Private, allowed and shared addresses and likely proxies are left out, with the reason.
- `sentineld panel`: a button shows your own traffic and its alerts, on a page that only your
  machine can open. The traffic on the website stays fictional.
- `scan --score` and `logs --score`: several weak signs in one request add up to one verdict.
  Each technique counts once; `--score-threshold` and `--sensitivity` adjust it. With
  `scan --score` the exit code follows the verdict. In Python: `score_findings`.
- `sentineld response FILE` and `scan_response`: what a response that you saved gives away.
  Database errors, stack traces, debug pages, directory listings, server-side source and
  private keys. Quoted in a code sample they are LOW, except for keys.
- `--ignore "sqli/quote_comment path=/search param=q"` and `--ignore-file` for `scan` and `logs`
  leave out a hit that you know to be harmless. An unknown technique or an entry that can
  never apply is an error, and the number of ignored hits is shown. The same attack in another
  parameter is still reported. In Python: `IgnoreList`.

### Logs and Sigma
- Logs of IIS (W3C format, any choice of columns) and of AWS Application and Classic Load Balancers are read.
  The first steps of a Windows sign-in, which IIS logs as 401, do not count as password guessing, and
  `--follow` and the panel can read a file that IIS is still writing.
- JSON access logs are read: Nginx, Caddy, Traefik and Cloudflare Logpush.
- `logs --trusted-proxy` takes the client address from `X-Forwarded-For`, ignoring what the
  client itself put there.
- Slow password guessing from one address (`password_guessing`) and guessing spread over many
  (`credential_spray`). In live alerts the latter has `-` as its address.
- `logs --sigma RULES` also applies Sigma rules for web servers, from a file or folder of
  yours. Rules that an access log cannot answer are named and skipped.
- Sigma correlation rules: `event_count`, `value_count` and `temporal`, per `group-by` within a
  `timespan`. Rules they refer to by name or id stay silent unless `generate` is set. Only `gt`
  and `gte` conditions; what is not supported is named and skipped. Memory is bounded, and a
  warning tells when that cost something.

### Detection
- More attack forms, found by measuring against the OWASP CRS tests: PHP calls, tags and names put
  together from pieces, Node.js `child_process`, Java class names given as a value or hidden in Base64,
  administration tools after a separator, SQL Server procedures, JSON operators in SQL, IMAP and
  POP3 commands after a line break, addresses written as one number, names such as `lvh.me` that lead to
  the server itself, `/proc` and `/sys`, and folders of more AI editors.
- More forms that vulnerability scanners send, found by measuring against the requests in Nuclei's templates:
  attacks inside a Base64 value, addresses of public callback services such as `oast.fun`, paths that still climb
  out of a directory when they arrive, `/@fs/etc/…`, parameters that name `wp-config.php`, `alert(document.domain)`
  without a tag, and `` 8.8.8.8`id` ``. A new class, `redirect`, covers addresses of another site written like a path
  (`/\host`). `python -m benchmarks.nuclei` repeats the measurement.
- A script named in an `X-Filename` header counts as an upload.
- A parameter that starts with a single `../`, as in `?file=../config.php`, is MEDIUM.
  Images, styles and scripts are exempt.
- Two new classes: `deser` (PHP, Java and node-serialize objects) and `proto` (prototype
  pollution).
- Commands broken up with quotes (`c'a't`), wildcards in place of names, Windows batch and
  download commands, fork bombs, and uploads of server-side scripts.
- More command injection: system tools after a separator (`; ps aux`, `|base64 /home/a`), commands
  run through `sudo`, `env` or `sh -c`, inline interpreter code, output piped into a shell, names
  put together from variables or empty expansions (`c$*at`), options that start a program
  (`find -exec`), shell loops, more reverse shells, and Windows `if`, `wmic`, `reg` and PowerShell.
  A value that is itself a command, such as `rm -rf /`, is MEDIUM.
- SQL functions that reach files or other servers, blind conditions and PostgreSQL casts.
- Script tags behind an XML namespace or UTF-7, indirect calls (`window["alert"]`), and
  markup that redirects a page.
- Requests for editor, credential and database dump files, scripts on a bare IP address,
  and a second HTTP request or mail command after a line break.

### Other
- Scanning is faster than in 1.3.0 although there are more signatures: most of them run only
  on a value that contains something they need.
- A website with a live demo: the real engine runs in the visitor's browser, on a request,
  a live log or a piece of code.
- README in English and Turkish.
- `SECURITY.md`: how to report a security problem privately, and what counts as one.

## 1.3.0

Closes the main findings of an independent review of 1.2.2.

### Security
- `--patch`, `--output`, `--write-baseline` and snapshots no longer write through a
  symbolic link planted in the scanned project.
- Several patterns took quadratic time on one long line, which `--timeout` could not
  stop. They are linear now, and a stalled run is ended by the system.
- Code can no longer hide from the scan behind NUL bytes, UTF-16 or a declared encoding
  such as UTF-7 (`PY-ENCODING`); links to code are mentioned.
- `sentineld dev` withholds dotfiles, `secrets.*`, keys and the like by name, and may not
  touch more files that run by themselves (`requirements.txt`, `Dockerfile`, ...).

### Detection
- Query parameters, form fields and JSON strings are scanned one by one. A quote in an
  earlier field used to hide `admin'--` in a later one.
- `scan_request` accepts bytes, as ASGI servers pass them.
- Log lines with a space in the user name, and ISO 8601 times, are understood.

### Added
- `logs --follow` and `sentineld.live`: findings as they happen, bounded memory, rotation.
- `--version`.

### Changed
- The fixer no longer rewrites `except:`, and leaves a mutable default alone where `None`
  already has a meaning. Both could change what the code does.
- A malformed result fails only the agent that returned it. Findings and notes come in
  the same order on every run.

## 1.2.2
- A command after an address, as in `127.0.0.1|id`, is MEDIUM again. Field lists such
  as `name|id` stay LOW.
- `benchmarks` is in the sdist only and is no longer installed as a top-level module.
- The decoy-sentry examples pass `0.0.0.0`; with the loopback default they saw nothing
  from the network.

## 1.2.1

### Detection
- Ambiguous shell probes such as `name|id` / `|id|` are now **LOW** (was MEDIUM),
  so `--min-severity MEDIUM` stays quiet on ordinary field-list query strings.
  Real chaining (`;id;`, `a|whoami`, backtick `id`) remains CRITICAL/HIGH.

### Safety
- `NetSentry` and `sentineld sentry --host` default to `127.0.0.1` instead of
  `0.0.0.0`. Pass `--host 0.0.0.0` explicitly to listen on all interfaces.

### Project
- `benchmarks` package and corpus ship in the sdist (`package-data`).
- Classifiers list Python 3.9–3.13; pytest `slow` marker documented.

## 1.2.0

### Detection
- Measured for the first time: a labelled corpus and evaluator live in
  [benchmarks/](benchmarks/README.md), with quality floors in the test suite.
- New classes: NoSQL and LDAP injection, XXE, SSRF to cloud metadata, CRLF injection.
- Matching sees through HTML entities, `\u`/`\x` escapes, `%u` and overlong UTF-8.
- **Severity changed** for signals that also occur in ordinary traffic. Nested URL
  encoding, code comments and a lone `{{x}}` are LOW unless they hide an attack.
- Scanning is roughly three times slower than in 1.1.0.

### Agents
- `sentineld dev`: nothing the model wrote runs before the review; files that execute
  by themselves (`conftest.py`, `setup.py`, dotfiles, `*.pth`, ...) are off limits;
  test output is scrubbed of withheld content before it is sent.
- `--run-tests`: only an allow-list of environment variables is passed on, a faked
  exit code is not a pass, and a crashed run approves no patch.
- The fixer checks that `yaml` and `requests` really are the imported modules.
- `polyglot-security` parses JavaScript/TypeScript, PHP and shell and follows request
  input to the dangerous call, across lines and variables. 11 new rules.
- Writing changes undoes itself if it fails midway.
- The fixer leaves memo dictionaries and deliberate catch-alls alone.
- Reports survive undecodable file names and escape text that could act on the reader.

### Fixed
- One log line with a huge HTML entity aborted the whole scan.
- A log in which no line could be parsed exits with 2, not 0; so does a busy decoy port.
- The decoy-port sentry recovers after running out of file descriptors.

### Project
- CI on Python 3.9 to 3.13, ruff and mypy configuration.

## 1.1.0
- The agent team, the model-backed development team, SARIF and Markdown reports.
- Fixed false CRITICAL alerts on parameters such as `&id=5`, inputs that stalled the
  scanner, log lines that were silently dropped, and `--json` after a subcommand.

## 1.0.0
- First release.
