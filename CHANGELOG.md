# Changelog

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
