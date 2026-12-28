# Security policy

## Supported versions

Only the latest version on `main` is supported.

## Reporting a vulnerability

Please do **not** open a public issue for a security problem.

Report it privately: open the **Security** tab of this repository and choose
[**Report a vulnerability**](https://github.com/shizukaprotect/sentineld/security/advisories/new). Include:

- the command or function, and the version or commit
- the smallest input that shows the problem (a log line, a request or a file), with real addresses, keys and
  names removed
- what happens, what you expected, and your Python version and system

You should get a first reply within a few days. Please give me time to fix it before you publish it.

## What counts

sentineld reads input that attackers write, so these matter most:

- a log line, request, source file, Sigma rule or advisory file that runs code, writes outside the chosen files,
  or keeps sentineld busy or eats memory far beyond the size of the input
- text from an attacker that reaches the terminal, a report or the panel as control characters or HTML
- the panel (`sentineld panel`) answering someone who does not have its secret key, or being reachable from
  another machine
- a request that makes the middleware break, block or change what the app gets, or a value sent by a visitor in its event
- a secret shown in full where the output should be redacted
- anything changed, run or sent without the option that allows it (`--apply`, `--run-tests`, `--allow-upload`,
  `--notify`), or `--notify` sending more than the README lists, or to another address than the one given
- `sentineld block` listing an address that a visitor can choose freely, so that someone else gets blocked

## What does not

- **A missed attack or a false alarm.** No detector finds everything. Please open a normal issue with the line or
  request, without personal data.
- **`--run-tests` running the project's code.** That is its job, and it is not a sandbox. See *Limits* in the README.
- **Findings in the attack samples** under `tests/`, `examples/` and `benchmarks/`. They are there to be detected.
