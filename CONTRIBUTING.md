# Contributing

Reports of false alarms and missed attacks help as much as code. For a security problem in sentineld itself, use the
private way in [SECURITY.md](SECURITY.md), not an issue.

## Reporting a false alarm or a miss

Send the smallest input that shows it, and the command:

```sh
sentineld scan GET "/search?q=..." --json
```

- Shorten the value until the result changes, then go one step back. One parameter is usually enough.
- Replace addresses with ones reserved for examples (`192.0.2.1`, `2001:db8::1`, `example.com`), and take out names, e-mail
  addresses, cookies, tokens and session numbers.
- For a miss, the pattern is enough. Point any callback at `example.com`, and do not name a site that you saw it on.
- Never try a request on a system that is not yours to find out whether it works.

If you only need quiet for one page of your own site, `--ignore` in the [README](README.md#use) does that today.

## Setting up

```sh
git clone https://github.com/shizukaprotect/sentineld
cd sentineld
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev,lint]"
```

These four must pass; CI runs the same:

```sh
python -m pytest -q
ruff check .
mypy sentineld
python -m sentineld.cli agents run . --min-severity MEDIUM      # sentineld checks itself
```

The code runs on Python 3.9 and needs nothing but the standard library. That is a promise to users, so a change that adds a
dependency will not be merged.

## Changing a signature

Signatures live in `sentineld/signatures.py`. `benchmarks/corpus/` holds short labelled values in two parts: `dev` is for
working, `holdout` is for finding out whether the work holds up on values nobody looked at.

1. Write a test for the attack, and one for the ordinary text that looks most like it.
2. Record the numbers before you start, then work with `dev` only:

   ```sh
   python -m benchmarks.evaluate --split dev --errors
   ```

3. When the signature is finished, score the other part once, without `--errors`:

   ```sh
   python -m benchmarks.evaluate --split holdout
   ```

   Do not open its values and do not adjust the signature to them, even if the number is disappointing. A holdout that
   was tuned on measures nothing. (If `tests/test_benchmark.py` fails, it prints the values: look at the number only.)
   The same goes for the halves of public lists marked "test" or "unseen" in [benchmarks/README.md](benchmarks/README.md).
4. Put the numbers before and after into the pull request, false positives included. A signature that finds more and also
   flags ordinary text is usually not worth it, or belongs at `LOW`.

Two tests guard what is easy to break: `tests/test_prefilter.py` (a signature is skipped if a text it needs is absent, so that
list has to fit the pattern) and `tests/test_regressions.py` (no pattern may stall on hostile input: add the fragment that
yours repeats).

## Write it yourself

Do not copy code, rules, signatures or payload lists from other projects, whatever their licence, and do not translate
them piece by piece. Ideas and public documentation are fine: understand the attack, then write your own pattern and your own
examples. Public lists may be used to measure, from a copy outside this repository.

There is no attack tooling here either: nothing that sends an attack, or that turns a detection example into a working exploit.

## What belongs into a pull request

- One change, with a test that fails without it.
- A line under `## Unreleased` in `CHANGELOG.md` if users will notice.
- `README.md` and `README.tr.md` if a command or option changed. If you do not write Turkish, say so and leave that file.
- What you did not test.

Be kind and stay with the matter. Criticise the change, not the person; whoever cannot will be asked to leave.
