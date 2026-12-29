# Detection benchmark

```bash
python -m benchmarks.evaluate                         # bundled corpus: dev and holdout
python -m benchmarks.evaluate --split dev --errors    # list misses and false positives
python -m benchmarks.evaluate --json                  # machine-readable
python -m benchmarks.evaluate --external list.txt --label sqli --limit 5000
```

`--external PATH --label CLASS` scores a local file with one value per line
(repeatable). `CLASS` is an attack class or `benign`. Values are only passed to
the detector as strings; nothing in them is run.

## Method

- **recall**: an attack value raises any finding at `MEDIUM` or above (`--threshold`).
- **classified**: one of those findings has the labelled class.
- **false positive**: a benign value does the same. Also counted at `HIGH` and above, and at any severity.
- **value** mode scans the bare string; **query** mode form-encodes it into a request, as a log shows it.

`corpus/*.jsonl` holds 565 short values written for this project: 307 attacks in 11
classes and 258 benign ones chosen to be hard (Turkish and other languages, SQL
and JavaScript tutorial titles, code, nested redirect URLs, cookies, user agents).
A hash of the value decides the split, 60% `dev` and 40% `holdout`.

Order of work: the corpus was written and the baseline recorded; signatures were
tuned on `dev` and on half of the public lists; then the engine was frozen and the
holdout and all other sets were scored once.

A later code review made four small changes for crashes and false alarms (long
entities, `name|id`, `order by 3`, `cc:`). Rescoring the bundled corpus, HttpParams,
10,000 Fwaf bad queries and both JavaScript tutorials gave the same results, except
HttpParams command injection (70.8% → 69.7%, one value) and Fwaf (23 of 10,000
verdicts, 0.2 points). The tables show the numbers from before that review.

1.2.1 made bare probes such as `|id` and `x|ls` `LOW`. That costs recall: 94.3% on the
bundled holdout and 64.0% on HttpParams command injection (89 values). The rate of
false positives on the sets rescored did not change.

Later, a parameter that starts with a single `../` became `MEDIUM`. Rescoring gave no new
false positive on any benign set (55,000 values), 95.2% recall on the bundled holdout, and
36 more of 10,000 Fwaf bad queries. The HttpParams results stayed the same.

The signatures added after 1.3.0 were measured again on every set that can be rebuilt from
its source; see [After 1.3.0](#after-130). The numbers that the main README quotes
are those of [everything together](#everything-together-28-december-2026).

## Results

### Everything together, 28 December 2026

The state that the main README quotes: `main` at `d8a3df2` with the branches `fewer-false-alarms`, `find-more`, `faster-again`, `large-json` and `model-retrained`.
"1.4.0" is `7d88aa9`, "before" is `d8a3df2`, "model" is the same state with `--ml`. Value mode, threshold `MEDIUM`. Only the halves that may be read
were looked at while tuning. The unseen sets were scored once; then one new pattern was narrowed, because it fired on the Turkish JavaScript tutorial,
and everything was scored again. That cost 6 of the 4,837 XSS values and removed one false alarm; nothing else moved.

| Attacks | n | 1.4.0 | before | now | model, before | model, now |
|---|---:|---:|---:|---:|---:|---:|
| HttpParams SQLi | 10852 | 95.7% | 99.4% | 99.4% | 99.8% | 99.8% |
| HttpParams XSS | 532 | 74.6% | 79.5% | **80.5%** | 94.2% | 94.4% |
| HttpParams command injection | 89 | 66.3% | 67.4% | 68.5% | 67.4% | 68.5% |
| HttpParams traversal | 290 | 50.7% | 58.6% | 58.6% | 81.7% | 84.1% |
| Bundled corpus, holdout | 124 | 96.0% | 96.0% | 96.0% | 96.0% | 96.0% |
| Public lists, XSS, unseen half | 4837 | | 89.7% | 89.9% | 95.6% | 95.8% |
| Public lists, traversal and file inclusion, unseen half | 21136 | | 95.5% | **96.6%** | 98.3% | 98.7% |
| Public lists, SQL, unseen half | 955 | | 85.9% | 85.9% | 88.6% | 88.7% |
| Public lists, command injection, unseen half | 4369 | | 99.2% | 99.2% | 99.3% | 99.3% |
| CRS tests, SQL injection, unseen half | 440 | | 37.0% | 37.0% | 42.7% | 42.5% |
| CRS tests, command execution, unseen half | 403 | | 49.1% | 49.4% | 53.8% | 53.8% |
| CRS tests, XSS, unseen half | 115 | | 47.0% | 49.6% | 54.8% | 57.4% |
| Nuclei `lfi`, unseen half, request | 482 | | 91.3% | 92.3% | 91.3% | 92.3% |
| Nuclei `rce`, unseen half, request | 509 | | 68.4% | 69.4% | 69.2% | 70.1% |
| Nuclei `xss`, unseen half, request | 627 | | 95.1% | 95.4% | 95.4% | 95.5% |

The other sets named below did not change. Fewer false alarms first cost 3 of the 440 SQL tests of CRS, queries that are cut
off in the middle. They were looked at and are found again, so these three are no longer unseen; no ordinary text was added by that. The model was trained on the public
lists, and HttpParams shares their style, so its columns flatter it; CRS, Nuclei and the bundled holdout are the better guide.

The ordinary texts are new. The licences of the sources allow use, and none of their text is in this repository. An even first byte of a text's SHA-256 puts it into the
half that was read, an odd one into the unseen half shown here. What the model learned from the same sources (GitHub, the Spanish pages of Kubernetes,
customer questions, addresses, JSON and user agents) makes its columns look a little better than they are.

| Ordinary text, unseen half | n | before | now | model, before | model, now |
|---|---:|---:|---:|---:|---:|
| Documentation with code: GitHub, Kubernetes, PowerShell, Bootstrap, a web course | 22648 | 1.28% | **0.45%** | 1.28% | 0.45% |
| The web course in Turkish | 2985 | 2.14% | 0.07% | 2.14% | 0.07% |
| The web course in German | 2446 | 2.04% | 0.16% | 2.04% | 0.16% |
| Commit messages of six projects | 14866 | 0.17% | 0.17% | 0.17% | 0.17% |
| Searches, customer questions, chat | 30015 | 0% | 0% | 0% | 0% |
| Requests written to an assistant, some with code | 12072 | 0.07% | 0.03% | 0.07% | 0.03% |
| Pieces of program code | 10013 | 2.83% | **1.40%** | 3.34% | 1.77% |
| User agents | 9942 | 0.01% | 0.01% | 0.01% | 0.01% |
| Addresses of real sites | 15065 | 0% | 0% | 0% | 0% |
| JSON of a web service, whole and its strings | 1282 | 0.16% | 0.16% | 0.16% | 0.16% |
| Lines of real access logs, as requests | 30128 | 0% | 0% | 0% | 0% |
| **All** | 151462 | 725 | **280** | 776 | 317 |

HttpParams' 19,304 ordinary values still raise none, and the bundled holdout 1 of 103. Four texts used for narrowing, up to 5,000 paragraphs each, before → now:
Turkish JavaScript tutorial 72 → 66 with code and 4 → 2 without, You Don't Know JS 4 → 3, java-design-patterns 17 → 5, php/doc-tr 690 → 254 with
its programs. With the model the tutorial has 83 and 9. What is left is mostly whole pages with `<script>`, shell scripts and PHP programs: they are what an attack
looks like.

Values per second, processor time, best of 5 alternating rounds, 29 December 2026:

| Text | 1.4.0 | before | now | now to 1.4.0 |
|---|---:|---:|---:|---:|
| HttpParams, a sample | 23,500 | 14,500 | 25,100 | 1.07 |
| Bundled holdout | 18,500 | 15,800 | 29,000 | 1.57 |
| Searches | 48,000 | 35,000 | 76,300 | 1.59 |
| Addresses | 15,900 | 10,300 | 22,900 | 1.44 |
| User agents | 14,900 | 8,900 | 20,200 | 1.35 |
| Requests of an access log | 12,400 | 8,600 | 19,100 | 1.54 |
| Paragraphs of documentation | 5,900 | 3,600 | 5,500 | 0.94 |
| Pieces of program code | 5,900 | 3,300 | 5,800 | 0.99 |
| JSON bodies of 9 KB | 119 | 63 | 188 | 1.57 |
| JSON bodies of 170 KB | 7.2 | 3.3 | 10.5 | 1.45 |

JSON whose fields hold mostly long sentences is about as fast as in 1.4.0. `large-json` changed no finding in 523 real bodies and 2,406 with an attack put into them.

`faster-again` alone changed no finding: 420,000 values and requests of all sets here gave the same findings, compared field by field. With the model, values take
9% (HttpParams), 20% (searches) and 56 to 96% (paragraphs) longer.

### Logs of real servers, 29 December 2026

- **Public logs:** all of 250,000 lines of Apache and Nginx were read, 51,000 of them as text and as JSON. The JSON was not read before, for the name of a field.
  Among the 181,000 lines of three logs with ordinary visitors, no request raised an alarm for an attack at `MEDIUM`. What was reported: programs that name
  themselves, such as `python-requests`, and one burst. Nobody was taken for a password guesser.
- **Sample lines of 14 products** with the values they stand for: address, status and method were right in every line about a request, except where Envoy
  does not log the client. Not read: Squid with columns of one's own, one line with `unix:` as the client.
- **Attacks sent to servers** compiled for this: 5,535 requests from as many addresses, with quotes, spaces, control characters and imitated log fields in path,
  referrer and user agent, to Nginx (five log formats), HAProxy (two), lighttpd and Uvicorn. No address or status was wrong, and every
  attack that is found in the request was found in the log, unless the log leaves that header out.
- IIS, Envoy, Squid, Traefik, Caddy and the clouds were tested with sample lines only, not with a server.

### 1.2.0

1.1.0 before and after the change, value mode, threshold `MEDIUM`.

| Bundled corpus | n | recall | classified |
|---|---:|---:|---:|
| dev attacks | 183 | 45.9% → 98.4% | 43.2% → 97.8% |
| **holdout attacks** | 124 | 34.7% → **95.2%** | 33.9% → 95.2% |

| Benign | n | false positives | at `HIGH`+ | any severity |
|---|---:|---:|---:|---:|
| dev | 155 | 14.8% → 0% | 10.3% → 0% | 19.4% → 11.6% |
| **holdout** | 103 | 11.7% → **1.0%** | 8.7% → 1.0% | 23.3% → 20.4% |

Public lists, not written by us. "test" is the half (split by hash) that was not
looked at during tuning; "unseen" sets were not looked at in any part.

| Attack list | n | recall | classified |
|---|---:|---:|---:|
| SQLi, test | 941 | 57.4% → 83.5% | 56.8% → 82.0% |
| XSS, test | 4000 | 29.6% → 90.0% | 29.0% → 89.7% |
| Command injection, test | 4000 | 95.9% → 98.5% | 95.5% → 98.3% |
| Traversal and file inclusion, test | 4000 | 52.4% → 86.0% | 34.1% → 70.8% |
| SSTI, test | 60 | 96.7% → 90.0% | 95.0% → 88.3% |
| XXE, test | 52 | 34.6% → 59.6% | 0% → 50.0% |
| LDAP, test | 16 | 6.2% → 37.5% | 0% → 25.0% |
| NoSQL, test | 13 | 15.4% → 69.2% | 0% → 53.8% |
| HttpParams SQLi, unseen | 10852 | 43.5% → 93.6% | 43.5% → 93.6% |
| HttpParams XSS, unseen | 532 | 64.8% → 70.9% | 62.8% → 70.9% |
| HttpParams command injection, unseen | 89 | 27.0% → 70.8% | 22.5% → 67.4% |
| HttpParams traversal, unseen | 290 | 29.7% → 50.7% | 29.7% → 50.7% |
| Fwaf bad queries, unseen, mixed | 10000 | 55.9% → 56.3% | no class given |

| Benign list | n | false positives | at `HIGH`+ | any severity |
|---|---:|---:|---:|---:|
| HttpParams benign values, unseen | 19304 | 0% → 0% | 0% → 0% | 0% → 0% |
| Browser user agents, test | 10000 | 0.24% → 0% | 0.24% → 0% | 0.35% → 0.11% |
| MDN tutorials, text paragraphs, unseen | 5000 | 10.62% → 0.02% | 10.02% → 0.02% | 13.1% → 3.3% |
| MDN tutorials, with code, unseen | 5000 | 21.08% → 0.62% | 10.76% → 0.62% | 22.6% → 14.4% |
| Turkish JavaScript tutorial, text, unseen | 5000 | 20.66% → 0.08% | 20.60% → 0.08% | 22.5% → 4.2% |
| Turkish JavaScript tutorial, with code, unseen | 5000 | 20.30% → 1.36% | 19.00% → 1.36% | 22.0% → 6.8% |
| Fwaf "good" queries, test | 20000 | 0.11% → 0.18% | 0.11% → 0.16% | 0.14% → 1.7% |

The last row went up because that list contains scanner traffic (`union select`,
`|ping -n 1`, `|id|`, `/.svn/entries`). Read by hand, the flagged values all looked
like probes, so it is not a clean measure of false positives.

### Markup, XML, XPath, LDAP and headers, after 1.4.0

The public lists are PayloadsAllTheThings (`22a2a5f0`) and SecLists (`19ed1ea6`), both under the MIT licence: for XSS `XSS Injection/Intruders` except
`jsonp_endpoint.txt`, and `robot-friendly`, `Polyglots` and `URI-XSS.fuzzdb.txt` of `Fuzzing`; for XXE `XXE Injection/Intruders`, `XXE-Fuzzing.txt` and
`XML-FUZZ.txt`; for LDAP `LDAP_FUZZ.txt`, `LDAP_FUZZ_SMALL.txt` and `LDAP.Fuzzing.txt`; for headers `crlfinjection.txt`.
Each distinct line is one value, and an even first byte of its SHA-256 puts it into the half that was read, an odd one into
the unseen half. No value of either list is in this repository. The CRS and Nuclei halves are those of the sections about
them. The signatures were finished first, then every unseen set was scored once with 1.4.0 and once with the change.

| Set | n | found, 1.4.0 → after |
|---|---:|---:|
| HttpParams XSS | 532 | 74.6% → **79.3%** |
| Public lists, XSS, unseen half | 4837 | 88.9% → 89.6% |
| Public lists, XSS, half that was read | 4923 | 88.5% → 89.8% |
| Public lists, XXE, unseen half | 80 | 47.5% → 53.8% |
| Public lists, XXE, half that was read | 82 | 46.3% → 58.5% |
| Public lists, LDAP, unseen half | 19 | 21.1% → 21.1% |
| Public lists, headers, unseen half | 8 | 100% → 100% |
| CRS tests, XSS, unseen half | 115 | 40.0% → **46.1%** |
| CRS tests, protocols, path traversal, remote inclusion, unseen half | 88 | 36.4% → 38.6% |
| Nuclei `xss`, unseen half, log | 627 | 76.6% → 77.2% |
| Nuclei `xss`, unseen half, request | 627 | 94.4% → 95.1% |
| Nuclei `xxe`, unseen half, log | 23 | 8.7% → 8.7% |
| Nuclei `xxe`, unseen half, request | 23 | 82.6% → 82.6% |
| Nuclei `crlf`, unseen half | 6 | 66.7% → 66.7% |

False positives: still none in the 19,304 HttpParams values and 1 of 103 in the bundled holdout. In 5,000 paragraphs of the
Turkish JavaScript tutorial, two with a script tag in the code are new (64 → 66); You Don't Know JS (3), java-design-patterns
(22) and php/doc-tr (12) did not change. These four texts were also used to narrow the signatures. XPath had no
list to measure it on. The LDAP lists are mostly single characters.

Values per second fell by 0 to 23%, depending on the text (processor time, median of 15 alternating rounds).

### After 1.3.0

Before and after the signatures added since 1.3.0, same mode and threshold, both scored on
the same values. "Before" is commit `a4a6aa3`: 1.3.0 and the rule for a single `../`.

| Attack list | n | recall | classified |
|---|---:|---:|---:|
| Bundled corpus, dev | 183 | 98.4% → 98.9% | 97.8% → 98.4% |
| **Bundled corpus, holdout** | 124 | 95.2% → **96.0%** | 95.2% → 96.0% |
| HttpParams SQLi | 10852 | 93.6% → 95.7% | 93.6% → 95.7% |
| HttpParams XSS | 532 | 70.9% → 72.9% | 70.9% → 72.9% |
| HttpParams command injection | 89 | 64.0% → 66.3% | 60.7% → 64.0% |
| HttpParams traversal | 290 | 50.7% → 50.7% | 50.7% → 50.7% |
| Fwaf bad queries, mixed | 10000 | 56.1% → 61.2% | no class given |

| Benign list | n | false positives | at `HIGH`+ | any severity |
|---|---:|---:|---:|---:|
| Bundled corpus, holdout | 103 | 1.0% → 1.0% | 1.0% → 1.0% | 20.4% → 20.4% |
| HttpParams benign values | 19304 | 0% → 0% | 0% → 0% | 0% → 0% |
| Browser user agents | 10000 | 0.01% → 0.01% | 0.01% → 0.01% | 0.14% → 0.14% |
| MDN tutorials, text paragraphs | 5000 | 0.02% → 0.02% | 0.02% → 0.02% | 3.3% → 3.3% |
| MDN tutorials, with code | 5000 | 0.50% → 0.50% | 0.50% → 0.50% | 15.6% → 15.6% |
| Turkish JavaScript tutorial, text | 5000 | 0.08% → 0.08% | 0.08% → 0.08% | 4.2% → 4.2% |
| Turkish JavaScript tutorial, with code | 5000 | 1.36% → 1.38% | 1.36% → 1.36% | 7.1% → 7.1% |
| You Don't Know JS, with code | 5000 | 0.08% → 0.08% | 0.08% → 0.08% | 8.5% → 8.5% |
| Fwaf "good" queries | 20000 | 0.17% → 0.31% | 0.15% → 0.15% | 1.6% → 1.7% |

The "good" queries that are new are all requests for a database file, such as
`/sql/defaults.sql`. The "good" queries and the user agents were drawn from the whole list,
not from the "test" half as above, and the MDN rows use `files/en-us/learn_web_development`,
so compare these rows only with themselves. The public attack lists marked "test" were not
measured again: which files and which half went into them was not recorded.

### Templates and program code, after 1.4.0

The public lists are PayloadsAllTheThings (`22a2a5f0`) and SecLists (`19ed1ea6`), both under the MIT licence: `Server Side Template
Injection/Intruder/ssti.fuzz` and the files `template-engines-expression.txt` and `template-engines-special-vars.txt` in `Fuzzing`.
Each distinct line is one value, and an even first byte of its SHA-256 puts it into the half that was read, an odd one into
the unseen half. No value of either list is in this repository. The CRS and Nuclei halves are those of the sections about
them. The signatures were finished first, then every unseen set was scored once with 1.4.0 and once with the change.

| Set | n | found, 1.4.0 → after |
|---|---:|---:|
| Public lists, templates, unseen half | 101 | 53.5% → 56.4% |
| Public lists, templates, half that was read | 93 | 57.0% → 59.1% |
| CRS tests, Node.js, SSRF, templates, prototype pollution, unseen half | 130 | 46.9% → **56.2%** |
| CRS tests, PHP, unseen half | 170 | 42.4% → 43.5% |
| Nuclei `ssti`, unseen half, log | 17 | 29.4% → 29.4% |
| Nuclei `ssti`, unseen half, request | 17 | 35.3% → 41.2% |
| Nuclei `rce`, unseen half, log | 509 | 16.5% → 17.1% |
| Nuclei `rce`, unseen half, request | 509 | 63.3% → **65.4%** |

False positives: still none in the 19,304 HttpParams values and 1 of 103 in the bundled holdout. In 5,000 paragraphs of
java-design-patterns, one JSP page is new (22 → 23); the Turkish JavaScript tutorial (64), You Don't Know JS (3) and php/doc-tr
(12) did not change. These four texts were also used to narrow the signatures. The half that was read gained far more in
Nuclei's `ssti` (64.7% → 82.4% of 17 requests) and the CRS tests for PHP (43.3% → 49.7%) than the unseen half did, which shows
how much of such a gain is only knowing the examples. Many lines of the public lists are names of variables or comments.

Values per second fell by 8 to 26%, depending on the text (processor time, median of 15 alternating rounds).

### With the trained model

This is the first model. It was trained again since; its results are [above](#everything-together-28-december-2026).

`--ml` asks a small model about values without a signature hit of `MEDIUM` or above. How it was trained and how its
threshold was chosen is in [`ml/README.md`](../ml/README.md). Value mode, threshold `MEDIUM`, both columns on the same
values with the signatures of 1.4.0. The model and its threshold were frozen before these sets were scored, once. The
exception is the `dev` split: its benign values were looked at while the training data was put together.

| Set | n | signatures → with model |
|---|---:|---:|
| Bundled corpus, dev, attacks | 183 | 98.9% → 98.9% |
| **Bundled corpus, holdout, attacks** | 124 | 96.0% → 96.0% |
| HttpParams SQLi | 10852 | 95.7% → 98.2% |
| HttpParams XSS | 532 | 74.6% → 93.4% |
| HttpParams command injection | 89 | 66.3% → 67.4% |
| HttpParams traversal | 290 | 50.7% → 78.6% |
| Bundled corpus, dev, benign | 155 | 0% → 0% |
| Bundled corpus, holdout, benign | 103 | 1.0% → 1.0% |
| HttpParams benign values | 19304 | 0% → 0% |
| Turkish JavaScript tutorial, text | 5000 | 0.08% → 0.22% |
| Turkish JavaScript tutorial, with code | 5000 | 1.44% → 1.80% |
| You Don't Know JS, text | 3772 | 0% → 0% |
| You Don't Know JS, with code | 5000 | 0.08% → 0.08% |

The paragraphs were drawn anew, so compare these rows only with themselves. HttpParams was put together from public
tools and lists that the training lists also draw from. Near-duplicates were removed from the training data, but its
style is still familiar to the model; the bundled holdout, where nothing is gained, is the more independent of the two.

Values per second, processor time, median of 9 alternating rounds: HttpParams benign values 40,600 → 36,400, bundled
holdout benign 20,700 → 12,600 and attacks 21,200 → 21,000, Turkish tutorial text 8,000 → 4,300 and with code 6,400 → 3,600.

```bash
python -m benchmarks.evaluate --ml
```

### OWASP CRS regression tests

The [CRS](https://github.com/coreruleset/coreruleset) (`f6d2825`) has tests for each of its rules. They were run as
whole requests: a test counts if it expects its own rule to fire, and it is found if sentineld raises anything at
`MEDIUM` or above. A hash of rule and test number split them in two. Only misses of the first half were read while
the signatures were written. Neither the rules nor the tests were copied into this project.

| Tests of the rules for | n, unseen half | found, before → after |
|---|---:|---:|
| Java | 571 | 16.3% → 43.6% |
| SQL injection | 440 | 30.0% → 31.1% |
| Command execution | 403 | 45.2% → 47.6% |
| PHP | 170 | 20.6% → 42.4% |
| Node.js, SSRF, templates, prototype pollution | 130 | 33.1% → 46.2% |
| XSS | 115 | 39.1% → 40.0% |
| Protocols, path traversal, remote inclusion | 88 | 34.1% → 36.4% |
| **All, unseen half** | 1917 | 29.2% → **41.1%** |
| All, half that was read | 1930 | 29.8% → 44.8% |

These numbers are low on purpose. Many tests are the smallest text that a strict rule reacts to, such as `log(`, `!=`,
`java.io.File` or any external URL, which ordinary visitors send too. Many also differ from a test in the other half
by one word, so the unseen half flatters the result.

No new false positive appeared on the sets below or on the bundled corpus. HttpParams XSS rose from 72.9% to 74.6%; its other classes did
not change. Values per second on the bundled corpus fell by 9 to 15%.

| Benign text, 5,000 paragraphs each | false positives, before → after |
|---|---:|
| HttpParams benign values (19,304) | 0% → 0% |
| Turkish JavaScript tutorial, with code | 1.14% → 1.14% |
| You Don't Know JS, with code | 0.08% → 0.08% |
| iluwatar/java-design-patterns, with code (`4cabb20`) | 0.32% → 0.32% |
| php/doc-tr, without code (`027cb8e`) | 0.26% → 0.26% |

These paragraphs were drawn anew, so compare the rows only with themselves.

### Paths, files and remote inclusion after 1.4.0

Before (1.4.0, `7d88aa9`) and after, value mode, threshold `MEDIUM`. The first list is made of all `.txt` files in PayloadsAllTheThings
(`22a2a5f0`: `Directory Traversal/Intruder`, `File Inclusion/Intruders`) and SecLists (`19ed1ea6`: `Fuzzing/LFI`, without
`LFI-etc-files-of-all-linux-packages.txt`, nearly all of which was found before), one value per line, without duplicates. A value belongs to the half that was read if the
first byte of the SHA-256 of its text is below 128. Only that half was used for tuning. No value was copied into this project.

| Attack list | n | recall | classified |
|---|---:|---:|---:|
| Traversal and file inclusion, read half | 21288 | 78.2% → 95.6% | 67.4% → 87.4% |
| **Traversal and file inclusion, unseen half** | 21136 | 78.0% → **95.5%** | 67.6% → 87.7% |
| of these, `Windows-Paths.txt` | 2615 | 2.1% → 94.1% | |
| of these, `dotdotpwn.txt` | 10434 | 88.5% → 97.7% | |
| of these, all other files | 8087 | 88.9% → 93.2% | |
| HttpParams traversal, unseen | 290 | 50.7% → 58.6% | 50.7% → 58.6% |
| Bundled corpus, holdout | 124 | 96.0% → 96.0% | 96.0% → 96.0% |

The halves are full of near-duplicates, so the first rows flatter the result; HttpParams is the better guide. In Nuclei's requests (unseen
half, see below) templates tagged `lfi` rose from 76.3% to 79.5% in a log and from 88.6% to 91.3% with headers and body.

HttpParams' 19,304 benign values gave no false positive before or after. The two JavaScript books below, all paragraphs with code, gave the
same ones as before: 201 of 14,999 (Turkish tutorial) and 4 of 5,253 (You Don't Know JS). The unseen sets were scored once. After that one rule was removed, because it
flagged `docs/../README.md` in the bundled dev split; scoring again gave the same results on every unseen set.

### Requests of the Nuclei scanner

[nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) (`243ea17`) describes what a widely used
scanner sends. `benchmarks/nuclei.py` reads the requests out of the templates and passes them to the detector as text;
nothing is sent. A template is found if one of its requests raises anything at `MEDIUM` or above. "Log" is what an
access log holds; "request" adds headers and body. The hash of the template's ID splits them in two. Only misses of the
first half were read while the signatures were written, and the other half was scored once before and once after.
No template was copied into this project.

```bash
python -m benchmarks.nuclei path/to/nuclei-templates --split holdout      # needs PyYAML
```

| Templates tagged | n, unseen half | log, before → after | request, before → after |
|---|---:|---:|---:|
| `xss` | 627 | 72.9% → 76.6% | 90.1% → 94.4% |
| `rce` | 509 | 14.5% → 16.5% | 54.2% → 63.3% |
| `lfi` | 482 | 74.5% → 76.3% | 86.5% → 88.6% |
| `sqli` | 244 | 21.7% → 21.7% | 48.4% → 48.4% |
| `ssrf` | 116 | 3.4% → 44.8% | 6.0% → 79.3% |
| `redirect` | 91 | 0% → 83.5% | 0% → 93.4% |
| `xxe` | 23 | 8.7% → 8.7% | 82.6% → 82.6% |
| `ssti` | 17 | 29.4% → 29.4% | 35.3% → 35.3% |
| `crlf` | 6 | 66.7% → 66.7% | 66.7% → 66.7% |
| **All, unseen half** | 2115 | 45.3% → **53.1%** | 66.8% → **78.7%** |
| All, half that was read | 2099 | 47.0% → 53.9% | 68.6% → 78.8% |

Much of the gain for `ssrf` and `redirect` comes from the names of the callback services and from the way the templates
write another site's address. An attacker with a domain of their own, or `?next=https://…`, is not noticed: ordinary
sites use such links too. SQL injection did not improve. Templates without any of these tags mostly ask for a login page
or a version, and at most a few percent of those are found; such requests say nothing by themselves.
Values that a template computes were replaced by plain words, so some requests look tamer here than in reality.

On the benign sets of the table above, two paragraphs of the Turkish JavaScript tutorial are new, both with
`alert(document.cookie)` in the code (1.14% → 1.18%). The others and the bundled corpus did not change.

### Command forms after 1.4.0

Before (1.4.0, `7d88aa9`) and after, value mode, threshold `MEDIUM`. The list is `Command Injection/Intruder/*.txt` of PayloadsAllTheThings
(`22a2a5f0`) and `Fuzzing/command-injection-commix.txt` of SecLists (`19ed1ea6`), one value per line, without duplicates. A value belongs to the
half that was read if the first byte of the SHA-256 of its text is below 128. No value was copied into this project.

| Attack list | n | recall | classified |
|---|---:|---:|---:|
| Command injection, read half | 4389 | 98.8% → 99.2% | 98.5% → 99.1% |
| **Command injection, unseen half** | 4369 | 98.8% → **99.2%** | 98.7% → 99.1% |
| HttpParams command injection, unseen | 89 | 66.3% → 67.4% | 64.0% → 67.4% |
| Nuclei templates tagged `rce`, unseen half, log | 509 | 16.5% → 17.3% | |
| Nuclei templates tagged `rce`, unseen half, request | 509 | 63.3% → 65.6% | |

A small gain: the public lists were nearly exhausted, and HttpParams rose by a single value. Most of the new forms come from no list, so these
rows say little about them. HttpParams' 19,304 benign values gave no false positive before or after, and the Turkish JavaScript tutorial (201 of 14,999
paragraphs with code) and You Don't Know JS (4 of 5,253) gave the same ones as before.

Together with the work on paths and files, scored on the same values: HttpParams SQL injection 95.7%, XSS 74.8%, command injection 67.4%, traversal 58.6%;
all tagged Nuclei templates of the unseen half (2,115) 53.1% → 54.2% in a log and 78.7% → 80.2% as a request. Values per second fell by
roughly 15 to 25% on a busy machine.

### Speed

On the bundled holdout about 47,000 → 16,000 values per second on one
core of a shared two-core machine, so roughly three times slower. Timings on that
machine vary by tens of percent. 100 KB of a repeated hostile fragment took under
0.3 s for every fragment and combination tried.

Since then a signature runs only if the value contains some text that it cannot match
without. The findings are the same. Compared with the same signatures without that check
and with 1.3.0 (`a4a6aa3`), values per second on the bundled holdout rose 2.9 and 1.5 times, on the
HttpParams values 3.4 and 2.0 times, and on Turkish tutorial paragraphs 2.7 and 1.6 times
(processor time, median of 24 alternating rounds).

### SQL and NoSQL, after 1.4.0

The public lists are PayloadsAllTheThings (`22a2a5f0`) and SecLists (`19ed1ea6`), both under the MIT licence: every file under `SQL Injection/Intruder` and
`Fuzzing/Databases` except `NoSQL.txt` (its own row, with `NoSQL Injection/Intruder`) and `OracleDB-SID.txt` (names, no attacks).
Each distinct line is one value, and an even first byte of its SHA-256 puts it into the half that was read, an odd one into
the unseen half. No value of either list is in this repository. The CRS and Nuclei halves are those of the sections about
them. The signatures were finished first, then every unseen set was scored once with 1.4.0 and once with the change.

| Set | n | found, 1.4.0 → after |
|---|---:|---:|
| HttpParams SQLi | 10852 | 95.7% → **99.4%** |
| Public lists, SQL, unseen half | 955 | 79.0% → **85.9%** |
| Public lists, SQL, half that was read | 961 | 80.4% → 86.9% |
| Public lists, NoSQL, unseen half | 19 | 78.9% → 84.2% |
| CRS tests, SQL injection, unseen half | 440 | 31.1% → 35.9% |
| CRS tests, SQL injection, half that was read | 473 | 35.5% → 42.5% |
| Nuclei `sqli`, unseen half, log | 244 | 21.7% → 23.0% |
| Nuclei `sqli`, unseen half, request | 244 | 48.4% → 50.0% |
| Bundled corpus, holdout | 124 | 96.0% → 96.0% |

False positives did not change on any benign set: none in the 19,304 HttpParams values and 1 of 103 in the bundled holdout.
In 5,000 paragraphs each, drawn anew, there were 64 in the Turkish JavaScript tutorial, 3 in You Don't Know JS, 22 in
java-design-patterns and 12 in php/doc-tr, before and after. These four texts were also used to narrow the signatures.

HttpParams consists largely of the output of one tool, and part of the public lists comes from the same tool, so its row
is less independent than it was. Nuclei gains little: most of the templates that are still missed in the half
that was read send no SQL that this benchmark can see, only a login, a version check or values computed at run time, and
an access log does not hold request bodies.

Values per second fell by 12 to 21%, depending on the text (processor time, median of 15 alternating rounds).

### Password guessing that the status does not show

`python -m tests.login_traffic` writes access logs of made-up sites and counts how many lead to a finding. **This is synthetic:** the
rules and the traffic have the same author, so the numbers say that the rules do what they were made for, not how they do on your site.
9 kinds of sites (login page shown again, redirect back, JSON with and without sizes, 401, 422, ...), 4 sizes, 9 kinds of guessing and
9 of harmless traffic (offices, a school class, a mobile network, forgetful people, monitoring, token refresh, password reset, apps).
One log of each, with random numbers not used while tuning, read as a whole:

| Logs | Found at `MEDIUM` |
|---|---:|
| Guessing on sites with 8 or more logins a day | 200 of 216 |
| Guessing on sites where nobody else logs in | 29 of 72, 10 more at `LOW` |
| 80 addresses with one try each over 10 days | 9 of 36 |
| Harmless traffic | 0 of 316 at `MEDIUM`; 26 at `LOW`, all of them monitoring checks |

Both rows of guessing include what the status 401 gives away by itself (23 logs). That older rule also raised 5 false alarms on the harmless
logs, for offices and mobile networks where 20 people mistype within 6 hours. What was missed: a guesser who opens a page after
each try, and spread guessing, where right and wrong passwords get the same status and size; and spread guessing on small sites
whose other pages are not in the log. With `--follow`, less is found in the first days, until enough people have logged in to show what an answer means.

**On real servers,** 29 December 2026: a site with three kinds of logins (form shown again, JSON, redirect back) behind Nginx, HAProxy and lighttpd, whose
logs were read. Visitors and guessers were still programs of ours, for 6 minutes. All 36 addresses that guessed (from 5 tries a second to one in 14 s) were found,
and none of the 711 harmless ones was accused, nor would `block` have named one: people who mistype or give up, offices behind one address, monitoring.
Spread guessing, 30 addresses with 4 tries each, was reported for 4 of the 9 logins.

## Read these numbers with care

- The same author wrote the bundled corpus and the signatures. The holdout was not
  used for tuning, but it is not independent. Prefer the "unseen" rows.
- The public attack lists are noisy: single characters, comments, bare words such
  as `id`, plain file names, and values damaged by escaping. 100% is neither
  possible nor desirable, and many lines are near-duplicates.
- The tuning and test halves of a list come from the same source, so the test half
  overstates how well the engine handles something new.
- There is no real production traffic here. Measure your own before blocking.

## Known weaknesses

- **Raw markup and code.** `<script>…</script>` or `onclick="…"` in a tutorial looks
  the same as an attack and is flagged at `HIGH`. Exempt fields meant to hold code.
- **Embedded pages.** `<iframe src="https://…">`, `<embed>`, `<object data=…>`, `<form action=…>` and links to other
  sites are not flagged, and neither is a bare `alert(1)`: comments and tutorials contain them.
- **XXE in logs.** The document is in the body of the request, which an access log does not hold. It is found where
  the request itself is scanned. Compressed documents (`SAMLRequest`) are not unpacked.
- **Quoting an attack.** "What does ' OR 1=1 mean" is flagged. Marks of a quotation, such as a code fence, make no difference: anyone could put them around
  an attack.
- **Plain internal URLs.** `http://localhost/admin` and private addresses are only
  `LOW`, because development callbacks look identical.
- **Bare commands.** `id` or `ping -i 30 host` with no shell separator are missed, unless the parameter is called `cmd`, `command`,
  `exec`, `run` or similar. `cmd=ls` alone is missed too, because file managers send it. After a word instead of an address, `x&dir`, `x;who`
  and `x;echo abc` are missed, because lists and sentences look identical.
- **Shell code in documentation**, such as `mkfifo /tmp/a; sh a.sh`, is flagged like an attack.
- **SQL.** A whole statement as a value (`select * from users`) is not flagged, since people search for such
  text. `1'` is only `LOW`, since 12' is also a length, and a lone `'` is missed. So are slow queries that join different tables only two at a
  time, encodings that only one application undoes (`~27~20union`), and words split by characters that a filter removes (`un<>ion`).
- **Single `../`** outside a parameter, inside a path (`a/../b.php`, unless it leads to a settings file or a folder of the system), or before an image, style or script is missed, as are relative names without `..`
  (`config/database.yml` as a request) and full paths of files whose name says nothing, such as `/home/a/notes.txt`.
- **Full paths of the visitor's own files** are flagged if they look like settings or logs of a server, such as
  `C:\Program Files\App\app.ini`. Exempt fields of support tools that ask for them.
- **Remote file inclusion** is noticed by the name of the parameter. `?page=http://…/x.php`, `?url=…` and an address without a file name are
  missed, because sharing links and statistics look identical. `?file=https://…/x.php` is flagged even if it is meant as a download.
- Browser-specific historical XSS is not covered.
- **Templates.** A bare `{{ x }}`, also with a filter or a harmless function, is `LOW`, since templates and mail-merge
  text use it. Names such as `settings.DEBUG` without the brackets around them are missed.
- **Program code** is only noticed by calls and objects that say something. `alert(1)`, `print(x)`, `var_dump(4)` or a function
  without arguments as a whole value are missed.
- `LOW` findings still appear on ordinary text with code; filter at `MEDIUM` for alerts.

## Sources

Not included here; clone them and pass the files to `--external`. The ordinary texts of December 2026 come from github/docs `4810584f`, kubernetes/website `9a877df6`,
MicrosoftDocs/PowerShell-Docs `7fc681d1`, PolyAI-LDN/task-specific-datasets `57ec275d` (all CC BY 4.0), clinc/oos-eval `828f8093` (CC BY 3.0),
twbs/bootstrap `1ad03a13`, microsoft/Web-Dev-For-Beginners `7e700814`, microsoft/MIMICS `6450e814`, budzianowski/multiwoz `fe0c8e65`,
teknium1/GPTeacher `48107512`, octokit/webhooks `aa80c24a`, ada-url/url-dataset `ef706519` (all MIT), sahil280114/codealpaca `2f78ddc5`, ua-parser/uap-core `73e7340c`,
elastic/examples `6d86454e` (all Apache-2.0), and the commit messages of curl, Django, Rails, SQLAlchemy, Express and Bootstrap.

| Repository | Commit | Used for |
|---|---|---|
| swisskyrepo/PayloadsAllTheThings | `22a2a5f0` | attack lists (`Intruder` folders) |
| danielmiessler/SecLists | `66bc23da` | attack lists (`Fuzzing`), user agents |
| danielmiessler/SecLists | `19ed1ea6` | attack lists after 1.4.0 |
| Morzeux/HttpParamsDataset | `926670a7` | labelled parameter values |
| faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall | `9c92866c` | good and bad queries |
| mdn/content | `b7f09303` | tutorial paragraphs |
| javascript-tutorial/tr.javascript.info | `8e8241cb` | Turkish tutorial paragraphs |
| getify/You-Dont-Know-JS | `7a83c851` | benign tuning text (0.08% false positives after, 21.36% before; n=5000) |

Lists were de-duplicated, merged per class and randomly sampled down to the sizes
shown. Markdown was split at blank lines into paragraphs of more than 20 characters with line
breaks replaced by spaces; "text" rows drop paragraphs containing `<`, `>`, `{`, `}`,
`$(` or a code fence.
