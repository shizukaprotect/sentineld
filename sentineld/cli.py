"""
Command-line interface for sentineld.

    sentineld logs ACCESS_LOG [--min-severity LOW] [--json] [--follow] [--trusted-proxy CIDR]
                   [--sigma RULES] [--score] [--ignore ENTRY] [--since WHEN] [--until WHEN]
                   [--follow --notify URL]
    sentineld block ACCESS_LOG [--format list|nftables|nginx|apache] [--allow CIDR]
    sentineld panel [--log ACCESS_LOG] [--port N]
    sentineld logs|block|panel ... --log-format FORMAT
    sentineld logs ACCESS_LOG --html REPORT [--lang en|tr]
    sentineld scan "GET" "/path?x=..." [--body STR] [--score] [--ignore ENTRY]
    sentineld response FILE
    sentineld host [--artifact GLOB ...] [--port N:DESC ...]
    sentineld sentry --ports 23,2323,3389 [--host 127.0.0.1]
    sentineld agents run [PATH] [--log ACCESS_LOG] [--patch FILE] [--apply]
    sentineld dev "TASK" [PATH] --allow-upload [--patch FILE]

Exit code is 0 when no finding at/above the threshold is produced, else 1 —
so it slots into CI / cron alerting. Errors exit with 2. `scan --score` exits with 1
when the request as a whole is suspicious, and with 0 otherwise.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import time
from typing import List, Optional

from .agents.cli import register as register_agents
from .agents.llm import LLMError
from .agents.patching import write_output
from .agents.reporting import printable
from .sigma import load_rules
from .scoring import DEFAULT_SENSITIVITY, DEFAULT_THRESHOLD, SENSITIVITIES, score_findings
from .signatures import Finding, Severity, scan_request
from .blocklist import FORMATS, Blocklist, render
from .log_analyzer import LogAnalyzer
from .log_files import LogFiles
from .correlation import Correlation, CorrelationWatch
from .exceptions import IgnoreList, read_entries
from .host_scan import scan_host
from .html_report import Report, is_report
from .report_text import LANGUAGES
from .live import LiveAnalyzer, follow
from .net_sentry import NetSentry
from .notify import DEFAULT_EVERY, SHAPES, Notifier, read_url
from .period import Period, read_when
from .responses import scan_response
from .panel import Panel, find_log


def _sev(name: str) -> Severity:
    try:
        return Severity[name.upper()]
    except KeyError:
        raise argparse.ArgumentTypeError(f"unknown severity {name!r}") from None


def _emit(findings: List, as_json: bool) -> None:
    if as_json:
        print(json.dumps([_to_dict(f) for f in findings], indent=2))
    else:
        if not findings:
            print("No findings.")
        for f in findings:
            print(printable(str(f)))


def _to_dict(f) -> dict:
    d = {k: getattr(f, k) for k in vars(f)}
    if "severity" in d:
        d["severity"] = d["severity"].name
    return d


def _stdin():
    if hasattr(sys.stdin, "reconfigure"):
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")      # logs hold whatever clients sent
    return sys.stdin


def _sigma_rules(paths) -> list:
    rules, skipped = load_rules(paths or [])
    for reason in skipped:
        print(printable(f"warning: rule skipped: {reason}"), file=sys.stderr)
    if paths and not rules:
        raise ValueError("--sigma: no usable rules for web server logs")
    return rules


def _score_settings(args):
    """(threshold, sensitivity); the threshold is None unless a score was asked for."""
    asked = args.score or args.score_threshold is not None or args.sensitivity is not None
    threshold = DEFAULT_THRESHOLD if args.score_threshold is None else args.score_threshold
    return threshold if asked else None, args.sensitivity or DEFAULT_SENSITIVITY


def _ignore_list(args, rules=()) -> IgnoreList:
    entries = list(args.ignore or [])
    for path in args.ignore_file or []:
        entries += read_entries(path)
    return IgnoreList(entries, sigma=[r.technique for r in rules if not isinstance(r, Correlation)],
                      sigma_aggregates=[r.technique for r in rules if isinstance(r, Correlation)])


def _tell_ignored(ignore: IgnoreList) -> None:
    for entry, hits in sorted(ignore.counts.items()):
        print(printable(f"note: {hits} hit(s) ignored by {entry!r}"), file=sys.stderr)


def _tell_uncounted(watch: CorrelationWatch) -> None:
    if watch.untimed:
        print(f"warning: {watch.untimed} matching request(s) have no time and were left out of correlation rules",
              file=sys.stderr)
    if watch.dropped:
        print(f"warning: correlation rules had too much to remember and gave up {watch.dropped} group(s) early",
              file=sys.stderr)


def _period(args) -> Optional[Period]:
    if args.since is None and args.until is None:
        return None
    if args.follow:
        raise ValueError("--since and --until look back, and --follow waits for what is to come")
    return Period(None if args.since is None else read_when(args.since),
                  None if args.until is None else read_when(args.until, end=True))


def _tell_period(period: Optional[Period], requests: int) -> None:
    if period is None:
        return
    print(f"note: {requests - period.outside} of {requests} request(s) are in the period you asked for", file=sys.stderr)
    if period.untimed:
        print(f"warning: {period.untimed} request(s) have no time and were left out", file=sys.stderr)


def _log_options(args) -> dict:
    threshold, sensitivity = _score_settings(args)
    rules = _sigma_rules(args.sigma)
    return {"score_threshold": threshold, "sensitivity": sensitivity,
            "rules": rules, "ignore": _ignore_list(args, rules), "ml": args.ml,
            "burst_window_seconds": args.burst_window, "burst_threshold": args.burst_threshold,
            "login_window_seconds": args.login_window, "login_failures": args.login_failures,
            "trusted_proxies": args.trusted_proxy or [], "period": _period(args),
            "log_format": args.log_format}


def _notifier(args):
    """What sends alerts to a webhook, or None if that was not asked for."""
    given = [args.notify_format, args.notify_every, args.notify_name, args.notify_addresses or None]
    if args.notify is None:
        if any(option is not None for option in given):
            raise ValueError("the --notify-... options need --notify")
        return None
    if not args.follow:
        raise ValueError("--notify needs --follow")
    url = read_url(args.notify)
    if url.startswith("https:") and args.notify.strip().startswith("https:"):
        print("note: other users of this machine can see the URL in the list of processes; --notify env:NAME or "
              "file:PATH hides it", file=sys.stderr)
    return Notifier(url, args.notify_format or "json", DEFAULT_EVERY if args.notify_every is None else args.notify_every,
                    args.notify_name or "", args.notify_addresses)


def _watch(args, live: LiveAnalyzer, notifier) -> bool:
    """Report each finding as soon as its line arrives; whether there was any."""
    alerted = False
    try:
        for line in _stdin() if args.access_log == "-" else follow(args.access_log):
            before = live.unparsed_lines
            for alert in live.feed(line):
                if Severity[alert["severity"]] < args.min_severity:
                    continue
                alerted = True
                text = "{time} {severity:<8} {ip} {category}/{technique}: {description}".format(**alert)
                print(json.dumps(alert) if args.json else printable(text), flush=True)
                if notifier:
                    notifier.add(alert)
            if live.unparsed_lines > before == 0:
                print("warning: a line in an unknown format was not analysed", file=sys.stderr, flush=True)
    except KeyboardInterrupt:
        pass
    return alerted


def _cmd_follow(args) -> int:
    if args.html is not None:
        raise ValueError("--html needs a log that ends, and --follow never does")
    options = _log_options(args)
    live = LiveAnalyzer(**options)
    with _notifier(args) or contextlib.nullcontext() as notifier:
        alerted = _watch(args, live, notifier)
    _tell_ignored(options["ignore"])
    _tell_uncounted(live.correlations)
    if live.unparsed_lines:
        print(f"warning: {live.unparsed_lines} line(s) in an unknown format were not analysed", file=sys.stderr)
        if not live.parsed_lines:
            return 2
    return 1 if alerted else 0


def _read_logs(args, target, analyzer: LogAnalyzer) -> int:
    """Feed the logs to *target*, which is the analyzer or a block list. How many files could not be read to their end."""
    if args.access_log == "-" and not args.more_logs:
        target.feed(_stdin()) if isinstance(target, Blocklist) else target.feed_lines(_stdin())
        return 0
    if "-" in (args.access_log, *args.more_logs):
        raise ValueError("- stands for one log from stdin, and cannot be read together with files")
    logs = LogFiles([args.access_log, *args.more_logs])
    target.feed_events(logs.events(analyzer.parser))
    for problem in logs.problems:
        print(printable(f"warning: {problem}"), file=sys.stderr)
    return len(logs.problems)


def _cmd_logs(args) -> int:
    if args.follow and args.more_logs:
        raise ValueError("--follow watches one log")
    if args.follow:
        return _cmd_follow(args)
    _notifier(args)             # an option that would do nothing is an error
    options = _log_options(args)
    report = _new_report(args)
    options["observer"] = report.see if report else None
    analyzer = LogAnalyzer(**options)
    partial = _read_logs(args, analyzer, analyzer)
    if analyzer.unparsed_lines:
        print(f"warning: {analyzer.unparsed_lines} line(s) in an unknown format were not analysed",
              file=sys.stderr)
    findings = [f for f in analyzer.summary() if f.severity >= args.min_severity]
    _emit(findings, args.json)
    _write_report(args, report, analyzer, findings, partial)
    _tell_ignored(options["ignore"])
    _tell_uncounted(analyzer.correlations)
    _tell_period(options["period"], analyzer.parsed_lines)
    if not args.json and findings:
        print("\nTop offenders (by attack hits):")
        for ip, hits in analyzer.top_offenders():
            print(printable(f"  {ip:<40} {hits}"))
    if analyzer.unparsed_lines and not analyzer.parsed_lines:
        return 2                # nothing was analysed, so this is not a clean log
    if partial:
        return 2
    return 1 if findings else 0


def _new_report(args) -> Optional[Report]:
    """The HTML report, if one was asked for. A mistake in the file's name must not cost a file, least of all the log."""
    if args.html is None:
        return None
    if os.path.isfile(args.html):
        with open(args.html, "rb") as old:
            start = old.read(300)
        if start and not is_report(start):
            raise ValueError(f"--html: {args.html} exists and is not a report, so it is left alone")
    return Report(max(args.min_severity, Severity.MEDIUM))


def _write_report(args, report: Optional[Report], analyzer: LogAnalyzer, findings: List[Finding], partial: int) -> None:
    if report is None or (analyzer.unparsed_lines or partial) and not analyzer.parsed_lines:
        return                  # a report about nothing would look like a clean one
    report.add_totals(findings)
    write_output(args.html, report.html(args.lang, analyzer.ignored, analyzer.unparsed_lines, partial=partial))
    print(printable(f"note: report written to {args.html}"), file=sys.stderr)


def _ports(text: str) -> List[int]:
    ports = [int(p) if p.strip().isdecimal() else 0 for p in text.split(",")]
    if not all(0 < p < 65536 for p in ports):
        raise argparse.ArgumentTypeError(f"not a list of ports: {text!r}")
    return ports


def _cmd_block(args) -> int:
    """Prints addresses to block. Changes nothing by itself."""
    allow = list(args.allow or [])
    session = os.environ.get("SSH_CONNECTION", "").split()
    if session:                                 # whoever runs this over SSH must not lock themselves out
        allow.append(session[0].split("%")[0])
    blocklist = Blocklist(args.strikes, args.share, args.within, args.longest, allow, args.trusted_proxy or [],
                          args.log_format)
    partial = _read_logs(args, blocklist, blocklist.analyzer)
    entries = blocklist.entries()
    for held in blocklist.held():
        print(f"note: {held.address} left out: {held.reason}", file=sys.stderr)
    if blocklist.unreadable:
        print(f"warning: {blocklist.unreadable} request(s) name no address and were left out", file=sys.stderr)
    if blocklist.analyzer.unparsed_lines:
        print(f"warning: {blocklist.analyzer.unparsed_lines} line(s) in an unknown format were not analysed", file=sys.stderr)
        if not blocklist.analyzer.parsed_lines:
            return 2
    if args.json:
        print(json.dumps([{**e._asdict(), "address": str(e.address)} for e in entries], indent=2))
    else:
        print(render(entries, args.format, args.ports), end="")
    if partial:
        return 2
    return 1 if entries else 0


def _cmd_panel(args) -> int:
    with Panel(args.log or find_log(), args.port, args.trusted_proxy or [], args.log_format) as panel:
        print(f"Open this link on this machine. Only you can see the page:\n\n  {panel.url}\n\nCtrl-C to stop.",
              flush=True)
        try:
            panel.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0


def _cmd_scan(args) -> int:
    headers = {}
    for h in args.header or []:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()
    ignore = _ignore_list(args)
    found = scan_request(args.method, args.path, headers, args.body, ignore, args.ml)
    _tell_ignored(ignore)
    findings = [f for f in found if f.severity >= args.min_severity]
    threshold, sensitivity = _score_settings(args)
    if threshold is None:
        _emit(findings, args.json)
        return 1 if findings else 0
    score = score_findings(found, threshold, sensitivity)       # whatever is listed, all of it counts
    if args.json:
        print(json.dumps({"score": score.points, "threshold": threshold, "sensitivity": sensitivity,
                          "suspicious": score.reached, "counted": score.counted,
                          "findings": [_to_dict(f) for f in findings]}, indent=2))
    else:
        _emit(findings, False)
        print(f"\nScore {score.points}, threshold {threshold}: {'suspicious' if score.reached else 'not suspicious'}")
    return 1 if score.reached else 0


def _cmd_response(args) -> int:
    if args.file == "-":
        body = sys.stdin.buffer.read()
    else:
        with open(args.file, "rb") as fh:
            body = fh.read()
    findings = [f for f in scan_response(body) if f.severity >= args.min_severity]
    _emit(findings, args.json)
    return 1 if findings else 0


def _cmd_host(args) -> int:
    extra_ports = {}
    for spec in args.port or []:
        num, _, desc = spec.partition(":")
        extra_ports[int(num)] = desc or "user-specified suspect port"
    iocs = [i for i in scan_host(extra_ports=extra_ports, extra_artifacts=args.artifact)
            if i.severity >= args.min_severity]
    _emit(iocs, args.json)
    return 1 if iocs else 0


def _cmd_sentry(args) -> int:
    ports = [int(p) for p in args.ports.split(",") if p.strip()]

    def on_hit(ev):
        print(json.dumps(ev) if args.json else
              f"[probe] {ev['time']} {ev['src_ip']}:{ev['src_port']} -> tcp/{ev['port']}",
              flush=True)

    sentry = NetSentry(ports=ports, on_event=on_hit, bind_host=args.host)
    bound = sentry.start()
    if not bound:
        print("No ports could be bound (in use or not permitted).", file=sys.stderr)
        return 2
    print(f"Sentry listening on {', '.join(map(str, bound))}. Ctrl-C to stop.", file=sys.stderr)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        sentry.stop()
        print(f"\n{sentry.total_events} probe(s) recorded.", file=sys.stderr)
    return 0


def _version() -> str:
    from . import __version__
    return __version__


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sentineld",
                                description="Passive defensive detection toolkit.")
    p.add_argument("--version", action="version", version=f"%(prog)s {_version()}")
    p.add_argument("--json", action="store_true", help="emit findings as JSON")
    p.add_argument("--min-severity", type=_sev, default=Severity.LOW,
                   help="INFO|LOW|MEDIUM|HIGH|CRITICAL (default LOW)")
    # The same options after the subcommand. SUPPRESS keeps a value given before it.
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="emit JSON")
    common.add_argument("--min-severity", type=_sev, default=argparse.SUPPRESS,
                        help="INFO|LOW|MEDIUM|HIGH|CRITICAL (default LOW)")
    scoring = argparse.ArgumentParser(add_help=False)
    scoring.add_argument("--score", action="store_true",
                         help="also judge each request as a whole, by what its findings add up to")
    scoring.add_argument("--score-threshold", type=int, metavar="N",
                         help=f"points that make a request suspicious (default {DEFAULT_THRESHOLD}; LOW 2, MEDIUM 4, "
                              "HIGH 8, CRITICAL 12); implies --score")
    scoring.add_argument("--sensitivity", type=int, choices=SENSITIVITIES,
                         help="signs that count: 1 MEDIUM and above, 2 also LOW signs of an attack, "
                              f"3 all (default {DEFAULT_SENSITIVITY}); implies --score")
    ignoring = argparse.ArgumentParser(add_help=False)
    ignoring.add_argument("--ignore", action="append", metavar="ENTRY",
                          help="a known harmless hit, e.g. \"sqli/quote_comment path=/search param=q\"; "
                               "path= and param= are optional (repeatable)")
    ignoring.add_argument("--ignore-file", action="append", metavar="FILE",
                          help="file with one such entry per line, # for comments (repeatable)")
    sub = p.add_subparsers(dest="command", required=True)

    pl = sub.add_parser("logs", parents=[common, scoring, ignoring], help="analyze a web access log (the usual formats are recognised by themselves)")
    pl.add_argument("access_log", help="path to access log, also rotated and compressed, or - for stdin")
    pl.add_argument("more_logs", nargs="*", metavar="more", help="further logs; they are read together, in order of time")
    pl.add_argument("--follow", action="store_true",
                    help="keep reading and report findings as they happen (with --json, one object per line)")
    pl.add_argument("--html", metavar="FILE", help="also write a report that people can read, as one HTML file")
    pl.add_argument("--lang", choices=LANGUAGES, default="en", help="language of that report (default en)")
    pl.add_argument("--burst-window", type=int, default=60)
    pl.add_argument("--burst-threshold", type=int, default=100)
    pl.add_argument("--login-window", type=int, default=21_600, metavar="SECONDS",
                    help="how long refused logins add up (default 21600, 6 hours)")
    pl.add_argument("--login-failures", type=int, default=20, metavar="N",
                    help="refused logins from one address, or refused addresses, to report (default 20)")
    pl.add_argument("--trusted-proxy", action="append", metavar="CIDR",
                    help="your proxy's address or range; take the client from X-Forwarded-For (repeatable)")
    pl.add_argument("--log-format", metavar="FORMAT",
                    help="for a log that is not recognised: the text of your Nginx log_format or Apache LogFormat, in single quotes")
    pl.add_argument("--since", metavar="WHEN",
                    help="leave out what is older: 90m, 24h, 7d, 2026-12-01 or 2026-12-01T14:30+03:00 (without an offset, "
                         "as the log writes its times)")
    pl.add_argument("--until", metavar="WHEN", help="leave out what is newer; a date includes that whole day")
    pl.add_argument("--sigma", action="append", metavar="RULES",
                    help="also apply Sigma rules for web servers, from a file or folder (repeatable)")
    pl.add_argument("--notify", metavar="URL",
                    help="with --follow, send a summary of the alerts to this webhook; env:NAME or file:PATH "
                         "reads the URL from there")
    pl.add_argument("--notify-format", choices=SHAPES, help="what the webhook accepts (default json)")
    pl.add_argument("--notify-every", type=float, metavar="SECONDS",
                    help=f"at most one message in this time (default {DEFAULT_EVERY:.0f})")
    pl.add_argument("--notify-name", metavar="NAME", help="send this name along, to tell servers apart")
    pl.add_argument("--notify-addresses", action="store_true", help="send up to 3 client addresses per kind of attack too")
    pl.set_defaults(func=_cmd_logs)

    pb = sub.add_parser("block", help="list addresses to block, worked out from an access log (applies nothing)")
    pb.add_argument("access_log", help="path to access log, also rotated and compressed, or - for stdin")
    pb.add_argument("more_logs", nargs="*", metavar="more", help="further logs; they are read together, in order of time")
    pb.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="emit JSON")
    pb.add_argument("--format", choices=FORMATS, default="list", help="what to print (default list)")
    pb.add_argument("--strikes", type=int, default=3, metavar="N", help="attacks that list an address (default 3)")
    pb.add_argument("--share", type=float, default=0.1, metavar="F",
                    help="least part of its requests that must be attacks, 0 to 1 (default 0.1)")
    pb.add_argument("--within", type=int, default=24, metavar="HOURS", help="look at the last hours of the log (default 24)")
    pb.add_argument("--longest", type=int, default=168, metavar="HOURS", help="longest suggested block (default 168, a week)")
    pb.add_argument("--ports", type=_ports, default=[80, 443], metavar="LIST", help="ports to close with nftables (default 80,443)")
    pb.add_argument("--allow", action="append", metavar="CIDR", help="never list this address or range (repeatable)")
    pb.add_argument("--trusted-proxy", action="append", metavar="CIDR", help="as for logs")
    pb.add_argument("--log-format", metavar="FORMAT", help="as for logs")
    pb.set_defaults(func=_cmd_block)

    pw = sub.add_parser("panel", help="see your own traffic on a page that only this machine can open")
    pw.add_argument("--log", metavar="ACCESS_LOG", help="path to access log (default: look in the usual places)")
    pw.add_argument("--port", type=int, default=8642, help="port on 127.0.0.1 (default 8642; 0 picks a free one)")
    pw.add_argument("--trusted-proxy", action="append", metavar="CIDR", help="as for logs")
    pw.add_argument("--log-format", metavar="FORMAT", help="as for logs")
    pw.set_defaults(func=_cmd_panel)

    ps = sub.add_parser("scan", parents=[common, scoring, ignoring], help="scan a single request")
    ps.add_argument("method")
    ps.add_argument("path")
    ps.add_argument("--body")
    ps.add_argument("--header", action="append", help='e.g. --header "User-Agent: curl/8"')
    ps.set_defaults(func=_cmd_scan)
    for command in (pl, ps):
        command.add_argument("--ml", action="store_true",
                             help="also ask a small trained model about values that no rule matched "
                                  "(reported as model/attack_like_value, MEDIUM)")

    pr = sub.add_parser("response", parents=[common],
                        help="look for what a saved response body gives away (nothing is requested)")
    pr.add_argument("file", help="file that holds the response, or - for stdin")
    pr.set_defaults(func=_cmd_response)

    ph = sub.add_parser("host", parents=[common], help="scan the local host for offensive-tool signals")
    ph.add_argument("--artifact", action="append", help="path/glob under $HOME to flag")
    ph.add_argument("--port", action="append", help="extra suspect port, N or N:desc")
    ph.set_defaults(func=_cmd_host)

    pn = sub.add_parser("sentry", parents=[common], help="run a passive decoy-port sentry")
    pn.add_argument("--ports", required=True, help="comma-separated ports, e.g. 23,2323,3389")
    pn.add_argument(
        "--host",
        default="127.0.0.1",
        help="interface to bind (default 127.0.0.1; use 0.0.0.0 for all interfaces)",
    )
    pn.set_defaults(func=_cmd_sentry)

    register_agents(sub, common)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):      # a cp1254 or ASCII terminal must not lose the report
            stream.reconfigure(errors="backslashreplace")
    try:
        return args.func(args)
    except BrokenPipeError:                     # "| head" has seen enough
        sys.stdout = open(os.devnull, "w")
        return 141
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, LLMError) as exc:
        print(printable(f"sentineld: error: {exc}"), file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
