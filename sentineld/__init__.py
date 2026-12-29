"""
sentineld — a passive defensive detection library.

sentineld is a blue-team toolkit for spotting the footprints that automated
web-attack tooling and autonomous offensive agents leave behind. It does NOT
attack anything and contains no exploit code. Every component is read-only or
passive:

  - signatures   : detect WAF-bypass / SQLi / XSS / command-injection payloads,
                   including the obfuscation tricks evasion engines produce
  - scoring      : add up the findings of one request to a single verdict
  - exceptions   : leave out hits that you know to be harmless, and count them
  - responses    : recognise what a response body gives away (stack traces, keys, ...)
  - log_analyzer : scan web-server access logs for scanner user-agents,
                   high-rate probing and malicious requests
  - notify       : send a summary of live alerts to a webhook, if you ask for it
  - host_scan    : surface local artifacts and runtime signals of offensive
                   tooling running on a host (for incident response)
  - net_sentry   : a passive TCP sentry that records inbound connection attempts
  - middleware   : watch the requests of a WSGI or ASGI app, without ever blocking one
  - agents       : a team of security and development agents that scan a project,
                   correlate findings and propose reviewed patches

Typical use:

    from sentineld import scan_request, LogAnalyzer, scan_host

    for finding in scan_request("GET", "/item?id=1%2f%2a%2150000union%2a%2fselect"):
        print(finding.severity, finding.technique)
"""

from .signatures import (
    Finding,
    Severity,
    scan_payload,
    scan_request,
)
from .scoring import Score, score_findings
from .log_analyzer import LogAnalyzer, LogEvent
from .responses import scan_response
from .exceptions import IgnoreList
from .host_scan import scan_host, HostIOC
from .net_sentry import NetSentry

__version__ = "1.5.0"

__all__ = [
    "Finding",
    "Severity",
    "scan_payload",
    "scan_request",
    "scan_response",
    "IgnoreList",
    "Score",
    "score_findings",
    "LogAnalyzer",
    "LogEvent",
    "scan_host",
    "HostIOC",
    "NetSentry",
    "__version__",
]
