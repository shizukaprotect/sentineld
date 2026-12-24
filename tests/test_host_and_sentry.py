import socket
import time
from pathlib import Path

from sentineld.host_scan import scan_host
from sentineld.net_sentry import NetSentry


def test_host_scan_flags_artifact(tmp_path):
    (tmp_path / ".suspect_workspace").mkdir()
    iocs = scan_host(extra_artifacts=[".suspect_workspace"], home=str(tmp_path))
    assert any(i.kind == "artifact" for i in iocs)


def test_host_scan_returns_list():
    # Should not raise even with no extras; result is a list.
    assert isinstance(scan_host(), list)


def test_net_sentry_records_connection():
    hits = []
    sentry = NetSentry(ports=[0], on_event=hits.append)  # port 0 won't bind meaningfully
    # Bind an explicit free port instead:
    sentry.stop()

    # pick a free high port
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    free_port = probe.getsockname()[1]
    probe.close()

    sentry = NetSentry(ports=[free_port], on_event=hits.append, bind_host="127.0.0.1")
    bound = sentry.start()
    assert free_port in bound
    try:
        c = socket.create_connection(("127.0.0.1", free_port), timeout=2)
        time.sleep(0.2)
        c.close()
        # give the server thread a moment
        for _ in range(20):
            if hits:
                break
            time.sleep(0.1)
    finally:
        sentry.stop()

    assert hits, "sentry should have recorded the inbound connection"
    assert hits[0]["port"] == free_port
    assert hits[0]["src_ip"] == "127.0.0.1"
    assert sentry.offenders().get("127.0.0.1", 0) >= 1
