"""The block list must name attackers, and nobody else."""
import json
import re
import shutil
import subprocess

import pytest

from sentineld.blocklist import FORMATS, Blocklist, network_of, render
from sentineld.cli import main

ATTACK = "/?id=1'+union+select+1,2--"
SCRIPT = "/?q=<script>alert(1)</script>"


def line(ip, path, minute=0, day=28, status=200, method="GET"):
    return f'{ip} - - [{day}/Dec/2026:{10 + minute // 60}:{minute % 60:02d}:00 +0000] "{method} {path} HTTP/1.1" {status} 5 "-" "Mozilla/5.0 (X11)"'


def judge(lines, **options):
    b = Blocklist(**options)
    b.feed(lines)
    return [str(e.address) for e in b.entries()], {str(h.address): h.reason for h in b.held()}


def test_repeated_attacks_list_an_address_and_one_does_not():
    listed, held = judge([line("8.8.4.4", ATTACK)] * 3 + [line("9.9.9.9", ATTACK)] * 2)
    assert (listed, held) == (["8.8.4.4/32"], {})


def test_an_address_shared_by_many_people_is_left_out():
    listed, held = judge([line("8.8.4.4", ATTACK)] * 3 + [line("8.8.4.4", "/a")] * 40)
    assert listed == [] and "3 of its 43 requests" in held["8.8.4.4/32"]
    assert judge([line("8.8.4.4", ATTACK)] * 3 + [line("8.8.4.4", "/a")] * 40, share=0.05)[0] == ["8.8.4.4/32"]


@pytest.mark.parametrize("ip", ["10.1.2.3", "192.168.1.5", "127.0.0.1", "::1", "fe80::1", "fd00::5", "100.64.0.9", "::ffff:10.0.0.1"])
def test_addresses_of_your_own_network_are_never_listed(ip):
    listed, held = judge([line(ip, ATTACK)] * 9)
    assert listed == [] and len(held) == 1


def test_a_forgotten_proxy_is_not_blocked():
    listed, held = judge([line("8.8.4.4", ATTACK)] * 30 + [line("8.8.4.4", "/a")] * 90)
    assert listed == [] and "--trusted-proxy" in held["8.8.4.4/32"]


def test_allowed_addresses_and_proxies():
    lines = [line("8.8.4.4", ATTACK)] * 5 + [line("2600:1:2:3::7", ATTACK)] * 5
    assert judge(lines, allow=["8.8.4.0/24", "2600:1:2:3::9"])[0] == []      # any address of the /64 spares it
    assert judge(lines, trusted_proxies=["8.8.4.4"])[0] == ["2600:1:2:3::/64"]


def test_the_client_behind_a_proxy_is_listed_not_the_proxy():
    lines = [line("8.8.4.4", ATTACK) + ' "1.2.3.4, 9.9.9.9"'] * 3
    assert judge(lines, trusted_proxies=["8.8.4.4"])[0] == ["9.9.9.9/32"]    # 1.2.3.4 can be made up by the client


def test_ipv6_counts_per_customer_and_mapped_addresses_as_ipv4():
    assert judge([line(f"2600:1:2:3::{i}", ATTACK) for i in range(3)])[0] == ["2600:1:2:3::/64"]
    assert str(network_of("::ffff:8.8.4.4")) == "8.8.4.4/32"
    assert network_of("host.example") is None


def test_old_attacks_are_forgotten_and_duration_grows():
    old = [line("8.8.4.4", ATTACK, day=26)] * 9
    assert judge(old + [line("9.9.9.9", "/a")])[0] == []
    assert judge(old + [line("9.9.9.9", "/a")], within=72)[0] == ["8.8.4.4/32"]
    hours = {}
    for n in (3, 4, 6, 40):
        b = Blocklist()
        b.feed([line("8.8.4.4", ATTACK)] * n)
        hours[n] = b.entries()[0].hours
    assert hours == {3: 1, 4: 2, 6: 8, 40: 168}


def test_password_guessing_lists_an_address():
    lines = [line("8.8.4.4", "/login", minute=i, status=401, method="POST") for i in range(25)]
    b = Blocklist()
    b.feed(lines)
    assert [e.kinds for e in b.entries()] == [["password guessing"]]


def test_nothing_a_client_wrote_reaches_the_output():
    evil = "/?id=1'+union+select+1--\\x22;}%0aflush+ruleset;#"
    b = Blocklist()
    b.feed([line("8.8.4.4", evil)] * 3 + [line("8.8.4.4;drop", evil)] * 3)
    for form in FORMATS:
        text = render(b.entries(), form)
        assert "flush" not in text and "drop;" not in text and "8.8.4.4;drop" not in text
        assert all(re.fullmatch(r"[\w .:/,;#(){}\[\]<>@=\"-]*", row) for row in text.splitlines()), form


def test_command_line(tmp_path, capsys, monkeypatch):
    log = tmp_path / "a.log"
    log.write_text("\n".join([line("8.8.4.4", ATTACK)] * 3 + [line("9.9.9.9", SCRIPT)] * 4), encoding="utf-8")
    assert main(["block", str(log)]) == 1
    assert capsys.readouterr().out.splitlines()[1:] == ["9.9.9.9  # 4 of 4 requests: xss", "8.8.4.4  # 3 of 3 requests: sqli"]
    monkeypatch.setenv("SSH_CONNECTION", "9.9.9.9 50000 1.1.1.1 22")        # never the one who is logged in
    assert main(["block", str(log), "--json"]) == 1
    out = capsys.readouterr()
    assert [e["address"] for e in json.loads(out.out)] == ["8.8.4.4/32"] and "9.9.9.9/32 left out: allowed" in out.err
    assert main(["block", str(log), "--strikes", "9"]) == 0
    assert main(["block", str(log), "--strikes", "0"]) == 2
    log.write_text("no log\n")
    assert main(["block", str(log)]) == 2
    with pytest.raises(SystemExit):
        main(["block", str(log), "--ports", "80;drop"])


@pytest.mark.skipif(not shutil.which("nft"), reason="nft is not installed")
def test_nft_accepts_the_list(tmp_path):
    b = Blocklist()
    b.feed([line("8.8.4.4", ATTACK)] * 3 + [line("2600:1:2:3::7", SCRIPT)] * 3)
    for i, entries in enumerate((b.entries(), [])):
        file = tmp_path / f"{i}.nft"
        file.write_text(render(entries, "nftables"))
        ran = subprocess.run(["nft", "-c", "-f", str(file)], capture_output=True, text=True)
        if "Operation not permitted" in ran.stderr:
            pytest.skip("nft needs more rights here")
        assert ran.returncode == 0, ran.stderr
