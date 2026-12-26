import base64
import json
import random
import struct
from pathlib import Path

import pytest

from pcap_detective.cli import main
from pcap_detective.detectors import beacons, dns_tunnels, entropy, investigate, mask, scans
from pcap_detective.packets import SYN, NotACapture, Packet, dns_question, parse, read

SAMPLES = Path(__file__).parent.parent / "samples"
BAD = (SAMPLES / "bad-afternoon.pcap").read_bytes()


def syn(time, dst="b", port=80, src="a"):
    return Packet(time, "tcp", src, dst, 5000, port, SYN)


def question(name):
    labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
    return Packet(0, "udp", "a", "b", 5000, 53, data=bytes(2) + b"\1\0\0\1" + bytes(6) + labels + b"\0\0\1\0\1")


def test_finds_everything_in_the_bad_afternoon():
    found = [f.title for f in investigate(list(read(BAD)))]
    assert sorted(found) == [
        "ARP spoofing",
        "Calls home on a schedule",
        "Data hidden in DNS",
        "Password without encryption",
        "Password without encryption",
        "Port scan",
    ]


def test_quiet_office_is_quiet():
    assert investigate(list(read((SAMPLES / "quiet-office.pcap").read_bytes()))) == []


def test_scan_names_the_open_ports():
    scan = next(f for f in investigate(list(read(BAD))) if f.title == "Port scan")
    assert scan.source == "192.0.2.66" and "open: 21, 80" in scan.detail


def test_slow_scan_stays_below_the_window():
    assert scans([syn(n * 30, port=n) for n in range(30)]) == []
    assert len(scans([syn(n * 0.1, port=n) for n in range(30)])) == 1


def test_host_sweep():
    assert scans([syn(n, dst=f"h{n}", port=445) for n in range(12)])[0].technique == "T1018"


@pytest.mark.parametrize(("spread", "expected"), [(3, 1), (55, 0)])
def test_beacon_needs_a_rhythm(spread, expected):
    rng = random.Random(3)
    times = sorted(n * 60 + rng.uniform(-spread, spread) for n in range(20))
    assert len(beacons([syn(t) for t in times])) == expected


def test_dns_tunnel_ignores_ordinary_names():
    assert dns_tunnels([question(f"server{n}.example.com") for n in range(100)]) == []
    rng = random.Random(4)
    odd = [question(base64.b32encode(rng.randbytes(25)).decode() + ".example.com") for _ in range(30)]
    assert len(dns_tunnels(odd)) == 1


def test_passwords_are_masked():
    text = json.dumps([f.detail for f in investigate(list(read(BAD)))])
    assert "archivist" in text and "autumn-leaves" not in text and "letmein" not in text
    assert mask("a") == "a***"


def test_entropy():
    assert entropy("aaaa") == 0 and entropy("abcd") == 2


def test_dns_question():
    assert dns_question(question("www.example.com").data) == "www.example.com"
    assert dns_question(b"\0" * 12 + b"\x3fab") is None


def test_other_files_are_refused():
    for raw in (b"", b"hello world, this is no capture", b"\x0a\x0d\x0d\x0a" + bytes(40)):
        with pytest.raises(NotACapture):
            list(read(raw))


def test_damaged_recordings_do_not_crash():
    rng = random.Random(5)
    for _ in range(200):
        raw = bytearray(BAD[: rng.randrange(24, 6000)])
        for _ in range(20):
            raw[rng.randrange(24, len(raw)) if len(raw) > 24 else 0] ^= rng.randrange(1, 255)
        if raw[:4] == BAD[:4]:
            investigate(list(read(bytes(raw))))
    for size in range(80):
        parse(bytes(12) + struct.pack(">H", 0x0800) + b"\x45" + bytes(size), 0)


def test_cli(capsys):
    assert main([str(SAMPLES / "bad-afternoon.pcap"), "--fail-on", "high"]) == 2
    assert "T1071.004" in capsys.readouterr().out
    assert main([str(SAMPLES / "quiet-office.pcap"), "--fail-on", "low"]) == 0
    assert main(["missing.pcap"]) == 1
