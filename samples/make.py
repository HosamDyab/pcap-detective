"""Builds the two sample recordings. All addresses come from the documentation ranges."""

from __future__ import annotations

import base64
import random
import struct
from ipaddress import IPv4Address
from pathlib import Path

HERE = Path(__file__).parent
START = 1_790_330_400.0
SYN, ACK, PSH, RST = 2, 16, 8, 4
PC, LAPTOP, SERVER, GATEWAY = "192.0.2.15", "192.0.2.23", "192.0.2.80", "192.0.2.1"
MACS = {PC: "020000000015", LAPTOP: "020000000023", SERVER: "020000000080", GATEWAY: "020000000001"}


class Tape:
    def __init__(self, seed: int) -> None:
        self.rng, self.frames = random.Random(seed), []

    def add(self, time: float, src: str, dst: str, body: bytes, kind: int = 0x0800) -> None:
        there, here = (bytes.fromhex(MACS.get(a, MACS[GATEWAY])) for a in (dst, src))
        self.frames.append((time, there + here + struct.pack(">H", kind) + body))

    def ip(self, time: float, src: str, dst: str, protocol: int, body: bytes) -> None:
        head = struct.pack(">BBHHHBBH", 69, 0, 20 + len(body), self.rng.randrange(65536), 16384, 64, protocol, 0)
        self.add(time, src, dst, head + IPv4Address(src).packed + IPv4Address(dst).packed + body)

    def tcp(self, time: float, src: str, sport: int, dst: str, dport: int, flags: int, data: bytes = b"") -> None:
        head = struct.pack(">HHIIBBHHH", sport, dport, self.rng.getrandbits(32), 0, 80, flags, 64240, 0, 0)
        self.ip(time, src, dst, 6, head + data)

    def connect(self, time: float, src: str, dst: str, port: int, *lines: bytes) -> None:
        own = self.rng.randrange(49152, 65535)
        self.tcp(time, src, own, dst, port, SYN)
        self.tcp(time + 0.02, dst, port, src, own, SYN | ACK)
        self.tcp(time + 0.03, src, own, dst, port, ACK)
        for n, line in enumerate(lines):
            self.tcp(time + 0.1 + n / 5, src, own, dst, port, PSH | ACK, line)

    def ask(self, time: float, src: str, name: str) -> None:
        labels = b"".join(bytes([len(x)]) + x.encode() for x in name.split("."))
        body = struct.pack(">HHHHHH", self.rng.randrange(65536), 256, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"
        self.ip(
            time, src, GATEWAY, 17, struct.pack(">HHHH", self.rng.randrange(49152, 65535), 53, 8 + len(body), 0) + body
        )

    def arp(self, time: float, address: str, mac: str) -> None:
        body = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2) + bytes.fromhex(mac) + IPv4Address(address).packed
        self.add(time, PC, PC, body + bytes.fromhex(MACS[PC]) + IPv4Address(PC).packed, 0x0806)

    def office(self, minutes: int) -> None:
        """Ordinary traffic: people open websites at irregular times."""
        sites = [
            ("www.example.com", "198.51.100.10"),
            ("mail.example.org", "198.51.100.25"),
            ("docs.example.net", "198.51.100.40"),
        ]
        self.arp(START, GATEWAY, MACS[GATEWAY])
        for _ in range(minutes * 6):
            time, src = START + self.rng.uniform(1, minutes * 60), self.rng.choice((PC, LAPTOP))
            name, address = self.rng.choice(sites)
            self.ask(time, src, name)
            self.connect(time + 0.05, src, address, 443, self.rng.randbytes(self.rng.randrange(80, 400)))

    def save(self, name: str) -> None:
        out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
        for time, frame in sorted(self.frames, key=lambda f: f[0]):
            out.append(struct.pack("<IIII", int(time), int(time % 1 * 1e6), len(frame), len(frame)) + frame)
        (HERE / name).write_bytes(b"".join(out))


def main() -> None:
    quiet = Tape(1)
    quiet.office(20)
    quiet.save("quiet-office.pcap")

    bad = Tape(2)
    bad.office(40)
    attacker, home = "192.0.2.66", "203.0.113.45"
    ports = [21, 22, 23, 25, 53, 80, 110, 139, 143, 443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080, 8443]
    for n, port in enumerate(ports):
        bad.tcp(START + 240 + n * 0.05, attacker, 40000 + n, SERVER, port, SYN)
        flags = SYN | ACK if port in (21, 80) else RST | ACK
        bad.tcp(START + 240.01 + n * 0.05, SERVER, port, attacker, 40000 + n, flags)
    for n in range(3):
        bad.arp(START + 420 + n * 2, GATEWAY, "020000000066")
    bad.connect(START + 610, PC, SERVER, 21, b"USER archivist\r\n", b"PASS autumn-leaves\r\n")
    login = base64.b64encode(b"admin:letmein-2026")
    bad.connect(
        START + 700,
        LAPTOP,
        SERVER,
        80,
        b"GET /status HTTP/1.1\r\nHost: server\r\nAuthorization: Basic " + login + b"\r\n\r\n",
    )
    for n in range(24):
        bad.connect(START + 780 + n * 60 + bad.rng.uniform(-3, 3), PC, home, 8443, bad.rng.randbytes(48))
    for n in range(60):
        piece = base64.b32encode(bad.rng.randbytes(25)).decode().lower()
        bad.ask(START + 1500 + n * 1.5, PC, f"{piece}.updates.example.info")
    bad.save("bad-afternoon.pcap")


if __name__ == "__main__":
    main()
