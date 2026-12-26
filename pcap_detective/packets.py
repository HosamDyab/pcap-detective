"""Reads classic pcap files: Ethernet, ARP, IPv4, TCP, UDP and DNS questions. No dependencies."""

from __future__ import annotations

import struct
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import IPv4Address

FIN, SYN, RST, ACK = 1, 2, 4, 16
MAX_FRAME = 262_144


class NotACapture(ValueError):
    """The file is not a pcap file with Ethernet frames."""


@dataclass(frozen=True)
class Packet:
    time: float
    kind: str  # tcp, udp or arp
    src: str
    dst: str
    sport: int = 0
    dport: int = 0
    flags: int = 0
    seq: int = 0
    data: bytes = b""
    mac: str = ""
    size: int = 0


def read(raw: bytes) -> Iterator[Packet]:
    """Yield the packets that can be understood. Damaged ones are skipped, never guessed."""
    if raw[:4] == b"\x0a\x0d\x0d\x0a":
        raise NotACapture("this is pcapng; convert it with: editcap -F pcap in.pcapng out.pcap")
    orders = {b"\xd4\xc3\xb2\xa1": ("<", 1e6), b"\xa1\xb2\xc3\xd4": (">", 1e6)}
    orders |= {b"\x4d\x3c\xb2\xa1": ("<", 1e9), b"\xa1\xb2\x3c\x4d": (">", 1e9)}
    if raw[:4] not in orders or len(raw) < 24:
        raise NotACapture("not a pcap file")
    order, unit = orders[raw[:4]]
    if (link := struct.unpack(order + "I", raw[20:24])[0]) != 1:
        raise NotACapture(f"only Ethernet recordings are supported, this one has link type {link}")
    at = 24
    while at + 16 <= len(raw):
        seconds, part, size, _ = struct.unpack(order + "IIII", raw[at : at + 16])
        at += 16
        if size > MAX_FRAME or at + size > len(raw):
            return  # the recording was cut off
        packet = parse(raw[at : at + size], seconds + part / unit)
        at += size
        if packet:
            yield packet


def parse(frame: bytes, time: float) -> Packet | None:
    if len(frame) < 34:
        return None
    mac, kind, at = frame[6:12].hex(":"), struct.unpack(">H", frame[12:14])[0], 14
    if kind == 0x8100:  # VLAN tag
        kind, at = struct.unpack(">H", frame[16:18])[0], 18
    body = frame[at:]
    if kind == 0x0806 and len(body) >= 28:
        sender, target = IPv4Address(body[14:18]), IPv4Address(body[24:28])
        return Packet(time, "arp", str(sender), str(target), mac=body[8:14].hex(":"), size=len(frame))
    if kind != 0x0800 or len(body) < 20 or body[0] >> 4 != 4:
        return None
    head, total = (body[0] & 15) * 4, struct.unpack(">H", body[2:4])[0]
    if head < 20 or total < head or struct.unpack(">H", body[6:8])[0] & 0x1FFF:
        return None  # broken header, or a later fragment without ports
    src, dst, rest = str(IPv4Address(body[12:16])), str(IPv4Address(body[16:20])), body[head:total]
    if body[9] == 6 and len(rest) >= 20:
        sport, dport, seq = struct.unpack(">HHI", rest[:8])
        data = rest[(rest[12] >> 4) * 4 :]
        return Packet(time, "tcp", src, dst, sport, dport, rest[13] & 63, seq, data, mac, len(frame))
    if body[9] == 17 and len(rest) >= 8:
        sport, dport = struct.unpack(">HH", rest[:4])
        return Packet(time, "udp", src, dst, sport, dport, data=rest[8:], mac=mac, size=len(frame))
    return None


def dns_question(data: bytes) -> str | None:
    """The name that a DNS query asks for."""
    if len(data) < 17 or data[2] & 0x80:  # too short, or an answer
        return None
    at, labels = 12, []
    while at < len(data) and data[at]:
        size = data[at]
        if size > 63 or at + 1 + size > len(data):
            return None
        labels.append(data[at + 1 : at + 1 + size].decode("ascii", "replace"))
        at += 1 + size
    return ".".join(labels).lower() or None
