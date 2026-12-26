"""One function per technique. Each looks at all packets and returns what it found."""

from __future__ import annotations

import base64
import binascii
import math
import re
import statistics
from collections import Counter, defaultdict
from collections.abc import Callable
from dataclasses import dataclass

from .packets import ACK, SYN, Packet, dns_question

RANK = {"high": 0, "medium": 1, "low": 2}


@dataclass(frozen=True)
class Finding:
    severity: str
    title: str
    technique: str
    time: float
    source: str
    detail: str


def entropy(text: str) -> float:
    """Bits per character. Words are near 3, random data is above 3.6."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def mask(secret: str) -> str:
    """A report travels further than a recording, so it never holds a full password."""
    return secret[:2] + "*" * max(3, len(secret) - 2)


def scans(packets: list[Packet], ports: int = 15, hosts: int = 10, window: float = 60) -> list[Finding]:
    tries: dict[str, list[Packet]] = defaultdict(list)
    answers = set()
    for p in packets:
        if p.kind == "tcp" and p.flags & SYN:
            if p.flags & ACK:
                answers.add((p.dst, p.src, p.sport))
            else:
                tries[p.src].append(p)
    out = []
    for src, sent in tries.items():
        by_host: dict[str, list[Packet]] = defaultdict(list)
        by_port: dict[int, list[Packet]] = defaultdict(list)
        for p in sent:
            by_host[p.dst].append(p)
            by_port[p.dport].append(p)
        for dst, group in by_host.items():
            if most_in_window(group, lambda p: p.dport, window) >= ports:
                found = sorted({p.dport for p in group if (src, dst, p.dport) in answers})
                text = f"{len({p.dport for p in group})} ports on {dst}, open: {', '.join(map(str, found)) or 'none'}"
                out.append(Finding("medium", "Port scan", "T1046", group[0].time, src, text))
        for port, group in by_port.items():
            if (n := most_in_window(group, lambda p: p.dst, window)) >= hosts:
                out.append(
                    Finding("medium", "Search for hosts", "T1018", group[0].time, src, f"{n} hosts on port {port}")
                )
    return out


def most_in_window(group: list[Packet], key: Callable[[Packet], object], window: float) -> int:
    """The highest number of different values inside one time window."""
    best, start, inside = 0, 0, Counter()
    for p in group:
        inside[key(p)] += 1
        while p.time - group[start].time > window:
            old = key(group[start])
            inside[old] -= 1
            if not inside[old]:
                del inside[old]
            start += 1
        best = max(best, len(inside))
    return best


def passwords(packets: list[Packet]) -> list[Finding]:
    out, users = [], {}
    for p in packets:
        if p.kind != "tcp" or not p.data:
            continue
        flow = (p.src, p.sport, p.dst, p.dport)
        if p.dport in (21, 110):
            name = "FTP" if p.dport == 21 else "POP3"
            for line in p.data.decode("latin-1").splitlines():
                word, _, value = line.partition(" ")
                if word.upper() == "USER":
                    users[flow] = value
                elif word.upper() == "PASS" and value:
                    text = f"{name} login on {p.dst}, user {users.get(flow, '?')}, password {mask(value)}"
                    out.append(Finding("high", "Password without encryption", "T1040", p.time, p.src, text))
        elif m := re.search(rb"^Authorization: Basic ([A-Za-z0-9+/=]+)", p.data, re.MULTILINE | re.IGNORECASE):
            try:
                user, _, secret = base64.b64decode(m[1]).decode("utf-8", "replace").partition(":")
            except binascii.Error:
                continue
            text = f"HTTP Basic on {p.dst}, user {user}, password {mask(secret)}"
            out.append(Finding("high", "Password without encryption", "T1040", p.time, p.src, text))
    return out


def dns_tunnels(packets: list[Packet], names: int = 20) -> list[Finding]:
    asked: dict[tuple[str, str], dict[str, float]] = defaultdict(dict)
    for p in packets:
        if p.kind == "udp" and p.dport == 53 and (name := dns_question(p.data)):
            labels = name.split(".")
            if len(labels) > 2:
                asked[p.src, ".".join(labels[-2:])].setdefault("".join(labels[:-2]), p.time)
    out = []
    for (src, domain), subs in asked.items():
        odd = [s for s in subs if len(s) >= 24 and entropy(s) > 3.4]
        if len(odd) >= names:
            text = f"{len(odd)} long random names under {domain}, about {sum(map(len, odd)) * 5 // 8} bytes carried out"
            out.append(Finding("high", "Data hidden in DNS", "T1071.004", min(subs.values()), src, text))
    return out


def beacons(packets: list[Packet], calls: int = 8, jitter: float = 0.15) -> list[Finding]:
    """Malware calls home on a schedule. People do not."""
    starts: dict[tuple[str, str, int], list[float]] = defaultdict(list)
    for p in packets:
        if p.kind == "tcp" and p.flags & (SYN | ACK) == SYN:
            starts[p.src, p.dst, p.dport].append(p.time)
    out = []
    for (src, dst, port), times in starts.items():
        gaps = [b - a for a, b in zip(times, times[1:], strict=False)]
        if len(times) < calls or (middle := statistics.median(gaps)) < 5:
            continue
        spread = statistics.median(abs(g - middle) for g in gaps) / middle
        if spread <= jitter:
            text = f"{len(times)} connections to {dst}:{port}, one every {middle:.0f} s, deviation {spread:.0%}"
            out.append(Finding("high", "Calls home on a schedule", "T1071", times[0], src, text))
    return out


def arp_spoofing(packets: list[Packet]) -> list[Finding]:
    owner: dict[str, str] = {}
    out = {}
    for p in packets:
        if p.kind != "arp" or p.src == "0.0.0.0":
            continue
        first = owner.setdefault(p.src, p.mac)
        if p.mac != first and (p.src, p.mac) not in out:
            text = f"{p.src} belonged to {first} and is now claimed by {p.mac}"
            out[p.src, p.mac] = Finding("high", "ARP spoofing", "T1557.002", p.time, p.mac, text)
    return list(out.values())


DETECTORS = (scans, passwords, dns_tunnels, beacons, arp_spoofing)


def investigate(packets: list[Packet]) -> list[Finding]:
    ordered = sorted(packets, key=lambda p: p.time)
    found = [f for detector in DETECTORS for f in detector(ordered)]
    return sorted(found, key=lambda f: (RANK[f.severity], f.time))
