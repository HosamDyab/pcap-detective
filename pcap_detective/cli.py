"""Command line."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .detectors import Finding, investigate
from .packets import NotACapture, Packet, read

BLOCKS = " ▁▂▃▄▅▆▇█"


def clean(text: str) -> str:
    """Names and passwords come from the network, so they must not control the terminal."""
    return "".join(c if c.isprintable() else "?" for c in text)


def clock(time: float) -> str:
    return datetime.fromtimestamp(time, timezone.utc).strftime("%H:%M:%S")


def activity(packets: list[Packet], width: int = 60) -> str:
    """Packets over time as one line of blocks."""
    first, last = min(p.time for p in packets), max(p.time for p in packets)
    bins = Counter(min(width - 1, int((p.time - first) / ((last - first) or 1) * width)) for p in packets)
    top = max(bins.values())
    return "".join(BLOCKS[-(-bins[i] * 8 // top)] for i in range(width))


def report(packets: list[Packet], findings: list[Finding]) -> str:
    first, last = min(p.time for p in packets), max(p.time for p in packets)
    hosts = {p.src for p in packets} | {p.dst for p in packets}
    lines = [
        f"{len(packets)} packets, {len(hosts)} addresses, {(last - first) / 60:.0f} minutes, {len(findings)} findings",
        "",
        f"{clock(first)}  {activity(packets)}  {clock(last)}",
        "",
    ]
    for f in findings:
        lines += [f"{f.severity.upper():<8}{f.title}  [{f.technique}]", f"        {clock(f.time)}  {clean(f.source)}"]
        lines += [f"        {clean(f.detail)}", ""]
    if not findings:
        lines.append("Nothing suspicious found. That is not a proof that nothing happened.")
    return "\n".join(lines).rstrip()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="pcap-detective", description="Says what looks like an attack in a pcap file.")
    p.add_argument("capture", type=Path)
    p.add_argument("--json", action="store_true")
    p.add_argument("--fail-on", choices=("high", "medium", "low"), help="exit with 2 when such a finding exists")
    args = p.parse_args(argv)
    try:
        packets = list(read(args.capture.read_bytes()))
    except (OSError, NotACapture) as error:
        print(f"Cannot read {args.capture}: {error}", file=sys.stderr)
        return 1
    if not packets:
        print("No packets that can be read.", file=sys.stderr)
        return 1
    findings = investigate(packets)
    print(json.dumps([asdict(f) for f in findings], indent=2) if args.json else report(packets, findings))
    levels = ("high", "medium", "low")
    if args.fail_on and any(levels.index(f.severity) <= levels.index(args.fail_on) for f in findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
