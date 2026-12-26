![pcap-detective, by Hosam Dyab](docs/banner.webp)

# pcap-detective

[![CI](https://github.com/HosamDyab/pcap-detective/actions/workflows/ci.yml/badge.svg)](https://github.com/HosamDyab/pcap-detective/actions/workflows/ci.yml)

Reads a network recording and says what looks like an attack: who scanned, who sent a password in clear text, which computer calls home on a schedule. Each finding is mapped to MITRE ATT&CK. The parser is written from scratch, so there are no dependencies.

![pcap-detective running in a terminal](docs/screenshot.webp)

## Install and run

```bash
git clone https://github.com/HosamDyab/pcap-detective && cd pcap-detective
pip install .
pcap-detective samples/bad-afternoon.pcap
pcap-detective capture.pcap --json --fail-on high
```

The samples are synthetic and use documentation address ranges. `quiet-office.pcap` contains only ordinary traffic, and the tool has to stay silent on it.

## Detections

| Finding | ATT&CK | Trigger |
|---|---|---|
| Port scan | T1046 | 15 ports on one host within a minute. Names the ports that answered |
| Search for hosts | T1018 | The same port on 10 hosts within a minute |
| Password without encryption | T1040 | Logins over FTP, POP3 and HTTP Basic |
| Data hidden in DNS | T1071.004 | 20 long random names under one domain |
| Calls home on a schedule | T1071 | 8 connections with nearly equal gaps |
| ARP spoofing | T1557.002 | An address moves to another network card |

## How it works

```mermaid
flowchart LR
    F[pcap file] --> P[Parser<br/>Ethernet, ARP, IPv4, TCP, UDP, DNS]
    P --> T[Packets ordered by time]
    T --> A[Scans<br/>sliding window]
    T --> B[Passwords<br/>line by line]
    T --> C[DNS<br/>length and entropy]
    T --> D[Beacons<br/>median of the gaps]
    T --> E[ARP<br/>who owns the address]
    A & B & C & D & E --> R[Report by severity]
```

How the attack in the sample unfolds:

```mermaid
sequenceDiagram
    participant A as Attacker .66
    participant S as Server .80
    participant V as Computer .15
    participant X as 203.0.113.45
    A->>S: 20 ports in one second
    S-->>A: 21 and 80 are open
    A->>V: "I am the gateway" (ARP)
    V->>S: FTP login, readable for the attacker
    loop every minute
        V->>X: short connection to port 8443
    end
    V->>X: data, hidden in DNS names
```

Three design choices:

- **The rhythm counts, not the address.** A list of bad addresses is old tomorrow. Malware that calls every 60 seconds shows itself by the median of its gaps.
- **Passwords are masked in the report**, because a report travels further than the recording.
- **The input is hostile.** Broken lengths, cut files and control characters are part of the tests, which damage a recording in 200 different ways.

## Limits

Encrypted traffic stays closed, so only its timing and direction are used. Update programs and monitoring also call on a schedule, so a beacon is a reason to look, not a verdict. A slow scan stays below the window. The tool reads classic pcap with Ethernet and IPv4; for pcapng it prints the command that converts the file.

## Tests

![Test run of pcap-detective, shortened](docs/tests.webp)

## Development

```bash
pip install -e ".[dev]"
pytest && ruff check .
python samples/make.py          # builds the sample recordings again
```

MIT, see [LICENSE](LICENSE).
