# Paradox NetScan

**Professional network discovery, assessment, and attack workspace.**

Paradox NetScan v5.1 keeps the polished Rich terminal workspace from v5 and restores the full attack surface from v4.

## Features

- **Professional terminal workspace** — responsive dashboard, live inventory summaries, clear operation flow
- **Local network discovery** — ARP, passive sniff, ARP storm
- **Asset inventory** — IP, MAC, vendor, hostname, latency, services, risk score
- **TCP service audit** — common or full 65535 port scan + banner fingerprint
- **Security assessment** — dangerous-port + banner CVE heuristics, risk score 0–100
- **Attacks** — ARP MITM + sniffer, DNS spoof, blackhole, TCP RST, SYN/UDP flood, DHCP starvation, ICMP redirect, deauth, evil twin, port-knock detector
- **Reports** — JSON, CSV, standalone HTML under `reports/`
- **Scope validation** — refuses discovery when interface/subnet cannot be validated or network is >1024 hosts

## Requirements

- Python 3.11+
- Linux / Kali / Parrot (full power) or Termux (partial)
- `rich`, `scapy`, `requests`
- Root for ARP, MITM, floods, deauth, monitor mode

```bash
sudo apt install -y python3-pip aircrack-ng hostapd dnsmasq
pip install rich scapy requests
git clone https://github.com/Paradoxdreamer/paradox-netscan.git
cd paradox-netscan
sudo python3 paradox_netscan.py
```

## Workspace

| Key | Operation |
|-----|-----------|
| 1 | ARP Discovery |
| 2 | Passive Discovery |
| 3 | ARP Storm |
| 4 | Inspect Host |
| 5 | Port Scan (common) |
| 6 | Port Scan (full) |
| 7 | Security Assessment |
| 8 | Network Info |
| A1 | ARP MITM + Sniffer |
| A2 | DNS Spoof |
| A3 | ARP Blackhole |
| A4 | Mass Blackhole |
| A5 | TCP RST Inject |
| A6 | SYN Flood |
| A7 | UDP Flood |
| A8 | DHCP Starvation |
| A9 | ICMP Redirect |
| A10 | Deauth (Wi-Fi) |
| A11 | Evil Twin AP |
| AK | Port Knock Detector |
| E | Export Report |
| R | Refresh Interface |
| Q | Quit |

## Layout

```text
paradox_netscan.py     CLI entry
paradox/
  core.py              models · discovery · adaptive scan · primitives
  attacks.py           MITM · spoof · floods · evil twin · …
  ui.py                v5.1 professional workspace (discovery + attacks + reports)
```

## Responsible use

Only run on networks and devices you own or have explicit written permission to test.
MITM, deauth, and floods are lab tools. On someone else's LAN they are not a vibe — they are a charge sheet.

## Version

- Application: **5.1.0**
- Core engine: 4.0.0 (compatible)
- Python: 3.11+
