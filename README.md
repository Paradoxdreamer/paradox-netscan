# Paradox NetScan

**Professional network discovery and service assessment.**

Paradox NetScan v5 introduces a redesigned Rich terminal workspace, validated local-network scope, asset inventory, TCP service auditing, and portable reports.

## Features

- **Professional terminal workspace** — responsive dashboard, live inventory summaries, clear operation flow.
- **Local network discovery** — ARP discovery on the detected interface and subnet.
- **Asset inventory** — IP, MAC, vendor, hostname, latency, observed services, and assessment notes.
- **TCP service audit** — bounded common-port checks for a selected discovered host.
- **Reports** — JSON for integrations, CSV for spreadsheets, and standalone HTML for sharing.
- **Scope validation** — refuses discovery when the interface address/subnet cannot be validated and refuses broad networks over 1,024 addresses.

## Requirements

- Python 3.11+
- Linux recommended for ARP discovery
- `rich`
- `scapy` for ARP discovery

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

Run:

```bash
python paradox_netscan.py
```

For ARP discovery, run with the privileges required by your operating system and packet-capture configuration. TCP service checks generally do not require root.

## Workspace

| Key | Operation |
|---|---|
| 1 | Discover hosts on the detected local subnet |
| 2 | Inspect a discovered host |
| 3 | Audit common TCP ports on a selected host |
| 4 | Export JSON, CSV, or HTML |
| 5 | Refresh interface information |
| Q | Quit |

Reports are written to `reports/`.

## Project layout

```text
paradox_netscan.py     CLI entry point
paradox/
  core.py              network models, discovery, and TCP service scan
  ui.py                professional terminal workspace and report export
  attacks.py           legacy experimental packet-manipulation module
```

The v5 interface does not expose packet interception, traffic disruption, spoofing, flooding, or wireless deauthentication operations. Its workflows are limited to ordinary host discovery and service assessment.

## Responsible use

Only scan networks and devices you own or have explicit permission to assess. Discovery and port checks can generate network traffic and may be logged by network operators.

## Version

- Application: 5.0.0
- Legacy core engine: 4.0.0 (retained for compatibility during the UI migration)
- Python: 3.11+
