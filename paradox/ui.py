#!/usr/bin/env python3
"""Professional interactive terminal interface for Paradox NetScan v5.1

Full workspace: discovery · assessment · attacks · reports
Paradox Tech 2026
"""

from __future__ import annotations

import csv
import html
import ipaddress
import json
import os
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, FloatPrompt, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from .core import (
    VERSION as CORE_VERSION,
    Host,
    NetworkInfo,
    COMMON_PORTS,
    PORT_SERVICE,
    SEV_COLOR,
    SEV_ORDER,
    arp_scan,
    collect_network_info,
    get_default_iface,
    print_hosts,
    print_network_info,
    require_root,
    scan_ports,
    select_host,
    safe_int,
    confirm,
    arp_poison,
    arp_blackhole,
    mass_arp_blackhole,
    deauth_flood,
    setup_monitor_mode,
)
from .attacks import (
    arp_mitm_sniff,
    dns_spoof,
    tcp_rst_inject,
    syn_flood,
    udp_flood,
    icmp_redirect,
    evil_twin,
    arp_storm,
    port_knock_listen,
    passive_discover,
    dhcp_starvation,
)

APP_VERSION = "5.1.0"
console = Console()
REPORT_DIR = Path("reports")


# ─── assessment tables (from v4) ─────────────────────────────────────────────

DANGEROUS_PORTS = {
    21:    ("FTP cleartext",                    "MEDIUM",   "Switch to SFTP/FTPS",                ""),
    23:    ("Telnet — no encryption",           "HIGH",     "Replace with SSH",                   "CVE-2023-23638"),
    25:    ("SMTP open relay risk",             "MEDIUM",   "Restrict relay, enable auth",        ""),
    53:    ("DNS open resolver",                "MEDIUM",   "Restrict to LAN or disable",         "CVE-2023-50387"),
    110:   ("POP3 cleartext",                   "MEDIUM",   "Use POP3S / port 995",               ""),
    143:   ("IMAP cleartext",                   "MEDIUM",   "Use IMAPS / port 993",               ""),
    445:   ("SMB exposed",                      "HIGH",     "Firewall, patch immediately",        "CVE-2017-0144"),
    1433:  ("MSSQL exposed",                    "HIGH",     "Bind localhost or firewall",         "CVE-2020-0618"),
    1521:  ("Oracle DB exposed",                "HIGH",     "Firewall + strong auth",             ""),
    2375:  ("Docker API — unauthenticated",     "CRITICAL", "Add TLS + socket auth NOW",          "CVE-2019-5736"),
    2376:  ("Docker TLS — verify cert chain",   "MEDIUM",   "Verify mutual TLS config",           ""),
    2379:  ("etcd — cluster data exposed",      "CRITICAL", "Firewall from public, add auth",     "CVE-2020-15106"),
    3306:  ("MySQL/MariaDB exposed",            "HIGH",     "Bind to 127.0.0.1",                  "CVE-2021-27928"),
    3389:  ("RDP exposed",                      "HIGH",     "VPN-gate, disable NLA off",          "CVE-2019-0708"),
    5432:  ("PostgreSQL exposed",               "HIGH",     "Bind localhost + pg_hba.conf",       ""),
    5601:  ("Kibana exposed",                   "HIGH",     "Add auth, firewall from internet",   "CVE-2019-7609"),
    5900:  ("VNC exposed",                      "MEDIUM",   "Tunnel over SSH, strong password",   "CVE-2022-27596"),
    6379:  ("Redis — likely unauthenticated",   "CRITICAL", "requirepass in redis.conf",          "CVE-2022-0543"),
    6443:  ("Kubernetes API server",            "HIGH",     "mTLS + RBAC, never expose public",  ""),
    7001:  ("WebLogic exposed",                 "CRITICAL", "Patch immediately",                  "CVE-2023-21839"),
    8080:  ("HTTP proxy / dev server",          "LOW",      "Verify intent, auth if public",      ""),
    8888:  ("Jupyter notebook",                 "CRITICAL", "Add password, bind localhost",        "CVE-2022-24758"),
    9000:  ("PHP-FPM / Portainer",              "HIGH",     "Firewall from internet",             ""),
    9090:  ("Prometheus metrics exposed",       "MEDIUM",   "Add auth or firewall",               ""),
    9200:  ("Elasticsearch unauthenticated",    "HIGH",     "Enable X-Pack security",             "CVE-2021-22132"),
    10250: ("kubelet API exposed",              "CRITICAL", "Firewall, check anonymous auth",     "CVE-2022-3294"),
    11211: ("Memcached open",                   "MEDIUM",   "Bind to localhost",                  "CVE-2018-1000115"),
    27017: ("MongoDB open",                     "HIGH",     "auth=true + bind_ip localhost",      "CVE-2021-32030"),
}

BANNER_SIGS = {
    6379:  [("redis_server",       "CRITICAL", "Redis: no auth required")],
    9200:  [('"cluster_name"',     "HIGH",     "Elasticsearch: responds unauthed")],
    8888:  [("jupyter",            "CRITICAL", "Jupyter: notebook accessible")],
    21:    [("vsftpd 2.3.4",       "CRITICAL", "FTP: vsftpd backdoor (CVE-2011-2523)", "CVE-2011-2523"),
            ("ProFTPD 1.3.3",      "HIGH",     "FTP: ProFTPD SQLi risk")],
    22:    [("OpenSSH_7.2",        "MEDIUM",   "SSH: outdated version"),
            ("OpenSSH_6.",         "HIGH",     "SSH: very old — many known CVEs")],
    80:    [("Apache/2.2",         "MEDIUM",   "HTTP: EOL Apache 2.2"),
            ("Apache/2.4.49",      "CRITICAL", "HTTP: Path traversal CVE-2021-41773", "CVE-2021-41773"),
            ("IIS/6.0",            "CRITICAL", "HTTP: EOL IIS 6.0 — CVE-2017-7269",  "CVE-2017-7269"),
            ("PHP/5.",             "HIGH",     "HTTP: EOL PHP 5.x in use"),
            ("PHP/7.0",            "HIGH",     "HTTP: EOL PHP 7.0 in use")],
    3389:  [("MS-RDP",             "MEDIUM",   "RDP: check BlueKeep patching")],
    5432:  [("PostgreSQL 9.",      "HIGH",     "PG: EOL version in use")],
    7001:  [("weblogic",           "CRITICAL", "WebLogic: check for recent CVEs")],
}


def run_assessment(host: Host) -> None:
    host.findings = []
    host.risk_score = 0
    for port, entry in DANGEROUS_PORTS.items():
        desc, sev, rem, cve = entry
        if port in host.open_ports:
            host.add_finding(desc, sev, rem, cve)
    for port, sigs in BANNER_SIGS.items():
        banner = (host.open_ports.get(port) or "").lower()
        if not banner:
            continue
        for sig in sigs:
            marker = sig[0].lower()
            sev = sig[1]
            msg = sig[2]
            cve = sig[3] if len(sig) > 3 else ""
            if marker in banner:
                host.add_finding(msg, sev, "Patch or upgrade this service", cve)
    if 23 in host.open_ports:
        b = (host.open_ports[23] or "").lower()
        if any(tok in b for tok in ("login", "password", "user")):
            host.add_finding(
                "Telnet login prompt visible in banner", "CRITICAL",
                "Disable Telnet, use SSH", "CVE-2023-23638",
            )
    if 21 in host.open_ports:
        try:
            s = socket.socket()
            s.settimeout(2)
            s.connect((host.ip, 21))
            s.recv(1024)
            s.sendall(b"USER anonymous\r\n")
            r = s.recv(1024).decode("utf-8", errors="ignore")
            if "331" in r or "230" in r:
                s.sendall(b"PASS anon@\r\n")
                r2 = s.recv(1024).decode("utf-8", errors="ignore")
                if "230" in r2:
                    host.add_finding(
                        "FTP anonymous login accepted", "CRITICAL",
                        "Disable anonymous FTP", "",
                    )
            s.close()
        except Exception:
            pass


def _host_record(host: Host) -> dict[str, Any]:
    return {
        "ip": host.ip,
        "mac": host.mac,
        "vendor": host.vendor,
        "hostname": host.hostname,
        "os_guess": host.os_guess,
        "ttl": host.ttl,
        "rtt_ms": host.rtt_ms,
        "open_ports": [
            {
                "port": port,
                "service": PORT_SERVICE.get(port, "unknown"),
                "banner": banner,
                "fingerprint": host.services.get(port, {}),
            }
            for port, banner in sorted(host.open_ports.items())
        ],
        "findings": host.findings,
        "risk_score": host.risk_score,
        "risk_label": host.risk_label,
        "alive": host.alive,
        "first_seen": datetime.fromtimestamp(
            host.first_seen, tz=timezone.utc
        ).isoformat(),
    }


def _network_is_usable(net: NetworkInfo) -> tuple[bool, str]:
    try:
        interface = ipaddress.ip_interface(net.subnet_cidr)
        address = ipaddress.ip_address(net.our_ip)
    except ValueError:
        return False, "A valid interface IPv4 address and subnet could not be detected."
    if address.is_loopback or address not in interface.network:
        return False, "Detected subnet does not contain the interface address."
    if interface.network.num_addresses > 1024:
        return False, (
            f"Detected network has {interface.network.num_addresses:,} addresses. "
            "Narrow the subnet before scanning."
        )
    return True, ""


class NetScanApp:
    def __init__(self) -> None:
        self.iface = get_default_iface()
        self.network = collect_network_info(self.iface)
        self.hosts: list[Host] = []
        self.last_scan: str | None = None

    def _refresh_network(self) -> None:
        self.iface = get_default_iface()
        self.network = collect_network_info(self.iface)

    def _header(self) -> Panel:
        net = self.network
        status = Text()
        status.append("● ", style="green")
        status.append("READY", style="bold green")
        status.append("   ")
        status.append(net.iface or "no interface", style="cyan")
        status.append("   ")
        status.append(net.our_ip or "no IPv4", style="white")
        status.append("   ")
        status.append(net.subnet_cidr or "subnet unavailable", style="dim")
        if self.hosts:
            status.append(f"   hosts {len(self.hosts)}", style="bold yellow")
        return Panel(
            Align.center(
                Text.assemble(
                    ("PARADOX ", "bold bright_white"),
                    ("NETSCAN", "bold red"),
                    ("  /  RECON + ATTACK", "dim"),
                    ("\nProfessional Edition  •  v" + APP_VERSION, "cyan"),
                    ("\n" + str(status), "white"),
                )
            ),
            border_style="bright_red",
            box=box.DOUBLE,
            padding=(1, 2),
        )

    def _summary(self) -> Columns:
        values = [
            ("DISCOVERED HOSTS", str(len(self.hosts)), "cyan"),
            ("OPEN SERVICES", str(sum(len(h.open_ports) for h in self.hosts)), "green"),
            ("FINDINGS", str(sum(len(h.findings) for h in self.hosts)), "yellow"),
            ("ATTACK MODULES", "12", "red"),
        ]
        panels = [
            Panel(
                Align.center(Text(value, style=f"bold {color}")),
                title=f"[dim]{label}[/dim]",
                border_style=color,
                padding=(0, 2),
            )
            for label, value, color in values
        ]
        return Columns(panels, equal=True, expand=True)

    def _menu(self) -> Table:
        table = Table(box=box.SIMPLE_HEAVY, expand=True, show_header=False)
        table.add_column("Key", style="bold bright_cyan", width=6)
        table.add_column("Workspace", style="bold white", width=26)
        table.add_column("Description", style="dim")

        sections = [
            ("── DISCOVERY ──", [
                ("1", "ARP Discovery", "Find all live hosts on subnet"),
                ("2", "Passive Discovery", "Silent ARP/mDNS/DHCP watch"),
                ("3", "ARP Storm", "Flood subnet — fastest discovery"),
                ("4", "Inspect Host", "Full identity + services + risk"),
                ("5", "Port Scan (common)", "Well-known TCP ports"),
                ("6", "Port Scan (full)", "All 65535 ports"),
                ("7", "Security Assessment", "CVE + banner risk score"),
                ("8", "Network Info", "Interface · gateway · subnet"),
            ]),
            ("── ATTACKS ──", [
                ("A1", "ARP MITM + Sniffer", "HTTP/DNS/TLS-SNI/cookies/creds"),
                ("A2", "DNS Spoof", "Redirect domains + catch-all"),
                ("A3", "ARP Blackhole", "Kill internet for one host"),
                ("A4", "Mass Blackhole", "Kill all LAN clients"),
                ("A5", "TCP RST Inject", "Terminate flows w/ seq predict"),
                ("A6", "SYN Flood", "Threaded raw SYN · live pps"),
                ("A7", "UDP Flood", "Bandwidth exhaustion"),
                ("A8", "DHCP Starvation", "Exhaust pool · spoofed MACs"),
                ("A9", "ICMP Redirect", "Reroute via type-5"),
                ("A10", "Deauth (Wi-Fi)", "802.11 deauth · monitor mode"),
                ("A11", "Evil Twin AP", "hostapd + dnsmasq clone"),
                ("AK", "Port Knock Detector", "Passive sequence watch"),
            ]),
            ("── OTHER ──", [
                ("E", "Export Report", "JSON / CSV / HTML"),
                ("R", "Refresh Interface", "Re-detect iface + subnet"),
                ("Q", "Quit", "Exit NetScan"),
            ]),
        ]
        for title, rows in sections:
            table.add_row(f"[dim]{title}[/dim]", "", "")
            for key, label, detail in rows:
                table.add_row(f"[{key}]", label, detail)
        return table

    def render(self) -> None:
        console.clear()
        console.print(self._header())
        console.print(self._summary())
        console.print(
            Panel(
                self._menu(),
                title="[bold white]WORKSPACE[/bold white]",
                subtitle="[dim]Select an operation[/dim]",
                border_style="dim",
            )
        )
        if self.last_scan:
            console.print(f"[dim]Last discovery: {self.last_scan}[/dim]")
        console.print("[dim]Authorized networks only. Attacks require root.[/dim]")

    # ── discovery ────────────────────────────────────────────────────────────

    def discover_arp(self) -> None:
        ok, reason = _network_is_usable(self.network)
        if not ok:
            console.print(Panel(reason, title="Discovery unavailable", border_style="yellow"))
            return
        cidr = str(ipaddress.ip_interface(self.network.subnet_cidr).network)
        console.print(
            Panel(
                f"Interface: [cyan]{self.iface}[/cyan]\n"
                f"Local address: [green]{self.network.our_ip}[/green]\n"
                f"Discovery scope: [bold]{cidr}[/bold]",
                title="Confirm scan scope",
                border_style="yellow",
            )
        )
        if not Confirm.ask("Discover hosts on this local subnet?", default=True):
            return
        self.hosts = arp_scan(cidr, self.iface)
        self.last_scan = datetime.now().astimezone().isoformat(timespec="seconds")
        console.print(f"[bold green]Discovery complete:[/bold green] {len(self.hosts)} host(s).")
        self._show_hosts()

    def discover_passive(self) -> None:
        require_root()
        duration = safe_int(Prompt.ask("Listen duration (seconds)", default="30"))
        found = passive_discover(self.iface, duration)
        if found:
            existing = {h.ip for h in self.hosts}
            for h in found:
                if h.ip not in existing:
                    self.hosts.append(h)
            self.last_scan = datetime.now().astimezone().isoformat(timespec="seconds")
            self._show_hosts()

    def discover_storm(self) -> None:
        require_root()
        ok, reason = _network_is_usable(self.network)
        if not ok:
            console.print(Panel(reason, title="Storm unavailable", border_style="yellow"))
            return
        cidr = str(ipaddress.ip_interface(self.network.subnet_cidr).network)
        found = arp_storm(cidr, self.iface)
        if found:
            self.hosts = found
            self.last_scan = datetime.now().astimezone().isoformat(timespec="seconds")
            self._show_hosts()

    def _host_table(self) -> Table:
        table = Table(
            title="Discovered assets",
            box=box.ROUNDED,
            header_style="bold cyan",
            expand=True,
        )
        table.add_column("#", justify="right", style="dim", width=4)
        table.add_column("IPv4", style="bold green")
        table.add_column("MAC", style="dim")
        table.add_column("Hostname")
        table.add_column("Vendor")
        table.add_column("Open", justify="right")
        table.add_column("Risk")
        for index, host in enumerate(self.hosts, 1):
            risk_style = {
                "CRITICAL": "bold red",
                "HIGH": "red",
                "MEDIUM": "yellow",
                "LOW": "green",
                "CLEAN": "dim green",
            }.get(host.risk_label, "white")
            table.add_row(
                str(index),
                host.ip,
                host.mac,
                host.hostname,
                host.vendor,
                str(len(host.open_ports)),
                Text(host.risk_label, style=risk_style),
            )
        return table

    def _show_hosts(self) -> None:
        if not self.hosts:
            console.print("[yellow]No hosts are currently in the inventory.[/yellow]")
            return
        console.print(self._host_table())

    def _choose_host(self) -> Host | None:
        if not self.hosts:
            console.print("[yellow]Discover the local network first.[/yellow]")
            return None
        self._show_hosts()
        index = IntPrompt.ask("Select host number (0 to cancel)", default=0)
        if index == 0:
            return None
        if not 1 <= index <= len(self.hosts):
            console.print("[red]Selection is outside the inventory.[/red]")
            return None
        return self.hosts[index - 1]

    def inspect_host(self) -> None:
        host = self._choose_host()
        if host is None:
            return
        details = Table(box=box.SIMPLE, show_header=False)
        details.add_column("Property", style="cyan")
        details.add_column("Value")
        rc = SEV_COLOR.get(host.risk_label, "dim")
        for label, value in [
            ("IPv4", host.ip),
            ("MAC", host.mac),
            ("Vendor", host.vendor),
            ("Hostname", host.hostname),
            ("OS estimate", host.os_guess),
            ("TTL", str(host.ttl) if host.ttl else "—"),
            ("Latency", f"{host.rtt_ms:.1f} ms" if host.rtt_ms else "n/a"),
            ("Risk", f"[{rc}]{host.risk_label} ({host.risk_score})[/{rc}]"),
        ]:
            details.add_row(label, value)
        console.print(Panel(details, title=f"[bold]{host.ip}[/bold]", border_style="cyan"))

        if host.open_ports:
            services = Table(title="Observed TCP services", box=box.SIMPLE_HEAVY, expand=True)
            services.add_column("Port", justify="right")
            services.add_column("Service")
            services.add_column("Banner / response", overflow="fold")
            for port, banner in sorted(host.open_ports.items()):
                services.add_row(str(port), PORT_SERVICE.get(port, "unknown"), banner or "—")
            console.print(services)

        if host.findings:
            findings = Table(title="Assessment notes", box=box.SIMPLE, expand=True)
            findings.add_column("Severity")
            findings.add_column("Finding")
            findings.add_column("CVE", style="dim cyan")
            findings.add_column("Remediation")
            for finding in sorted(
                host.findings,
                key=lambda x: SEV_ORDER.index(x["severity"]) if x["severity"] in SEV_ORDER else 0,
                reverse=True,
            ):
                c = SEV_COLOR.get(finding.get("severity", ""), "white")
                findings.add_row(
                    f"[{c}]{finding.get('severity', 'INFO')}[/{c}]",
                    finding.get("description", ""),
                    finding.get("cve") or "—",
                    (finding.get("remediation") or "")[:60] or "—",
                )
            console.print(findings)

    def audit_ports(self, full: bool = False) -> None:
        host = self._choose_host()
        if host is None:
            return
        if full:
            ports = list(range(1, 65536))
            console.print(f"[yellow]Full scan 1-65535 on {host.ip} — this will take a while.[/yellow]")
        else:
            ports = COMMON_PORTS
            console.print(
                f"Auditing [bold]{len(ports)} common TCP ports[/bold] on "
                f"[green]{host.ip}[/green]."
            )
        scan_ports(host, ports=ports, workers=64 if full else 32)
        console.print("[green]Port audit finished.[/green]")

    def security_assessment(self) -> None:
        host = self._choose_host()
        if host is None:
            return
        if not host.open_ports:
            console.print("[dim]No open ports yet — running common-port scan first…[/dim]")
            scan_ports(host, ports=COMMON_PORTS, workers=32)
        run_assessment(host)
        console.print(
            f"[bold]Risk:[/bold] [{SEV_COLOR.get(host.risk_label, 'white')}]"
            f"{host.risk_label} ({host.risk_score})[/]  ·  "
            f"{len(host.findings)} finding(s)"
        )
        self.inspect_host() if False else None  # already have host
        # re-print findings via inspect path
        if host.findings:
            findings = Table(title="Security Findings", box=box.ROUNDED, expand=True)
            findings.add_column("Severity")
            findings.add_column("Finding")
            findings.add_column("CVE")
            findings.add_column("Fix")
            for f in sorted(
                host.findings,
                key=lambda x: SEV_ORDER.index(x["severity"]) if x["severity"] in SEV_ORDER else 0,
                reverse=True,
            ):
                c = SEV_COLOR.get(f["severity"], "white")
                findings.add_row(
                    f"[{c}]{f['severity']}[/{c}]",
                    f["description"],
                    f.get("cve") or "—",
                    (f.get("remediation") or "")[:50] or "—",
                )
            console.print(findings)

    # ── attacks ──────────────────────────────────────────────────────────────

    def attack_mitm(self) -> None:
        require_root()
        if self.network is None:
            self._refresh_network()
        victim = self._choose_host()
        if not victim:
            return
        gw = Prompt.ask("Gateway IP", default=self.network.gateway_ip or "")
        if not gw:
            console.print("[red]Gateway required.[/red]")
            return
        show_http = Confirm.ask("Capture HTTP?", default=True)
        show_dns = Confirm.ask("Capture DNS?", default=True)
        show_creds = Confirm.ask("Capture credentials?", default=True)
        arp_mitm_sniff(victim.ip, gw, self.iface, show_http, show_dns, show_creds)

    def attack_dns_spoof(self) -> None:
        require_root()
        victim = self._choose_host()
        if not victim:
            return
        gw = Prompt.ask("Gateway IP", default=self.network.gateway_ip or "")
        console.print("[dim]Enter spoof rules as domain=ip (empty line to finish)[/dim]")
        spoof_map: dict[str, str] = {}
        while True:
            line = Prompt.ask("Rule (domain=ip)", default="")
            if not line.strip():
                break
            if "=" in line:
                d, ip = line.split("=", 1)
                spoof_map[d.strip()] = ip.strip()
        catch_all = Prompt.ask("Catch-all IP (empty = none)", default="")
        dns_spoof(victim.ip, gw, self.iface, spoof_map, catch_all or None)

    def attack_blackhole(self) -> None:
        require_root()
        victim = self._choose_host()
        if not victim:
            return
        gw = Prompt.ask("Gateway IP", default=self.network.gateway_ip or "")
        if Confirm.ask(f"Blackhole {victim.ip}?", default=False):
            arp_blackhole(victim.ip, gw, self.iface)

    def attack_mass_blackhole(self) -> None:
        require_root()
        if not self.hosts:
            console.print("[yellow]Discover hosts first.[/yellow]")
            return
        gw = Prompt.ask("Gateway IP", default=self.network.gateway_ip or "")
        if Confirm.ask(f"Blackhole ALL {len(self.hosts)} hosts?", default=False):
            mass_arp_blackhole(self.hosts, gw, self.iface)

    def attack_rst(self) -> None:
        require_root()
        victim = self._choose_host()
        if not victim:
            return
        port = safe_int(Prompt.ask("Target port (0 = any)", default="0"))
        tcp_rst_inject(victim.ip, self.iface, port or None)

    def attack_syn_flood(self) -> None:
        require_root()
        target_ip = Prompt.ask("Target IP")
        target_port = safe_int(Prompt.ask("Target port", default="80"))
        threads = safe_int(Prompt.ask("Threads", default="64"))
        duration = safe_int(Prompt.ask("Duration seconds (0=∞)", default="30"))
        spoof = Confirm.ask("Spoof source IPs?", default=True)
        syn_flood(target_ip, target_port, threads, duration, spoof)

    def attack_udp_flood(self) -> None:
        require_root()
        target_ip = Prompt.ask("Target IP")
        target_port = safe_int(Prompt.ask("Target port", default="53"))
        payload_sz = safe_int(Prompt.ask("Payload size", default="1024"))
        pps = safe_int(Prompt.ask("Packets per second (0=max)", default="0"))
        dur = safe_int(Prompt.ask("Duration seconds (0=∞)", default="30"))
        spoof = Confirm.ask("Spoof source IPs?", default=True)
        udp_flood(target_ip, target_port, payload_sz, pps, dur, spoof)

    def attack_dhcp_starve(self) -> None:
        require_root()
        count = safe_int(Prompt.ask("DISCOVER packets to send", default="256"))
        delay = float(Prompt.ask("Delay between requests (seconds)", default="0.05"))
        dhcp_starvation(self.iface, count, delay)

    def attack_icmp_redirect(self) -> None:
        require_root()
        victim = self._choose_host()
        if not victim:
            return
        gw = Prompt.ask("Real gateway IP", default=self.network.gateway_ip or "")
        fake_gw = Prompt.ask("Redirect traffic to", default=self.network.our_ip or "")
        if gw:
            icmp_redirect(victim.ip, gw, self.iface, fake_gw)

    def attack_deauth(self) -> None:
        require_root()
        mon = setup_monitor_mode(self.iface)
        if not mon:
            return
        bssid = Prompt.ask("AP BSSID")
        client = Prompt.ask(
            "Client MAC (broadcast=ff:ff:ff:ff:ff:ff)",
            default="ff:ff:ff:ff:ff:ff",
        )
        count = safe_int(Prompt.ask("Frame count (0=∞)", default="0"))
        deauth_flood(mon, bssid, client, count)

    def attack_evil_twin(self) -> None:
        require_root()
        ssid = Prompt.ask("Target SSID to clone")
        channel = safe_int(Prompt.ask("Channel", default="6"))
        gw = Prompt.ask("Evil Twin gateway IP", default="192.168.100.1")
        dhcp = Prompt.ask("DHCP range", default="192.168.100.10,192.168.100.50")
        evil_twin(self.iface, ssid, channel, gw, dhcp)

    def attack_knock(self) -> None:
        require_root()
        console.print("[dim]Enter port knock sequence (space-separated, e.g. 7000 8000 9000)[/dim]")
        raw_seq = Prompt.ask("Knock sequence", default="7000 8000 9000")
        seq = [safe_int(p) for p in raw_seq.split() if p.strip()]
        if seq:
            port_knock_listen(self.iface, seq)

    # ── reports ──────────────────────────────────────────────────────────────

    def export_report(self) -> None:
        if not self.hosts:
            console.print("[yellow]There is no inventory to export yet.[/yellow]")
            return
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
        kind = Prompt.ask("Report format", choices=["json", "csv", "html"], default="html")
        path = REPORT_DIR / f"netscan-{stamp}.{kind}"
        records = [_host_record(host) for host in self.hosts]
        metadata = {
            "application": "Paradox NetScan",
            "version": APP_VERSION,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "interface": self.network.iface,
            "local_ip": self.network.our_ip,
            "subnet": self.network.subnet_cidr,
            "gateway": self.network.gateway_ip,
            "hosts": records,
        }
        if kind == "json":
            path.write_text(json.dumps(metadata, indent=2), encoding="utf-8")
        elif kind == "csv":
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(
                    handle,
                    fieldnames=[
                        "ip", "mac", "vendor", "hostname", "os_guess",
                        "open_ports", "risk_score", "risk_label",
                    ],
                )
                writer.writeheader()
                for record in records:
                    row = dict(record)
                    row["open_ports"] = ";".join(
                        f"{item['port']}/{item['service']}" for item in record["open_ports"]
                    )
                    writer.writerow({key: row.get(key, "") for key in writer.fieldnames})
        else:
            rows = []
            for record in records:
                ports = ", ".join(
                    f"{item['port']}/{item['service']}" for item in record["open_ports"]
                ) or "None observed"
                rows.append(
                    "<tr>"
                    f"<td>{html.escape(record['ip'])}</td>"
                    f"<td>{html.escape(record['hostname'])}</td>"
                    f"<td>{html.escape(record['vendor'])}</td>"
                    f"<td>{html.escape(ports)}</td>"
                    f"<td>{html.escape(record['risk_label'])}</td>"
                    "</tr>"
                )
            document = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Paradox NetScan report</title>
<style>
body{font:15px system-ui,sans-serif;margin:2rem;background:#10151d;color:#e8edf4}
main{max-width:1100px;margin:auto}h1{color:#ff5b62}
.meta{color:#aab6c5}table{border-collapse:collapse;width:100%;margin-top:2rem}
th,td{text-align:left;padding:.8rem;border-bottom:1px solid #303b49}
th{color:#ff858a}tr:hover{background:#192331}
</style></head><body><main>
<h1>Paradox NetScan</h1><p class="meta">Generated """
            document += html.escape(metadata["generated_at"])
            document += " · Interface " + html.escape(self.network.iface)
            document += " · Subnet " + html.escape(self.network.subnet_cidr)
            document += """</p><table><thead><tr><th>IPv4</th><th>Hostname</th>
<th>Vendor</th><th>Open services</th><th>Risk</th></tr></thead><tbody>"""
            document += "".join(rows)
            document += "</tbody></table></main></body></html>"
            path.write_text(document, encoding="utf-8")
        console.print(Panel(f"Report saved to [bold green]{path}[/bold green]", border_style="green"))

    def run(self) -> None:
        while True:
            self.render()
            choice = Prompt.ask(
                "[bold bright_cyan]netscan[/bold bright_cyan]",
                default="1",
            ).strip().upper()
            console.print()
            try:
                if choice == "1":
                    self.discover_arp()
                elif choice == "2":
                    self.discover_passive()
                elif choice == "3":
                    self.discover_storm()
                elif choice == "4":
                    self.inspect_host()
                elif choice == "5":
                    self.audit_ports(full=False)
                elif choice == "6":
                    self.audit_ports(full=True)
                elif choice == "7":
                    self.security_assessment()
                elif choice == "8":
                    print_network_info(self.network)
                elif choice == "A1":
                    self.attack_mitm()
                elif choice == "A2":
                    self.attack_dns_spoof()
                elif choice == "A3":
                    self.attack_blackhole()
                elif choice == "A4":
                    self.attack_mass_blackhole()
                elif choice == "A5":
                    self.attack_rst()
                elif choice == "A6":
                    self.attack_syn_flood()
                elif choice == "A7":
                    self.attack_udp_flood()
                elif choice == "A8":
                    self.attack_dhcp_starve()
                elif choice == "A9":
                    self.attack_icmp_redirect()
                elif choice == "A10":
                    self.attack_deauth()
                elif choice == "A11":
                    self.attack_evil_twin()
                elif choice == "AK":
                    self.attack_knock()
                elif choice == "E":
                    self.export_report()
                elif choice == "R":
                    self._refresh_network()
                    console.print("[green]Interface refreshed.[/green]")
                elif choice == "Q":
                    console.print(Panel("Session closed. Stay curious.", border_style="dim"))
                    return
                else:
                    console.print("[dim]Unknown option — check the menu.[/dim]")
            except (OSError, socket.error) as exc:
                console.print(Panel(str(exc), title="Operation failed", border_style="red"))
            except KeyboardInterrupt:
                console.print("\n[yellow]Operation cancelled.[/yellow]")
            Prompt.ask("\n[dim]Press Enter to return to workspace[/dim]", default="")


def main() -> None:
    console.print()
    try:
        NetScanApp().run()
    except KeyboardInterrupt:
        console.print("\n[dim]NetScan closed.[/dim]")


if __name__ == "__main__":
    main()
