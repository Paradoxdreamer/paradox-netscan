#!/usr/bin/env python3
"""Professional interactive terminal interface for Paradox NetScan v5."""

from __future__ import annotations

import csv
import html
import ipaddress
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, IntPrompt, Prompt
from rich.table import Table
from rich.text import Text

from .core import (
    VERSION as CORE_VERSION,
    Host,
    NetworkInfo,
    COMMON_PORTS,
    PORT_SERVICE,
    arp_scan,
    collect_network_info,
    get_default_iface,
    scan_ports,
)

APP_VERSION = "5.0.0"
console = Console()
REPORT_DIR = Path("reports")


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
    """Reject guessed/fallback networks instead of scanning the wrong subnet."""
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
        return Panel(
            Align.center(
                Text.assemble(
                    ("PARADOX ", "bold bright_white"),
                    ("NETSCAN", "bold red"),
                    ("  /  NETWORK INTELLIGENCE", "dim"),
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
            ("ASSESSMENTS", str(sum(len(h.findings) for h in self.hosts)), "yellow"),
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
        table.add_column("Key", style="bold bright_cyan", width=8)
        table.add_column("Workspace", style="bold white", width=25)
        table.add_column("Description", style="dim")
        rows = [
            ("1", "Discover network", "Find responding hosts on the detected local subnet"),
            ("2", "Inspect host", "Review identity, open services, and assessment summary"),
            ("3", "Audit ports", "Check common TCP services on a discovered host"),
            ("4", "Export report", "Write JSON, CSV, or standalone HTML"),
            ("5", "Refresh interface", "Re-detect interface, address, gateway, and subnet"),
            ("Q", "Quit", "Exit NetScan"),
        ]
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
        console.print("[dim]Use only on networks you own or are authorized to assess.[/dim]")

    def discover(self) -> None:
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
        if not Confirm.ask("Discover hosts on this local subnet?", default=False):
            return
        self.hosts = arp_scan(cidr, self.iface)
        self.last_scan = datetime.now().astimezone().isoformat(timespec="seconds")
        console.print(f"[bold green]Discovery complete:[/bold green] {len(self.hosts)} host(s).")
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
        table.add_column("Hostname")
        table.add_column("Vendor")
        table.add_column("Open ports", justify="right")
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
        for label, value in [
            ("IPv4", host.ip),
            ("MAC", host.mac),
            ("Vendor", host.vendor),
            ("Hostname", host.hostname),
            ("OS estimate", host.os_guess),
            ("Latency", f"{host.rtt_ms:.1f} ms" if host.rtt_ms else "n/a"),
            ("Risk", f"{host.risk_label} ({host.risk_score})"),
        ]:
            details.add_row(label, value)
        console.print(Panel(details, title=f"[bold]{host.ip}[/bold]", border_style="cyan"))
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
            findings.add_column("Remediation")
            for finding in host.findings:
                findings.add_row(
                    finding.get("severity", "INFO"),
                    finding.get("description", ""),
                    finding.get("remediation", ""),
                )
            console.print(findings)

    def audit_ports(self) -> None:
        host = self._choose_host()
        if host is None:
            return
        console.print(
            f"Auditing [bold]{len(COMMON_PORTS)} common TCP ports[/bold] on "
            f"[green]{host.ip}[/green]."
        )
        scan_ports(host, ports=COMMON_PORTS, workers=32)
        console.print("[green]Port audit finished.[/green]")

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
                    row.pop("services", None)
                    row.pop("findings", None)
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
                choices=["1", "2", "3", "4", "5", "q", "Q"],
                default="1",
            ).lower()
            console.print()
            try:
                if choice == "1":
                    self.discover()
                elif choice == "2":
                    self.inspect_host()
                elif choice == "3":
                    self.audit_ports()
                elif choice == "4":
                    self.export_report()
                elif choice == "5":
                    self._refresh_network()
                elif choice == "q":
                    console.print(Panel("Session closed. Stay curious.", border_style="dim"))
                    return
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
