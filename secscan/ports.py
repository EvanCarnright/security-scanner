"""TCP connect port scanner with simple banner grabbing.

Only scan machines you own or have permission to test.
"""

from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass

from .findings import Finding, Severity

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 465, 587, 993, 995,
    1433, 1521, 2375, 3000, 3306, 3389, 5000, 5432, 5672, 5900, 6379, 8000,
    8080, 8443, 8888, 9000, 9200, 11211, 15672, 27017,
]

# ports that should almost never be reachable from outside
RISKY = {
    21: ("FTP", Severity.HIGH, "FTP sends passwords in plain text. Use SFTP instead."),
    23: ("Telnet", Severity.CRITICAL, "Telnet is unencrypted. Turn it off and use SSH."),
    135: ("MS RPC", Severity.HIGH, "Block at the firewall."),
    139: ("NetBIOS", Severity.HIGH, "Block at the firewall."),
    445: ("SMB", Severity.HIGH, "SMB should not face the internet."),
    1433: ("MSSQL", Severity.HIGH, "Bind the database to localhost or a private network."),
    1521: ("Oracle DB", Severity.HIGH, "Bind the database to localhost or a private network."),
    2375: ("Docker API (no TLS)", Severity.CRITICAL, "An open Docker socket means root on the host. Close it."),
    3306: ("MySQL", Severity.HIGH, "Bind MySQL to 127.0.0.1 or a private network."),
    3389: ("RDP", Severity.HIGH, "Put RDP behind a VPN."),
    5432: ("PostgreSQL", Severity.HIGH, "Set listen_addresses to localhost or a private network."),
    5900: ("VNC", Severity.HIGH, "Put VNC behind a VPN or SSH tunnel."),
    6379: ("Redis", Severity.CRITICAL, "Redis has no auth by default. Bind to localhost and set requirepass."),
    9200: ("Elasticsearch", Severity.CRITICAL, "Open Elasticsearch leaks data. Bind to localhost or add auth."),
    11211: ("Memcached", Severity.HIGH, "Bind memcached to localhost."),
    27017: ("MongoDB", Severity.CRITICAL, "Bind MongoDB to localhost and turn on auth."),
}

DEV_PORTS = {3000, 5000, 8000, 8080, 8888, 9000}


@dataclass
class PortResult:
    port: int
    open: bool
    banner: str = ""


def parse_ports(spec: str) -> list[int]:
    """'22,80,8000-8010' -> [22, 80, 8000, ..., 8010]"""
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            if lo > hi:
                lo, hi = hi, lo
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 0 < p < 65536]
    if bad:
        raise ValueError(f"invalid ports: {bad[:5]}")
    return sorted(ports)


def check_port(host: str, port: int, timeout: float = 0.8) -> PortResult:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.6)
            banner = ""
            try:
                data = s.recv(256)
                banner = data.decode(errors="replace").strip().splitlines()[0] if data else ""
            except (TimeoutError, OSError, IndexError):
                pass
            return PortResult(port, True, banner[:120])
    except (TimeoutError, OSError):
        return PortResult(port, False)


def scan(host: str, ports: list[int] | None = None, workers: int = 100, timeout: float = 0.8) -> list[PortResult]:
    ports = ports or COMMON_PORTS
    with ThreadPoolExecutor(max_workers=min(workers, len(ports))) as pool:
        results = list(pool.map(lambda p: check_port(host, p, timeout), ports))
    return [r for r in results if r.open]


def findings_for(host: str, open_ports: list[PortResult]) -> list[Finding]:
    out = []
    for r in open_ports:
        loc = f"{host}:{r.port}"
        if r.port in RISKY:
            name, sev, fix = RISKY[r.port]
            out.append(Finding("ports", f"{name} port is open", sev, loc, r.banner, fix))
        elif r.port in DEV_PORTS:
            out.append(
                Finding(
                    "ports", "Dev server port is open", Severity.MEDIUM, loc, r.banner,
                    "Dev servers often run with debug on. Put the app behind a real web server.",
                )
            )
        else:
            out.append(Finding("ports", "Open port", Severity.INFO, loc, r.banner))
        if r.banner and any(ch.isdigit() for ch in r.banner):
            out.append(
                Finding(
                    "ports", "Service banner shows a version", Severity.LOW, loc, r.banner,
                    "Hide version strings so attackers can't match you to known CVEs.",
                )
            )
    return out
