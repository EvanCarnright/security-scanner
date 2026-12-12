"""Read web server and SSH logs and flag attacks.

Supports:
  - nginx / Apache "combined" access logs
  - OpenSSH auth logs (/var/log/auth.log, /var/log/secure)
"""

from __future__ import annotations

import re
import statistics
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from urllib.parse import unquote_plus

from .findings import Finding, Severity

ACCESS_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) (?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<agent>[^"]*)")?'
)
SSH_FAIL_RE = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: "
    r"(Failed password|Invalid user|authentication failure).*?(for (invalid user )?(?P<user>\S+) )?from (?P<ip>[\d.:a-fA-F]+)"
)
SSH_OK_RE = re.compile(
    r"^(?P<time>\w{3}\s+\d+\s[\d:]{8}) \S+ sshd\[\d+\]: Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)"
)

LOGIN_PATHS = re.compile(r"(?i)(/login|/signin|/wp-login\.php|/admin|/api/auth|/user/login)")
ATTACK_PATTERNS = [
    ("Path traversal", re.compile(r"\.\./|%2e%2e%2f|%2e%2e/", re.I), Severity.HIGH),
    ("SQL injection probe", re.compile(r"(?i)(union(\s|%20|\+)+select|'(\s|%20)*or(\s|%20)*'?1'?=|sleep\(\d+\)|information_schema)"), Severity.HIGH),
    ("XSS probe", re.compile(r"(?i)(<script|%3cscript|javascript:|onerror=)"), Severity.MEDIUM),
    ("Command injection probe", re.compile(r"(?i)(;|%3b|\|)(\s|%20)*(cat|wget|curl|bash|sh)(\s|%20)"), Severity.HIGH),
    ("Probe for secret files", re.compile(r"(?i)/(\.env|\.git/|\.aws/|id_rsa|wp-config\.php|config\.php\.bak|\.DS_Store)"), Severity.MEDIUM),
    ("Probe for admin panels", re.compile(r"(?i)/(phpmyadmin|wp-admin|administrator|manager/html|actuator)"), Severity.LOW),
]
SCANNER_AGENTS = re.compile(r"(?i)(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|wpscan|nuclei|hydra)")


@dataclass
class Request:
    ip: str
    time: datetime
    method: str
    path: str
    status: int
    agent: str


@dataclass
class AuthEvent:
    ip: str
    time: datetime
    user: str
    ok: bool


def parse_access_line(line: str) -> Request | None:
    m = ACCESS_RE.match(line)
    if not m:
        return None
    try:
        t = datetime.strptime(m["time"], "%d/%b/%Y:%H:%M:%S %z").replace(tzinfo=None)
    except ValueError:
        return None
    return Request(m["ip"], t, m["method"], m["path"], int(m["status"]), m["agent"] or "")


def parse_auth_line(line: str, year: int) -> AuthEvent | None:
    for rx, ok in ((SSH_FAIL_RE, False), (SSH_OK_RE, True)):
        m = rx.search(line)
        if m:
            t = datetime.strptime(f"{year} {' '.join(m['time'].split())}", "%Y %b %d %H:%M:%S")
            return AuthEvent(m["ip"], t, m["user"] or "?", ok)
    return None


def detect_format(lines: list[str]) -> str:
    sample = [ln for ln in lines[:200] if ln.strip()]
    access = sum(bool(ACCESS_RE.match(ln)) for ln in sample)
    auth = sum("sshd[" in ln for ln in sample)
    return "auth" if auth > access else "access"


def _brute_force(events: list[tuple[str, datetime]], threshold: int, window: timedelta):
    """events: (ip, time) for each failed login. Yields (ip, count, start, end) once per IP."""
    by_ip: dict[str, list[datetime]] = defaultdict(list)
    for ip, t in events:
        by_ip[ip].append(t)
    for ip, times in by_ip.items():
        times.sort()
        q: deque[datetime] = deque()
        best = (0, None, None)
        for t in times:
            q.append(t)
            while q and t - q[0] > window:
                q.popleft()
            if len(q) > best[0]:
                best = (len(q), q[0], t)
        if best[0] >= threshold:
            yield ip, best[0], best[1], best[2]


def analyze_access(
    requests: list[Request],
    brute_threshold: int = 10,
    window_minutes: int = 5,
    error_404_threshold: int = 50,
    spike_z: float = 6.0,
) -> list[Finding]:
    out: list[Finding] = []
    window = timedelta(minutes=window_minutes)

    # 1. brute force: many 401/403 (or failed POSTs) on login endpoints
    failed = [
        (r.ip, r.time) for r in requests
        if LOGIN_PATHS.search(r.path) and r.status in (400, 401, 403, 429)
    ]
    for ip, n, start, end in _brute_force(failed, brute_threshold, window):
        out.append(Finding("logs", "Brute-force login attempts", Severity.HIGH, ip,
                           f"{n} failed logins between {start:%H:%M:%S} and {end:%H:%M:%S}",
                           "Rate-limit the login route, add lockouts, and block this IP (fail2ban works)."))

    # 2. attack payloads in the URL
    hits: dict[tuple[str, str], list[str]] = defaultdict(list)
    sev_for: dict[str, Severity] = {}
    for r in requests:
        # attackers URL-encode payloads, so match on both the raw and decoded path
        decoded = unquote_plus(unquote_plus(r.path))
        for name, rx, sev in ATTACK_PATTERNS:
            if rx.search(r.path) or rx.search(decoded):
                hits[(r.ip, name)].append(r.path)
                sev_for[name] = sev
    for (ip, name), paths in hits.items():
        out.append(Finding("logs", name, sev_for[name], ip, f"{len(paths)} request{'s' if len(paths) != 1 else ''}, e.g. {paths[0][:90]}",
                           "Check these requests were rejected, then block the IP."))

    # 3. known scanner tools in the user agent
    agents: dict[str, set[str]] = defaultdict(set)
    for r in requests:
        m = SCANNER_AGENTS.search(r.agent)
        if m:
            agents[r.ip].add(m.group(1).lower())
    for ip, tools in agents.items():
        out.append(Finding("logs", "Scanner tool user agent", Severity.MEDIUM, ip, ", ".join(sorted(tools)),
                           "Somebody is running automated scans against you. Block or rate-limit."))

    # 4. lots of 404s from one IP = directory brute forcing
    not_found = Counter(r.ip for r in requests if r.status == 404)
    for ip, n in not_found.items():
        if n >= error_404_threshold:
            out.append(Finding("logs", "Lots of 404s (directory scanning)", Severity.MEDIUM, ip, f"{n} not-found responses",
                               "Rate-limit by IP."))

    # 5. traffic spikes: requests per minute far above normal
    if requests:
        per_min = Counter(r.time.replace(second=0, microsecond=0) for r in requests)
        start, end = min(per_min), max(per_min)
        minutes = int((end - start).total_seconds() // 60) + 1
        counts = [per_min.get(start + timedelta(minutes=i), 0) for i in range(minutes)]
        if len(counts) >= 10:
            med = statistics.median(counts)
            mad = statistics.median([abs(c - med) for c in counts]) or 1.0
            for i, c in enumerate(counts):
                z = 0.6745 * (c - med) / mad
                if z >= spike_z and c >= max(50, 3 * med):
                    minute = start + timedelta(minutes=i)
                    top_ip, top_n = Counter(r.ip for r in requests if r.time.replace(second=0) == minute).most_common(1)[0]
                    out.append(Finding("logs", "Traffic spike", Severity.LOW, f"{minute:%Y-%m-%d %H:%M}",
                                       f"{c} requests in one minute (normal is about {med:.0f}). Top IP {top_ip} sent {top_n}.",
                                       "If it's not a real traffic event, check for a DoS or a runaway client."))

    # 6. top talkers, just as info
    for ip, n in Counter(r.ip for r in requests).most_common(3):
        out.append(Finding("logs", "Top client", Severity.INFO, ip, f"{n} requests"))
    return out


def analyze_auth(events: list[AuthEvent], brute_threshold: int = 5, window_minutes: int = 10) -> list[Finding]:
    out: list[Finding] = []
    window = timedelta(minutes=window_minutes)
    fails = [(e.ip, e.time) for e in events if not e.ok]
    brute_ips = set()
    for ip, n, _start, _end in _brute_force(fails, brute_threshold, window):
        brute_ips.add(ip)
        users = sorted({e.user for e in events if e.ip == ip and not e.ok})
        out.append(Finding("logs", "SSH brute force", Severity.HIGH, ip,
                           f"{n} failed logins in {window_minutes} min, users tried: {', '.join(users[:6])}",
                           "Use key-only auth, disable root login, and run fail2ban."))

    for e in events:
        if e.ok and e.ip in brute_ips:
            out.append(Finding("logs", "Successful login after brute force", Severity.CRITICAL, e.ip,
                               f"user {e.user} logged in at {e.time:%b %d %H:%M:%S}",
                               "Treat this account as compromised. Rotate keys and check the box."))
        if e.ok and e.user == "root":
            out.append(Finding("logs", "Root logged in over SSH", Severity.MEDIUM, e.ip, f"at {e.time:%b %d %H:%M:%S}",
                               "Set PermitRootLogin no and use sudo."))

    invalid = Counter(e.ip for e in events if not e.ok)
    for ip, n in invalid.most_common(3):
        if ip not in brute_ips and n >= 3:
            out.append(Finding("logs", "Repeated failed SSH logins", Severity.LOW, ip, f"{n} failures"))
    return out


def analyze_file(path: str | Path, year: int | None = None) -> list[Finding]:
    lines = Path(path).read_text(errors="ignore").splitlines()
    if detect_format(lines) == "auth":
        yr = year or datetime.now().year
        events = [e for e in (parse_auth_line(ln, yr) for ln in lines) if e]
        return analyze_auth(events)
    reqs = [r for r in (parse_access_line(ln) for ln in lines) if r]
    return analyze_access(reqs)
