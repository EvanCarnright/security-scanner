"""Makes fake access.log and auth.log files for trying the analyzer.

All IPs are from the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24), so nothing here points at a real machine.
"""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)
HERE = Path(__file__).parent
start = datetime(2026, 11, 14, 9, 0, 0)
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"
PAGES = ["/", "/menu", "/meals", "/api/macros?hall=south", "/partners", "/static/app.js", "/favicon.ico"]


def line(ip, t, method, path, status, agent=UA):
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} -0500] "{method} {path} HTTP/1.1" {status} {random.randint(200, 9000)} "-" "{agent}"'


rows = []
# normal users spread over 3 hours
for _ in range(1800):
    t = start + timedelta(seconds=random.randint(0, 3 * 3600))
    rows.append((t, line(f"198.51.100.{random.randint(2, 60)}", t, "GET", random.choice(PAGES), 200)))
# brute force on the login route
t = start + timedelta(minutes=40)
for i in range(45):
    rows.append((t + timedelta(seconds=i * 4), line("203.0.113.66", t + timedelta(seconds=i * 4), "POST", "/api/auth/login", 401, "python-requests/2.32")))
# directory scan with gobuster
t = start + timedelta(minutes=95)
for i, p in enumerate(["/.env", "/.git/config", "/wp-login.php", "/phpmyadmin/", "/backup.zip", "/admin"] * 12):
    rows.append((t + timedelta(seconds=i), line("192.0.2.200", t + timedelta(seconds=i), "GET", p, 404, "gobuster/3.6")))
# injection probes
t = start + timedelta(minutes=130)
for i, p in enumerate(["/meals?id=1%27%20OR%20%271%27=%271", "/meals?id=1%20UNION%20SELECT%20password%20FROM%20users",
                       "/static/../../../../etc/passwd", "/search?q=<script>alert(1)</script>"]):
    rows.append((t + timedelta(seconds=i * 7), line("203.0.113.9", t + timedelta(seconds=i * 7), "GET", p, 400, "sqlmap/1.8")))
# a traffic spike
t = start + timedelta(minutes=150)
for i in range(400):
    rows.append((t + timedelta(seconds=i % 60), line("198.51.100.77", t + timedelta(seconds=i % 60), "GET", "/api/macros?hall=south", 200, "curl/8.5")))

rows.sort()
(HERE / "access.log").write_text("\n".join(r for _, r in rows) + "\n")

auth = []
t = datetime(2026, 11, 14, 3, 12, 0)
for i, user in enumerate(["root", "admin", "ubuntu", "test", "oracle", "postgres", "root", "deploy", "git", "root"] * 2):
    ts = t + timedelta(seconds=i * 6)
    if user in ("admin", "test", "oracle", "git"):
        msg = f"Failed password for invalid user {user} from 203.0.113.50 port {40000 + i} ssh2"
    else:
        msg = f"Failed password for {user} from 203.0.113.50 port {40000 + i} ssh2"
    auth.append(f"{ts:%b %d %H:%M:%S} webbox sshd[{2200 + i}]: {msg}")
ts = t + timedelta(minutes=3)
auth.append(f"{ts:%b %d %H:%M:%S} webbox sshd[2290]: Accepted password for deploy from 203.0.113.50 port 41999 ssh2")
ts = datetime(2026, 11, 14, 8, 30, 5)
auth.append(f"{ts:%b %d %H:%M:%S} webbox sshd[3001]: Accepted publickey for evan from 198.51.100.10 port 52011 ssh2")
ts = datetime(2026, 11, 14, 9, 1, 0)
for i in range(3):
    auth.append(f"{ts + timedelta(seconds=i):%b %d %H:%M:%S} webbox sshd[3100]: Failed password for evan from 198.51.100.10 port 52100 ssh2")
(HERE / "auth.log").write_text("\n".join(auth) + "\n")
print("wrote examples/access.log and examples/auth.log")
