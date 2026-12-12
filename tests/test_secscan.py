import json
import socket
import threading
from datetime import datetime, timedelta
from pathlib import Path

import pytest

from secscan import config, logs, ports, secrets
from secscan.cli import main
from secscan.findings import Finding, Severity, to_json, to_markdown

EXAMPLES = Path(__file__).parent.parent / "examples"

# Fake secrets are built at runtime so this file never contains a real-looking
# token (GitHub push protection would block it, and so would our own scanner).
FAKE_AWS = "AKIA" + "Q7XJ2M4N8P3R6T1V"
FAKE_GH = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
FAKE_PEM = "-----BEGIN RSA " + "PRIVATE KEY-----"


# ---------------- secrets ----------------

def test_finds_common_secrets(tmp_path):
    (tmp_path / "settings.py").write_text(
        f'AWS_KEY = "{FAKE_AWS}"\n'
        f'token = "{FAKE_GH}"\n'
        'DATABASE_URL = "postgres://admin:hunter2pass@db.internal:5432/app"\n'  # secscan: ignore
    )
    (tmp_path / "id_rsa").write_text(FAKE_PEM + "\nabc\n")
    titles = {f.title for f in secrets.scan_path(tmp_path)}
    assert {"AWS access key", "GitHub token", "Database URL with password", "Private key"} <= titles


def test_ignores_placeholders_and_env_lookups(tmp_path):
    (tmp_path / "app.py").write_text(
        'api_key = "your_api_key_here"\n'
        'password = os.environ["DB_PASSWORD"]\n'
        'secret = "changeme123"\n'
    )
    assert secrets.scan_path(tmp_path) == []


def test_ignore_comment(tmp_path):
    (tmp_path / "a.py").write_text(f'k = "{FAKE_AWS}"  # secscan: ignore\n')
    assert secrets.scan_path(tmp_path) == []


def test_skips_node_modules(tmp_path):
    nm = tmp_path / "node_modules" / "pkg"
    nm.mkdir(parents=True)
    (nm / "index.js").write_text(f'const k = "{FAKE_AWS}"')
    assert secrets.scan_path(tmp_path) == []


def test_secrets_are_redacted(tmp_path):
    (tmp_path / "a.py").write_text(f'k = "{FAKE_AWS}"\n')
    f = secrets.scan_path(tmp_path)[0]
    assert FAKE_AWS not in f.detail
    assert f.location == "a.py:1"


def test_entropy():
    assert secrets.shannon_entropy("aaaaaaaa") == 0
    assert secrets.shannon_entropy("aB3$xZ9!qW") > 3


def test_high_entropy_catch_all(tmp_path):
    (tmp_path / "c.js").write_text('const sessionSecret = "q8Zr2Lx9Vb4Nw7Kt1Pm6Hs3Jd5"\n')  # secscan: ignore
    assert any("entropy" in f.title for f in secrets.scan_path(tmp_path))


# ---------------- config ----------------

def test_project_config_checks(tmp_path):
    (tmp_path / "settings.py").write_text("DEBUG = True\nALLOWED_HOSTS = ['*']\n")  # secscan: ignore
    (tmp_path / "server.js").write_text("app.use(cors({ origin: '*' }))\n")
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\nCOPY . .\n")
    (tmp_path / ".env").write_text("X=1\n")
    titles = {f.title for f in config.check_project(tmp_path)}
    assert "Django DEBUG is on" in titles
    assert "ALLOWED_HOSTS allows every host" in titles
    assert "CORS allows any origin" in titles
    assert "Container runs as root" in titles
    assert ".env file not in .gitignore" in titles


def test_env_ok_when_gitignored(tmp_path):
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text("X=1\n")
    assert config.check_project(tmp_path) == []


def test_headers_bad_site():
    found = config.check_headers(
        "http://example.test",
        {"Server": "nginx/1.18.0", "X-Powered-By": "Express"},
        ["session=abc; Path=/"],
    )
    titles = {f.title for f in found}
    assert "Site served over plain HTTP" in titles
    assert "Missing content-security-policy header" in titles
    assert "server header shows a version" in titles
    assert "x-powered-by header shows a version" not in titles  # no digits in "Express"
    cookie = next(f for f in found if f.title.startswith("Cookie"))
    assert cookie.severity == Severity.MEDIUM


def test_headers_good_site():
    found = config.check_headers(
        "https://example.test",
        {
            "Strict-Transport-Security": "max-age=63072000",
            "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "strict-origin-when-cross-origin",
        },
        ["sid=1; Secure; HttpOnly; SameSite=Lax"],
    )
    assert found == []


def test_cors_wildcard_with_credentials():
    found = config.check_headers(
        "https://x.test",
        {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
        [],
    )
    assert any(f.severity == Severity.HIGH and "CORS" in f.title for f in found)


# ---------------- ports ----------------

def test_parse_ports():
    assert ports.parse_ports("22, 80,8000-8002") == [22, 80, 8000, 8001, 8002]
    with pytest.raises(ValueError):
        ports.parse_ports("70000")


def test_scan_finds_local_listener():
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen()
    port = srv.getsockname()[1]

    def serve():
        conn, _ = srv.accept()
        conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
        conn.close()

    threading.Thread(target=serve, daemon=True).start()
    try:
        found = ports.scan("127.0.0.1", [port])
    finally:
        srv.close()
    assert [r.port for r in found] == [port]
    assert found[0].banner.startswith("SSH-2.0")


def test_risky_port_findings():
    fs = ports.findings_for("10.0.0.5", [ports.PortResult(6379, True), ports.PortResult(8080, True)])
    sev = {f.location: f.severity for f in fs}
    assert sev["10.0.0.5:6379"] == Severity.CRITICAL
    assert sev["10.0.0.5:8080"] == Severity.MEDIUM


# ---------------- logs ----------------

def _access(ip, t, path, status, method="GET", agent="Mozilla/5.0"):
    return f'{ip} - - [{t:%d/%b/%Y:%H:%M:%S} +0000] "{method} {path} HTTP/1.1" {status} 512 "-" "{agent}"'


def test_parse_access_line():
    r = logs.parse_access_line(_access("1.2.3.4", datetime(2026, 1, 2, 3, 4, 5), "/x", 404))
    assert r.ip == "1.2.3.4" and r.status == 404 and r.path == "/x"
    assert logs.parse_access_line("garbage") is None


def test_brute_force_detected_only_inside_window():
    t0 = datetime(2026, 1, 1, 12, 0, 0)
    fast = [_access("9.9.9.9", t0 + timedelta(seconds=i * 5), "/login", 401, "POST") for i in range(12)]
    slow = [_access("8.8.8.8", t0 + timedelta(minutes=i * 2), "/login", 401, "POST") for i in range(12)]
    reqs = [logs.parse_access_line(x) for x in fast + slow]
    found = [f for f in logs.analyze_access(reqs) if f.title == "Brute-force login attempts"]
    assert [f.location for f in found] == ["9.9.9.9"]


def test_encoded_sqli_is_caught():
    t0 = datetime(2026, 1, 1)
    r = logs.parse_access_line(_access("5.5.5.5", t0, "/item?id=1%27%20OR%20%271%27=%271", 400))
    assert any(f.title == "SQL injection probe" for f in logs.analyze_access([r]))


def test_ssh_brute_force_then_success_is_critical():
    found = logs.analyze_file(EXAMPLES / "auth.log", year=2026)
    assert any(f.severity == Severity.CRITICAL and f.location == "203.0.113.50" for f in found)


def test_sample_access_log():
    found = logs.analyze_file(EXAMPLES / "access.log")
    titles = {(f.title, f.location) for f in found}
    assert ("Brute-force login attempts", "203.0.113.66") in titles
    assert ("Scanner tool user agent", "192.0.2.200") in titles
    assert any(t == "Traffic spike" for t, _ in titles)
    # normal users shouldn't get flagged for attacks
    assert not any(f.location.startswith("198.51.100.") and f.severity >= Severity.MEDIUM for f in found)


# ---------------- reports + cli ----------------

def test_reports():
    fs = [Finding("x", "low thing", Severity.LOW, "a"), Finding("x", "bad thing", Severity.HIGH, "b")]
    data = json.loads(to_json(fs))
    assert data["summary"]["HIGH"] == 1
    assert data["findings"][0]["title"] == "bad thing"
    assert "### 1. [HIGH] bad thing" in to_markdown(fs)


def test_cli_fail_on(tmp_path, capsys):
    (tmp_path / "a.py").write_text(f'k = "{FAKE_AWS}"\n')
    assert main(["--fail-on", "high", "secrets", str(tmp_path)]) == 1
    assert main(["--fail-on", "critical", "config", str(tmp_path)]) == 0


def test_cli_writes_report(tmp_path):
    out = tmp_path / "report.md"
    main(["--format", "md", "-o", str(out), "logs", str(EXAMPLES / "access.log")])
    assert out.read_text().startswith("# Security scan report")
