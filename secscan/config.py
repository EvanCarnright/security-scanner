"""Checks for weak settings: in project files and in a live site's HTTP headers."""

from __future__ import annotations

import re
from pathlib import Path

from .findings import Finding, Severity
from .secrets import SKIP_DIRS

# ---------- project file checks ----------

FILE_RULES = [
    # (file glob, regex, title, severity, fix)
    ("*.py", r"^\s*DEBUG\s*=\s*True\b", "Django DEBUG is on", Severity.HIGH,
     "Set DEBUG from an env var and keep it False in production."),
    ("*.py", r"\.run\([^)]*debug\s*=\s*True", "Flask debug mode is on", Severity.HIGH,
     "The Werkzeug debugger allows running code from the browser. Turn it off."),
    ("*.py", r"ALLOWED_HOSTS\s*=\s*\[\s*['\"]\*['\"]\s*\]", "ALLOWED_HOSTS allows every host", Severity.MEDIUM,
     "List your real domain names."),
    ("*.py", r"verify\s*=\s*False", "TLS certificate check turned off", Severity.MEDIUM,
     "Remove verify=False so requests checks certificates."),  # secscan: ignore
    ("*.py", r"\byaml\.load\((?![^)]*Loader=yaml\.SafeLoader)", "Unsafe yaml.load", Severity.MEDIUM,
     "Use yaml.safe_load."),
    ("*.py", r"\b(pickle\.loads?|eval|exec)\(", "Dangerous call (eval/exec/pickle)", Severity.LOW,
     "Make sure no user input reaches this call."),
    ("*.[jt]s", r"origin\s*:\s*['\"]\*['\"]|Access-Control-Allow-Origin['\"]?\s*[,:]\s*['\"]\*", "CORS allows any origin",
     Severity.MEDIUM, "Only allow the origins your front end runs on."),
    ("*.[jt]s", r"rejectUnauthorized\s*:\s*false", "TLS certificate check turned off", Severity.MEDIUM,
     "Remove rejectUnauthorized: false."),
    ("Dockerfile", r"^\s*USER\s+root\s*$", "Container runs as root", Severity.MEDIUM,
     "Add a non-root USER at the end of the Dockerfile."),
    ("docker-compose*.y*ml", r"privileged\s*:\s*true", "Privileged container", Severity.HIGH,
     "Drop privileged: true and add only the capabilities you need."),
    ("*.conf", r"^\s*server_tokens\s+on", "nginx shows its version", Severity.LOW, "Set server_tokens off."),
    ("sshd_config", r"^\s*PermitRootLogin\s+yes", "SSH allows root login", Severity.HIGH,
     "Set PermitRootLogin no."),
    ("sshd_config", r"^\s*PasswordAuthentication\s+yes", "SSH allows passwords", Severity.MEDIUM,
     "Use keys only: PasswordAuthentication no."),
]


def _in_skipped_dir(path: Path) -> bool:
    return any(part in SKIP_DIRS for part in path.parts)


def check_project(root: str | Path) -> list[Finding]:
    root = Path(root)
    findings: list[Finding] = []

    # .env files that git would pick up
    gitignore = (root / ".gitignore").read_text(errors="ignore") if (root / ".gitignore").exists() else ""
    for env in root.rglob(".env*"):
        if _in_skipped_dir(env) or not env.is_file() or env.name.endswith((".example", ".sample", ".template")):
            continue
        if ".env" not in gitignore:
            findings.append(
                Finding("config", ".env file not in .gitignore", Severity.HIGH, str(env.relative_to(root)),
                        "This file will get committed with whatever secrets are in it.",
                        "Add .env to .gitignore and commit a .env.example with fake values instead.")
            )

    for glob, pattern, title, sev, fix in FILE_RULES:
        rx = re.compile(pattern, re.MULTILINE)
        for path in root.rglob(glob):
            if _in_skipped_dir(path) or not path.is_file():
                continue
            try:
                text = path.read_text(errors="ignore")
            except OSError:
                continue
            lines = text.splitlines()
            for m in rx.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                if "secscan: ignore" in lines[line - 1]:
                    continue
                findings.append(
                    Finding("config", title, sev, f"{path.relative_to(root)}:{line}", m.group(0).strip()[:100], fix)
                )

    # Dockerfile with no USER line at all also runs as root
    for df in root.rglob("Dockerfile"):
        if _in_skipped_dir(df):
            continue
        if not re.search(r"^\s*USER\s+", df.read_text(errors="ignore"), re.MULTILINE):
            findings.append(
                Finding("config", "Container runs as root", Severity.MEDIUM, str(df.relative_to(root)),
                        "No USER instruction, so the default is root.", "Add a non-root USER.")
            )
    return findings


# ---------- live HTTP header checks ----------

SECURITY_HEADERS = {
    "strict-transport-security": (Severity.MEDIUM, "Add HSTS so browsers always use HTTPS."),
    "content-security-policy": (Severity.MEDIUM, "Add a CSP to limit where scripts can load from."),
    "x-content-type-options": (Severity.LOW, "Add X-Content-Type-Options: nosniff."),
    "x-frame-options": (Severity.LOW, "Add X-Frame-Options: DENY (or frame-ancestors in CSP)."),
    "referrer-policy": (Severity.LOW, "Add Referrer-Policy: strict-origin-when-cross-origin."),
}


def check_headers(url: str, headers: dict[str, str], cookies: list[str]) -> list[Finding]:
    """Pure function so it can be tested without a network. `cookies` is the raw Set-Cookie values."""
    h = {k.lower(): v for k, v in headers.items()}
    out: list[Finding] = []
    is_https = url.lower().startswith("https://")

    if not is_https:
        out.append(Finding("headers", "Site served over plain HTTP", Severity.HIGH, url, "",
                           "Serve the site over HTTPS and redirect HTTP to it."))

    for name, (sev, fix) in SECURITY_HEADERS.items():
        if name == "strict-transport-security" and not is_https:
            continue
        if name == "x-frame-options" and "frame-ancestors" in h.get("content-security-policy", ""):
            continue
        if name not in h:
            out.append(Finding("headers", f"Missing {name} header", sev, url, "", fix))

    for leak in ("server", "x-powered-by", "x-aspnet-version"):
        if leak in h and re.search(r"\d", h[leak]):
            out.append(Finding("headers", f"{leak} header shows a version", Severity.LOW, url, h[leak],
                               "Hide the version so it's harder to match to known bugs."))

    if h.get("access-control-allow-origin") == "*" and h.get("access-control-allow-credentials", "").lower() == "true":
        out.append(Finding("headers", "CORS allows any origin with credentials", Severity.HIGH, url, "",
                           "Never combine * with credentials. Echo back only trusted origins."))

    for raw in cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = raw.lower()
        missing = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if is_https and "secure" not in attrs:
            missing.append("Secure")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if missing:
            sev = Severity.MEDIUM if "HttpOnly" in missing and re.search(r"sess|auth|token|jwt", name, re.I) else Severity.LOW
            out.append(Finding("headers", f"Cookie '{name}' missing {', '.join(missing)}", sev, url, "",
                               "Set HttpOnly, Secure and SameSite on cookies."))
    return out


def fetch_and_check(url: str, timeout: float = 8.0) -> list[Finding]:
    import requests

    resp = requests.get(url, timeout=timeout, allow_redirects=True)
    raw_cookies = resp.raw.headers.getlist("Set-Cookie") if hasattr(resp.raw.headers, "getlist") else []
    return check_headers(resp.url, dict(resp.headers), raw_cookies)
