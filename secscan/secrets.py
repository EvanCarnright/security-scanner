"""Find leaked secrets in a project folder before it gets pushed or deployed."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .findings import Finding, Severity


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern
    severity: Severity


RULES = [
    Rule("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), Severity.CRITICAL),
    Rule(
        "AWS secret key",
        re.compile(r"(?i)aws_?secret_?(access_?)?key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"),
        Severity.CRITICAL,
    ),
    Rule("GitHub token", re.compile(r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"), Severity.CRITICAL),
    Rule("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{82}\b"), Severity.CRITICAL),
    Rule("Stripe live key", re.compile(r"\b(sk|rk)_live_[A-Za-z0-9]{24,}\b"), Severity.CRITICAL),
    Rule("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), Severity.HIGH),
    Rule("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), Severity.HIGH),
    Rule("OpenAI key", re.compile(r"\bsk-(proj-)?[A-Za-z0-9_\-]{32,}\b"), Severity.HIGH),
    Rule(
        "Private key",
        re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY( BLOCK)?-----"),
        Severity.CRITICAL,
    ),
    Rule(
        "Database URL with password",
        re.compile(r"\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis)://[^:\s/]+:[^@\s/]+@[^\s'\"]+"),
        Severity.HIGH,
    ),
    Rule("JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"), Severity.MEDIUM),
    Rule(
        "Hardcoded password",
        re.compile(r"(?i)\b(password|passwd|pwd|secret|api_?key|auth_?token)\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"),
        Severity.MEDIUM,
    ),
]

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".pytest_cache"}
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar", ".woff", ".woff2",
    ".ttf", ".mp4", ".mp3", ".lock", ".pyc", ".so", ".dll", ".exe", ".bin", ".parquet",
}
PLACEHOLDERS = re.compile(r"(?i)(example|changeme|your[_-]|xxxx|dummy|placeholder|<.*>|\$\{|process\.env|os\.environ)")
ASSIGN = re.compile(r"(?i)(key|token|secret|password|credential)[\w]*\s*[:=]\s*['\"]([A-Za-z0-9+/=_\-]{20,})['\"]")
MAX_BYTES = 2_000_000


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return f"{secret[:4]}{'*' * (len(secret) - 8)}{secret[-4:]}"


def iter_files(root: Path):
    if root.is_file():
        yield root
        return
    for path in root.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_file() and path.suffix.lower() not in SKIP_EXT:
            try:
                if path.stat().st_size <= MAX_BYTES:
                    yield path
            except OSError:
                continue


def scan_text(text: str, location: str, entropy_threshold: float = 4.0) -> list[Finding]:
    out: list[Finding] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if "secscan: ignore" in line:
            continue
        hit_on_line = False
        for rule in RULES:
            m = rule.pattern.search(line)
            if not m:
                continue
            value = m.group(m.lastindex) if m.lastindex and rule.name in ("Hardcoded password", "AWS secret key") else m.group(0)
            if PLACEHOLDERS.search(value):
                continue
            hit_on_line = True
            out.append(
                Finding(
                    "secrets", rule.name, rule.severity, f"{location}:{lineno}",
                    f"found {redact(value)}",
                    "Remove it, rotate the key, and load it from an environment variable instead.",
                )
            )
        if hit_on_line:
            continue
        # catch-all for random-looking strings assigned to secret-sounding names
        for m in ASSIGN.finditer(line):
            value = m.group(2)
            if PLACEHOLDERS.search(value):
                continue
            if shannon_entropy(value) >= entropy_threshold:
                out.append(
                    Finding(
                        "secrets", "High-entropy string in a secret variable", Severity.MEDIUM,
                        f"{location}:{lineno}", f"found {redact(value)}",
                        "If this is a real credential, move it to an environment variable.",
                    )
                )
    return out


def scan_path(root: str | Path) -> list[Finding]:
    root = Path(root)
    findings: list[Finding] = []
    for path in iter_files(root):
        try:
            text = path.read_text(errors="ignore")
        except OSError:
            continue
        rel = path.relative_to(root) if root.is_dir() else path.name
        findings.extend(scan_text(text, str(rel)))
    return findings
