"""Shared Finding type plus report output (console, JSON, Markdown)."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import IntEnum


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    def __str__(self) -> str:
        return self.name


@dataclass
class Finding:
    check: str          # which module found it, e.g. "ports", "secrets"
    title: str
    severity: Severity
    location: str       # host:port, file:line, IP...
    detail: str = ""
    fix: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = str(self.severity)
        return d


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.check, f.location))


def summary(findings: list[Finding]) -> dict[str, int]:
    counts = {str(s): 0 for s in reversed(Severity)}
    for f in findings:
        counts[str(f.severity)] += 1
    return counts


COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
RESET = "\033[0m"


def to_console(findings: list[Finding], color: bool = True) -> str:
    if not findings:
        return "No findings."
    lines = []
    for f in sort_findings(findings):
        sev = f"[{f.severity}]".ljust(10)
        if color:
            sev = f"{COLORS[f.severity]}{sev}{RESET}"
        lines.append(f"{sev} {f.check:<8} {f.title}  ({f.location})")
        if f.detail:
            lines.append(f"{'':19}{f.detail}")
        if f.fix:
            lines.append(f"{'':19}fix: {f.fix}")
    counts = ", ".join(f"{k.lower()}: {v}" for k, v in summary(findings).items() if v)
    lines.append(f"\n{len(findings)} findings ({counts})")
    return "\n".join(lines)


def to_json(findings: list[Finding]) -> str:
    return json.dumps(
        {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "summary": summary(findings),
            "findings": [f.to_dict() for f in sort_findings(findings)],
        },
        indent=2,
        default=str,
    )


def to_markdown(findings: list[Finding], target: str = "") -> str:
    out = ["# Security scan report", ""]
    if target:
        out.append(f"Target: `{target}`  ")
    out.append(f"Generated: {datetime.now(timezone.utc):%Y-%m-%d %H:%M UTC}")
    out += ["", "| Severity | Count |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in summary(findings).items()]
    out += ["", "## Findings", ""]
    if not findings:
        out.append("Nothing found.")
    for i, f in enumerate(sort_findings(findings), 1):
        out.append(f"### {i}. [{f.severity}] {f.title}")
        out.append(f"- **Check:** {f.check}")
        out.append(f"- **Where:** `{f.location}`")
        if f.detail:
            out.append(f"- **Detail:** {f.detail}")
        if f.fix:
            out.append(f"- **Fix:** {f.fix}")
        out.append("")
    return "\n".join(out)
