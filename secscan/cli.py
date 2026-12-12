"""secscan command line.

    secscan ports 127.0.0.1 --ports 1-1024
    secscan secrets ./my-app
    secscan config ./my-app
    secscan headers https://my-app.example
    secscan logs /var/log/nginx/access.log
    secscan all ./my-app --host 127.0.0.1 --url http://localhost:3000 --log access.log
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import config, logs, ports, secrets
from .findings import Finding, Severity, to_console, to_json, to_markdown


def _run_ports(host: str, spec: str | None) -> list[Finding]:
    port_list = ports.parse_ports(spec) if spec else ports.COMMON_PORTS
    return ports.findings_for(host, ports.scan(host, port_list))


def _run_headers(url: str) -> list[Finding]:
    try:
        return config.fetch_and_check(url)
    except Exception as exc:
        return [Finding("headers", "Could not reach URL", Severity.INFO, url, str(exc)[:150])]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="secscan", description="Pre-launch security checks for your own web apps")
    p.add_argument("--format", choices=["text", "json", "md"], default="text")
    p.add_argument("-o", "--output", help="write the report to a file")
    p.add_argument("--fail-on", choices=[s.name.lower() for s in Severity], default=None,
                   help="exit with code 1 if anything at or above this severity is found (for CI)")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("ports", help="scan open TCP ports")
    sp.add_argument("host")
    sp.add_argument("--ports", help="e.g. 22,80,8000-8100 (default: common ports)")

    ss = sub.add_parser("secrets", help="look for leaked keys and passwords")
    ss.add_argument("path")

    sc = sub.add_parser("config", help="check project files for weak settings")
    sc.add_argument("path")

    sh = sub.add_parser("headers", help="check a live site's security headers and cookies")
    sh.add_argument("url")

    sl = sub.add_parser("logs", help="analyze an access log or SSH auth log")
    sl.add_argument("logfile", nargs="+")
    sl.add_argument("--year", type=int, help="year for auth.log lines (they don't include one)")

    sa = sub.add_parser("all", help="run everything")
    sa.add_argument("path")
    sa.add_argument("--host")
    sa.add_argument("--ports")
    sa.add_argument("--url")
    sa.add_argument("--log", action="append", default=[])
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    findings: list[Finding] = []
    target = ""

    if args.cmd == "ports":
        target = args.host
        findings = _run_ports(args.host, args.ports)
    elif args.cmd == "secrets":
        target = args.path
        findings = secrets.scan_path(args.path)
    elif args.cmd == "config":
        target = args.path
        findings = config.check_project(args.path)
    elif args.cmd == "headers":
        target = args.url
        findings = _run_headers(args.url)
    elif args.cmd == "logs":
        target = ", ".join(args.logfile)
        for lf in args.logfile:
            findings += logs.analyze_file(lf, args.year)
    elif args.cmd == "all":
        target = args.path
        findings += secrets.scan_path(args.path)
        findings += config.check_project(args.path)
        if args.host:
            findings += _run_ports(args.host, args.ports)
        if args.url:
            findings += _run_headers(args.url)
        for lf in args.log:
            findings += logs.analyze_file(lf)

    if args.format == "json":
        report = to_json(findings)
    elif args.format == "md":
        report = to_markdown(findings, target)
    else:
        report = to_console(findings, color=sys.stdout.isatty() and not args.output)

    if args.output:
        Path(args.output).write_text(report)
        print(f"wrote {len(findings)} findings to {args.output}")
    else:
        print(report)

    if args.fail_on:
        limit = Severity[args.fail_on.upper()]
        if any(f.severity >= limit for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
