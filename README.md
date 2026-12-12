# secscan

![CI](https://github.com/EvanCarnright/security-scanner/actions/workflows/ci.yml/badge.svg)

A security scanner and log analyzer I run on my own web apps before they go live. It checks for open ports, leaked secrets and weak settings, and it reads server logs to flag brute-force logins, suspicious IPs and weird traffic.

It has no dependencies besides `requests`, and every check reports a severity and how to fix it.

> Only point the port scanner and header checks at machines and sites you own or have permission to test.

## Checks

| Command | What it looks for |
|---|---|
| `ports` | Open TCP ports, risky services left exposed (Redis, Mongo, Postgres, Docker API, Telnet...), dev servers, version banners |
| `secrets` | AWS / GitHub / Stripe / Slack / Google / OpenAI keys, private keys, DB URLs with passwords, JWTs, hardcoded passwords, plus an entropy check for random-looking strings |
| `config` | Django/Flask debug on, `ALLOWED_HOSTS = ['*']`, CORS `*`, TLS checks turned off, unsafe `yaml.load`, containers running as root, privileged Docker, `.env` not in `.gitignore`, SSH root login |
| `headers` | Missing HSTS / CSP / nosniff / frame options / referrer policy, version leaks in `Server` and `X-Powered-By`, CORS `*` with credentials, cookies without HttpOnly / Secure / SameSite |
| `logs` | nginx/Apache access logs and SSH auth logs: brute-force logins (sliding window), SQLi / XSS / path traversal / command injection probes (URL-decoded first), scanner tools like sqlmap and gobuster, 404 floods, traffic spikes, and a successful login right after a brute force |

## Install

```bash
git clone https://github.com/EvanCarnright/security-scanner
cd security-scanner
pip install -e ".[dev]"
```

## Usage

```bash
secscan ports 127.0.0.1 --ports 1-10000
secscan secrets ./my-app
secscan config ./my-app
secscan headers https://staging.my-app.dev
secscan logs /var/log/nginx/access.log /var/log/auth.log

# everything at once, saved as a Markdown report
secscan --format md -o report.md all ./my-app --host 127.0.0.1 --url http://localhost:3000 --log access.log
```

`--format json` gives machine-readable output, and `--fail-on high` exits with code 1 if anything high or critical shows up, so you can drop it in a CI pipeline. This repo does that to itself in its own workflow.

If a line is a false positive, add `# secscan: ignore` to it.

## Try it on the sample logs

`examples/` has a fake access log and SSH log (made by `examples/make_sample_logs.py`, all IPs from the documentation ranges) with a few attacks mixed into normal traffic:

```
$ secscan logs examples/access.log examples/auth.log --year 2026

[CRITICAL] logs     Successful login after brute force  (203.0.113.50)
                   user deploy logged in at Nov 14 03:15:00
[HIGH]     logs     SSH brute force  (203.0.113.50)
                   20 failed logins in 10 min, users tried: admin, deploy, git, oracle, postgres, root
[HIGH]     logs     Brute-force login attempts  (203.0.113.66)
                   45 failed logins between 09:40:00 and 09:42:56
[HIGH]     logs     SQL injection probe  (203.0.113.9)
                   2 requests, e.g. /meals?id=1%27%20OR%20%271%27=%271
[HIGH]     logs     Path traversal  (203.0.113.9)
[MEDIUM]   logs     Probe for secret files  (192.0.2.200)
                   24 requests, e.g. /.env
[MEDIUM]   logs     Scanner tool user agent  (192.0.2.200)
                   gobuster
[LOW]      logs     Traffic spike  (2026-11-14 11:30)
                   411 requests in one minute (normal is about 10). Top IP 198.51.100.77 sent 400.
...
```

## How a few of the checks work

- **Brute force:** failed logins per IP go through a sliding time window (deque), so 12 failures in a minute gets flagged but 12 spread across a day doesn't.
- **Traffic spikes:** requests per minute, scored with a median/MAD robust z-score so one huge spike doesn't hide itself by pulling up the average.
- **Secrets:** regexes for known key formats first. Anything else assigned to a name like `token` or `secret` gets a Shannon entropy check, and obvious placeholders (`your_key_here`, `changeme`, `os.environ[...]`) are skipped. Matches are redacted in the report.

## Layout

```
secscan/
  ports.py     threaded TCP connect scan + banners
  secrets.py   secret patterns, entropy, redaction
  config.py    project file rules + HTTP header checks
  logs.py      access/auth log parsing and detections
  findings.py  Finding type, text/JSON/Markdown output
  cli.py
tests/         pytest (23 tests, fake secrets built at runtime)
examples/      sample logs
```
