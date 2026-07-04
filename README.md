# SecureVault

A Flask web application that's both **secure by design** and **self-aware**: every request is
scanned for attack patterns, and anything suspicious is logged with full metadata to an
admin-only monitoring dashboard — in real time, with severity, source IP, user agent, matched
rule, and a truncated payload snippet.

Built to demonstrate two things together: standard secure-coding practice (OWASP Top 10
mitigations with real, working code) **and** the security logging/monitoring layer that most
student projects skip entirely.

## What makes this different from a typical "secure Flask app" demo

Most tutorials stop at "use bcrypt and parameterized queries." This app also answers the next
question: **when someone tries to attack it, do you find out?**

Every request passes through a detection engine (`app/security/monitor.py`) that checks for SQL
injection, XSS, path traversal, command injection, and known scanner tools — and logs a
`SecurityEvent` with:

- Timestamp, source IP, user agent, HTTP method, endpoint
- Which specific rule/pattern matched, and a truncated snippet of the offending input
- The authenticated user (if any) or the username that was attempted
- A request ID for correlating multiple log lines to one request

An admin-only dashboard (`/dashboard`) visualizes this as a live-updating table with filters,
summary stats (events by type/severity, top offending IPs), and a "signal strip" — a
seismograph-style pulse of the last 60 events, ticked by severity — so you can see attack
*bursts* at a glance, not just a flat log.

## Quickstart

```bash
python -m venv venv && source venv/bin/activate   # optional but recommended
pip install -r requirements.txt

cp .env.example .env    # then edit .env with real secrets
export $(cat .env | xargs)   # or use python-dotenv / your shell's preferred method

python run.py
```

Visit `http://127.0.0.1:5000`. Register an account, then promote yourself to admin:

```bash
flask --app run.py create-admin
```

Log back in as that user and visit `/dashboard` to see the security monitor.

## Try triggering the detectors yourself

```bash
# SQL injection pattern (safely blocked by the ORM regardless, but also logged)
curl "http://127.0.0.1:5000/api/notes?search=1' OR '1'='1" -H "Authorization: Bearer <token>"

# XSS pattern in a note title (Jinja2 auto-escapes on render either way)
curl -X POST http://127.0.0.1:5000/api/notes -H "Authorization: Bearer <token>" \
     -H "Content-Type: application/json" -d '{"title":"<script>alert(1)</script>","body":"hi"}'

# Brute-force: 5 failed logins locks the account for 15 minutes
for i in 1 2 3 4 5; do
  curl -X POST http://127.0.0.1:5000/api/auth/login -H "Content-Type: application/json" \
       -d '{"username":"someone","password":"wrong"}'
done
```

Then check `/dashboard` (or `GET /api/security/events`) — every attempt above shows up with
full metadata, even though the underlying request was already safely handled by the app's
primary defenses.

## Architecture

```
app/
├── auth/            # register, login, refresh, logout, RBAC decorators, input validators
├── security/
│   ├── monitor.py   # the detection engine — regex-based rules + SecurityEvent logging
│   └── routes.py    # admin-only dashboard API (stats, event list, mark-reviewed)
├── api/
│   └── routes.py    # example protected resource (notes) — ownership-checked, ORM-only
├── models.py        # User, SecurityEvent, TokenBlocklist (+ Note in api/routes.py)
├── templates/        # login, register, notes app, security dashboard
├── static/           # design tokens (CSS) + vanilla JS (no build step)
├── config.py          # environment-driven config, sane secure defaults
└── __init__.py         # application factory — wires headers, rate limits, hooks
```

## OWASP Top 10 (2021) — what mitigates what

| Risk | Mitigation in this codebase |
|---|---|
| **A01 Broken Access Control** | `@admin_required` RBAC decorator (`auth/decorators.py`); every note query filters by `owner_id` so IDOR is structurally impossible (`api/routes.py`) |
| **A02 Cryptographic Failures** | bcrypt (cost factor 12) for passwords; secrets loaded from environment, never hardcoded; `Secure`/`HttpOnly`/`SameSite` cookie flags |
| **A03 Injection** | SQLAlchemy ORM everywhere (zero string-concatenated SQL); Jinja2 auto-escaping for all rendered output; regex-based detection layer flags injection *attempts* even though they can't succeed |
| **A04 Insecure Design** | Rate limiting (Flask-Limiter) on auth endpoints; account lockout after 5 failed logins; short-lived (15 min) access tokens |
| **A05 Security Misconfiguration** | Flask-Talisman sets CSP, `X-Frame-Options`, `X-Content-Type-Options`; debug mode off by default; generic error responses (no stack traces to clients) |
| **A06 Vulnerable Components** | Pinned `requirements.txt`; recommend running `pip-audit` or Dependabot in CI |
| **A07 Identification & Auth Failures** | JWT access/refresh split with a DB-backed revocation blocklist; password complexity policy; account lockout; vague "invalid username or password" (no user enumeration) |
| **A08 Software & Data Integrity Failures** | JWT signature verification on every request; CSRF protection scaffolded (`Flask-WTF`) for any future server-rendered forms |
| **A09 Security Logging & Monitoring Failures** | **This is the project's focus** — see `security/monitor.py` and the `/dashboard` |
| **A10 SSRF** | No server-side URL fetching in this app; if you add one (e.g. webhooks, avatar-by-URL), validate/allowlist destinations before fetching |

## Known limitations (be upfront about these)

- The regex-based detectors are intentionally simple and will have both false positives and
  false negatives — they're a monitoring/visibility layer, not a WAF replacement. For real
  production traffic, pair this with a proper WAF (Cloudflare, AWS WAF, ModSecurity) in front.
- SQLite is used for simplicity; swap `DATABASE_URL` for Postgres/MySQL in production.
- Tokens are stored in `localStorage` in the demo frontend for simplicity. A stricter setup
  would keep the refresh token in an `HttpOnly` cookie to reduce XSS blast radius.
- The Flask development server (`run.py`) is for local testing only — deploy with
  `gunicorn -w 4 -b 0.0.0.0:8000 'run:app'` behind a reverse proxy with TLS termination.

## Extending this project

- Add a `POST /api/security/events/export` for SIEM ingestion (Splunk, ELK)
- Add IP-based geolocation to enrich event metadata (be mindful of `X-Forwarded-For` spoofing —
  only trust it if you control the upstream proxy)
- Add email/Slack alerting when a `critical` severity event fires
- Add a real WAF-style rate limiter that escalates block duration per repeat offender IP
