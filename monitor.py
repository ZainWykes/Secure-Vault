"""
security/monitor.py — The detection engine.

This module inspects every incoming request for known attack signatures
and records a rich SecurityEvent whenever something suspicious is found.
It does NOT replace the primary defenses (ORM parameterization, Jinja2
auto-escaping, etc.) — it's a *monitoring* layer on top of them, so you
get visibility into who is probing your app and how, even when the
underlying defense already blocked the attack.

Detection categories:
  - SQL Injection patterns
  - XSS / script injection patterns
  - Path traversal patterns
  - OS command injection patterns
  - Known scanner / attack-tool user agents
  - Brute-force login patterns (tracked separately in auth/routes.py)
"""

import re
from flask import request, g
from ..extensions import db
from ..models import SecurityEvent

MAX_SNIPPET_LEN = 200

# --- Signature patterns -----------------------------------------------
# Each tuple: (event_type, severity, compiled_regex, human_readable_rule_name)

SQLI_PATTERNS = [
    r"(\bunion\b.{0,40}\bselect\b)",
    r"(\bor\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",       # OR 1=1
    r"(\band\b\s+['\"]?\d+['\"]?\s*=\s*['\"]?\d+)",
    r"(--|\#|/\*)",                                        # SQL comment markers
    r"(\bdrop\b\s+\btable\b)",
    r"(\binsert\b\s+\binto\b)",
    r"(\bxp_cmdshell\b)",
    r"(';)",
    r"(\bsleep\(\d+\))",                                   # timing-based blind SQLi
    r"(\bbenchmark\()",
]

XSS_PATTERNS = [
    r"(<\s*script[^>]*>)",
    r"(javascript\s*:)",
    r"(on\w+\s*=\s*[\"'])",           # onerror=, onload=, onclick=
    r"(<\s*img[^>]+onerror)",
    r"(document\.cookie)",
    r"(<\s*iframe)",
    r"(<\s*svg[^>]*onload)",
]

PATH_TRAVERSAL_PATTERNS = [
    r"(\.\./)",
    r"(\.\.\\)",
    r"(%2e%2e%2f)",
    r"(/etc/passwd)",
    r"(\\windows\\system32)",
]

COMMAND_INJECTION_PATTERNS = [
    r"(;\s*(cat|ls|whoami|curl|wget|nc|bash|sh)\b)",
    r"(\|\s*(cat|ls|whoami|nc)\b)",
    r"(`.*`)",
    r"(\$\(.*\))",
]

SUSPICIOUS_USER_AGENTS = [
    "sqlmap", "nikto", "nmap", "nessus", "acunetix", "havij",
    "w3af", "dirbuster", "wpscan", "masscan",
]


def _compile(patterns):
    return [re.compile(p, re.IGNORECASE) for p in patterns]


_SQLI = _compile(SQLI_PATTERNS)
_XSS = _compile(XSS_PATTERNS)
_TRAVERSAL = _compile(PATH_TRAVERSAL_PATTERNS)
_CMDI = _compile(COMMAND_INJECTION_PATTERNS)


def _collect_request_strings():
    """Gather every user-controllable string on this request into one list
    of (source_label, value) pairs so we can scan all of them uniformly."""
    values = []
    for k, v in request.args.items():
        values.append((f"query:{k}", v))
    for k, v in request.form.items():
        values.append((f"form:{k}", v))
    if request.is_json:
        try:
            body = request.get_json(silent=True) or {}
            for k, v in _flatten(body).items():
                values.append((f"json:{k}", str(v)))
        except Exception:
            pass
    values.append(("path", request.path))
    for header in ("User-Agent", "Referer", "X-Forwarded-For"):
        if header in request.headers:
            values.append((f"header:{header}", request.headers.get(header, "")))
    return values


def _flatten(obj, prefix=""):
    """Flatten nested JSON so we scan every leaf value, not just top-level."""
    flat = {}
    if isinstance(obj, dict):
        for k, v in obj.items():
            flat.update(_flatten(v, f"{prefix}{k}."))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            flat.update(_flatten(v, f"{prefix}{i}."))
    else:
        flat[prefix.rstrip(".")] = obj
    return flat


def _truncate(s: str) -> str:
    s = s if isinstance(s, str) else str(s)
    return s[:MAX_SNIPPET_LEN] + ("...[truncated]" if len(s) > MAX_SNIPPET_LEN else "")


def log_event(event_type, severity, matched_rule=None, payload_snippet=None,
              username_attempted=None, user_id=None):
    """Persist a SecurityEvent with full request metadata attached."""
    event = SecurityEvent(
        event_type=event_type,
        severity=severity,
        source_ip=get_client_ip(),
        user_agent=request.headers.get("User-Agent", "")[:300],
        http_method=request.method,
        endpoint=request.path,
        matched_rule=matched_rule,
        payload_snippet=_truncate(payload_snippet) if payload_snippet else None,
        username_attempted=username_attempted,
        user_id=user_id,
    )
    db.session.add(event)
    db.session.commit()
    return event


def get_client_ip():
    """Prefer X-Forwarded-For (behind a proxy/load balancer) but fall back
    to the direct remote address. NOTE: X-Forwarded-For is attacker
    controllable — only trust it if you control the upstream proxy."""
    forwarded = request.headers.get("X-Forwarded-For", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


def scan_request_for_attacks():
    """Run every detector against the current request. Called from a
    before_request hook so it covers ALL routes automatically. Returns the
    list of SecurityEvent rows created (empty if nothing suspicious found).
    """
    findings = []
    values = _collect_request_strings()

    for source_label, value in values:
        if not value:
            continue

        for rx in _SQLI:
            if rx.search(value):
                findings.append(log_event(
                    "SQLI_ATTEMPT", "high",
                    matched_rule=f"pattern:{rx.pattern} in {source_label}",
                    payload_snippet=value,
                ))
                break  # one finding per source field is enough noise-wise

        for rx in _XSS:
            if rx.search(value):
                findings.append(log_event(
                    "XSS_ATTEMPT", "high",
                    matched_rule=f"pattern:{rx.pattern} in {source_label}",
                    payload_snippet=value,
                ))
                break

        for rx in _TRAVERSAL:
            if rx.search(value):
                findings.append(log_event(
                    "PATH_TRAVERSAL_ATTEMPT", "medium",
                    matched_rule=f"pattern:{rx.pattern} in {source_label}",
                    payload_snippet=value,
                ))
                break

        for rx in _CMDI:
            if rx.search(value):
                findings.append(log_event(
                    "COMMAND_INJECTION_ATTEMPT", "critical",
                    matched_rule=f"pattern:{rx.pattern} in {source_label}",
                    payload_snippet=value,
                ))
                break

    # Known scanner / attack-tool user agents
    ua = request.headers.get("User-Agent", "").lower()
    for tool in SUSPICIOUS_USER_AGENTS:
        if tool in ua:
            findings.append(log_event(
                "SUSPICIOUS_USER_AGENT", "medium",
                matched_rule=f"known_tool:{tool}",
                payload_snippet=ua,
            ))
            break

    return findings
