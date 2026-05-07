"""
honeypot.py
-----------
Attack detection rules.

I purposely kept this file separated from the Flask app so I can:
    1. unit test the regexes without spinning up the web server
    2. explain each rule clearly during my project defense

The detection is intentionally simple: regex + a small brute-force
window check. A real WAF would do much more (e.g. ModSecurity), but
for a final-year student honeypot the goal is *visibility*, not
prevention.
"""

import re
from datetime import datetime, timedelta


# ---------------------------------------------------------------------------
# Patterns
# ---------------------------------------------------------------------------
# Note: most of these patterns are case-insensitive. I used the (?i) inline
# flag rather than re.IGNORECASE so that everything stays in one list.

# Classic SQL injection signatures. Not exhaustive — just the ones that
# come up most often in OWASP examples and in tools like sqlmap.
SQLI_PATTERNS = [
    r"(?i)\bor\s+1\s*=\s*1\b",
    r"(?i)\band\s+1\s*=\s*1\b",
    r"(?i)union\s+select",
    r"(?i)select\s+.*\s+from\s+",
    r"(?i)information_schema",
    r"(?i)xp_cmdshell",
    r"(?i)\bsleep\s*\(",
    r"(?i)benchmark\s*\(",
    r"--\s*$",
    r"--\s",
    r"';",
    r"'\s*or\s*'",
    r"'\s*--",
    r'"\s*or\s*"',
]

# Path traversal — both raw and URL-encoded variants.
TRAVERSAL_PATTERNS = [
    r"\.\./",
    r"\.\.\\",
    r"%2e%2e%2f",
    r"%2e%2e/",
    r"\.\.%2f",
    r"/etc/passwd",
    r"/etc/shadow",
    r"(?i)c:\\windows",
    r"(?i)boot\.ini",
]

# Sensitive paths attackers love to scan for.
SENSITIVE_PATHS = [
    "/.env",
    "/.git",
    "/.aws/credentials",
    "/.ssh/id_rsa",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/phpmyadmin",
    "/admin.php",
    "/administrator",
    "/config.php",
    "/configuration.php",
    "/backup.sql",
    "/dump.sql",
    "/db.sqlite",
    "/server-status",
    "/.htaccess",
    "/web.config",
]

# Known scanner / brute-force tools (User-Agent fingerprints).
SCANNER_AGENTS = [
    "sqlmap", "nikto", "nuclei", "nmap", "masscan",
    "hydra", "medusa", "gobuster", "dirbuster", "wpscan",
    "ffuf", "wfuzz", "burp", "acunetix", "qualys", "zgrab",
    "censys", "shodan", "openvas",
]

# A login attempt is considered "brute force" if the same IP submits
# more than this many credentials inside the time window.
BRUTE_FORCE_THRESHOLD = 4
BRUTE_FORCE_WINDOW = 60  # seconds


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _matches_any(text, patterns):
    if not text:
        return False
    for p in patterns:
        if re.search(p, text):
            return True
    return False


# ---------------------------------------------------------------------------
# Public detectors — each one returns a bool so they're easy to unit test.
# ---------------------------------------------------------------------------

def detect_sql_injection(*fields):
    """Return True if any of the given strings looks like a SQL injection."""
    for f in fields:
        if _matches_any(f, SQLI_PATTERNS):
            return True
    return False


def detect_directory_traversal(path):
    return _matches_any(path or "", TRAVERSAL_PATTERNS)


def detect_sensitive_path(path):
    if not path:
        return False
    p = path.lower()
    # match either prefix or substring — attackers often append params, e.g.
    # /wp-login.php?action=lostpassword
    return any(p.startswith(s) or s in p for s in SENSITIVE_PATHS)


def detect_scanner_agent(user_agent):
    if not user_agent:
        return False
    ua = user_agent.lower()
    return any(tool in ua for tool in SCANNER_AGENTS)


def is_brute_force(ip, recent_logs):
    """
    `recent_logs` is a sequence of (timestamp, ip) tuples covering the
    last few minutes. We just count how many of them belong to `ip`
    inside the brute-force window.
    """
    if not ip:
        return False
    now = datetime.utcnow()
    window_start = now - timedelta(seconds=BRUTE_FORCE_WINDOW)
    count = 0
    for ts, log_ip in recent_logs:
        if log_ip == ip and ts >= window_start:
            count += 1
    return count >= BRUTE_FORCE_THRESHOLD


# ---------------------------------------------------------------------------
# Top-level classifier
# ---------------------------------------------------------------------------

# Order matters here. The first rule that matches wins.
# I tried other orders during development; this one gives the cleanest
# results because SQLi and path traversal payloads are very specific,
# while "scan / brute force" are more generic fall-throughs.
def classify_attack(*, path, username, password, user_agent, recent_logs, ip):
    if detect_sql_injection(username, password, path):
        return "SQL_INJECTION"
    if detect_directory_traversal(path):
        return "DIRECTORY_TRAVERSAL"
    if detect_sensitive_path(path):
        return "SENSITIVE_PATH"
    if detect_scanner_agent(user_agent):
        return "SCANNER"

    # Only treat this as a login attempt if creds were actually sent.
    if username or password:
        if is_brute_force(ip, recent_logs):
            return "BRUTE_FORCE"
        return "LOGIN_ATTEMPT"

    # Anything else hitting random admin-ish paths is a recon scan.
    return "ADMIN_SCAN"
