#!/usr/bin/env bash
# tools/simulate_attacks.sh
# ---------------------------------------------------------------------------
# Quick "self-attack" script. I use this during the demo to populate the
# dashboard with realistic-looking traffic.
#
# Run AFTER the honeypot is up:
#     python app.py
#     ./tools/simulate_attacks.sh           # talks to http://127.0.0.1:5000
#
# DO NOT point this script at any host other than your own lab.
# ---------------------------------------------------------------------------

set -u

TARGET="${1:-http://127.0.0.1:5000}"

echo "[*] target = $TARGET"
echo "[*] this only sends crafted requests to the honeypot, not real exploits"
echo

# helper: nice section banner
section() { printf "\n=== %s ===\n" "$1"; }

# A couple of fake user-agents — including the kind a real scanner sends,
# so the SCANNER detector kicks in.
UA_BROWSER="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/123.0.0.0 Safari/537.36"
UA_SQLMAP="sqlmap/1.7.11 (https://sqlmap.org)"
UA_NIKTO="Mozilla/5.00 (Nikto/2.5.0) (Evasions:None)"

curl_q() { curl -s -o /dev/null -w "%{http_code}\n" "$@"; }

section "1. brute force — 6 quick logins from same IP"
for i in 1 2 3 4 5 6; do
  curl_q -A "$UA_BROWSER" -X POST "$TARGET/login" \
    --data "username=admin&password=hunter${i}"
done

section "2. SQL injection attempts on the login form"
curl_q -A "$UA_BROWSER" -X POST "$TARGET/login" \
  --data "username=admin'--&password=anything"
curl_q -A "$UA_BROWSER" -X POST "$TARGET/login" \
  --data "username=admin' OR 1=1 --&password=x"
curl_q -A "$UA_BROWSER" -X POST "$TARGET/login" \
  --data "username=' UNION SELECT username,password FROM users --&password=x"

section "3. directory traversal"
curl_q -A "$UA_BROWSER" "$TARGET/files?name=../../../../etc/passwd"
curl_q -A "$UA_BROWSER" "$TARGET/download/%2e%2e%2f%2e%2e%2fetc%2fpasswd"

section "4. sensitive file probing"
for path in /.env /.git/config /wp-login.php /phpmyadmin/ /config.php /server-status; do
  curl_q -A "$UA_BROWSER" "$TARGET$path"
done

section "5. scanner fingerprints"
curl_q -A "$UA_SQLMAP" "$TARGET/admin"
curl_q -A "$UA_NIKTO"  "$TARGET/admin/login"

section "6. random admin path enumeration"
for p in /backup /old-admin /administrator /cpanel /panel /manager/html /api/v1/users; do
  curl_q -A "$UA_BROWSER" "$TARGET$p"
done

echo
echo "[*] done — open the dashboard at $TARGET/dashboard"
