# Web Honeypot Security Monitor

**Final-year project report — Cybersecurity track**

---

## Abstract

This report describes the design and implementation of a small web
honeypot system. The goal of the project was to put into practice the
defensive side of web security: instead of attacking a vulnerable
target, we *simulate* one — a fake corporate admin login page — and
collect everything that hits it. The captured data is then aggregated
into a SOC-style dashboard so the analyst (in our case, the student)
can quickly understand what kind of activity is reaching the trap.

The implementation is intentionally minimal: a single-file Flask app, a
SQLite database, a regex-based attack classifier, and a vanilla-JS
dashboard with Chart.js. The whole project runs locally inside an
isolated VM and does not require any internet connectivity.

---

## Table of contents

1. Introduction
2. Honeypot concepts
3. Types of honeypots
4. System architecture
5. Implementation
6. Testing methodology
7. Results
8. Challenges faced
9. Future improvements
10. Conclusion
11. References

---

## 1. Introduction

Defensive cybersecurity is not always glamorous. While most students at
this stage focus on the offensive side (CTFs, exploitation labs,
sqlmap, Burp Suite, etc.), the daily reality of a SOC analyst is much
more about *visibility*: aggregating logs, correlating events, and
spotting unusual behaviour fast enough to react.

A honeypot is a great way to bridge those two worlds. It is a system
that pretends to be a useful target — say, an admin login page — but
whose only real purpose is to collect intelligence about whoever
connects to it. Because no legitimate user should ever land on a
honeypot, *every* request is suspicious by construction. That makes
honeypots an excellent teaching tool: they yield a constant stream of
data that we can use to discuss attack patterns, log analysis, and
basic detection rules without putting real systems at risk.

The project I present here is a low-interaction web honeypot. It
mimics a corporate admin portal, classifies incoming requests against
a small set of rules, persists everything to a SQLite database, and
exposes a SOC dashboard for visualization. The objective is to build a
complete, end-to-end pipeline — from bait to dashboard — that is small
enough for one student to fully own and explain.

---

## 2. Honeypot concepts

The term *honeypot* was popularized in the early 2000s, in particular
by Lance Spitzner of the Honeynet Project [1]. The core idea is
simple: deploy a system that has no legitimate use, watch what happens
to it, and learn.

A honeypot has three main jobs:

1. **Be plausible** — it has to *look* worth attacking. A login page
   with no styling and no branding will be ignored by any serious
   adversary or scanner.
2. **Capture activity** — every request hitting the honeypot must be
   recorded, including metadata that is hard to forge such as the
   source IP, the User-Agent, the headers, and the body.
3. **Stay safe** — it must never be used as a stepping stone for the
   attacker. Low-interaction honeypots typically achieve this by
   simply not implementing the dangerous functionality at all (e.g.
   the login form *never* succeeds).

In practice, honeypots are useful for three things: research (what are
the actual TTPs we see in the wild), early warning (you found someone
inside your network), and as bait (slow attackers down by giving them
fake targets).

---

## 3. Types of honeypots

There are several useful classifications.

**By interaction level**

- *Low interaction.* Mimics only the surface of a service. Cheap to
  run, low risk, but limited intelligence. Examples: a fake SSH banner
  that records usernames, or — in our case — a fake admin login page
  that always returns "invalid credentials".
- *High interaction.* Provides a real, full-featured service that the
  attacker can fully interact with. Yields the richest data but is
  much more dangerous because the attacker is actually compromising
  *something*. Typically deployed in heavily isolated networks, using
  tools like Cuckoo or full-fledged VMs.
- *Medium interaction.* Sits between the two: scripts simulate enough
  of the protocol to keep the attacker engaged, without actually
  exposing real binaries. Cowrie (an SSH/Telnet honeypot) is a
  classical example.

**By purpose**

- *Research honeypots* gather data for the security community.
- *Production honeypots* sit inside a real network to catch lateral
  movement.

**By target service**

- Web honeypots (like this one), SSH honeypots (Cowrie, Kippo),
  database honeypots (MysqlPot), ICS / SCADA honeypots (Conpot), IoT
  honeypots, etc.

This project is firmly in the *low interaction, web, research /
education* corner of the matrix.

---

## 4. System architecture

The architecture is small enough to fit in a single picture:

```
   ┌────────────────┐
   │   Attacker     │
   └──────┬─────────┘
          │  HTTP request
          ▼
   ┌────────────────────────────┐
   │  Fake admin login (Flask)  │
   │  /, /login, /admin, ...    │
   └──────┬─────────────────────┘
          │  username, password, path,
          │  headers, IP
          ▼
   ┌────────────────────────────┐
   │  Honeypot classifier       │      regex + UA fingerprints
   │  (honeypot.py)             │      + brute-force window
   └──────┬─────────────────────┘
          │  (attack_type, fields)
          ▼
   ┌────────────────────────────┐       ┌──────────────────┐
   │  AttackLog row             │ ────▶ │  attacks.log     │
   │  → SQLite                  │       │  (text)          │
   └──────┬─────────────────────┘       └──────────────────┘
          │
          ▼
   ┌────────────────────────────┐
   │  /api/stats, /api/logs,    │
   │  /api/export.csv           │
   └──────┬─────────────────────┘
          │
          ▼
   ┌────────────────────────────┐
   │  SOC dashboard             │      Chart.js + vanilla JS
   │  (dashboard.html)          │      auto-refresh every 5s
   └────────────────────────────┘
```

The main design decisions:

- **One process, one database.** No microservices, no Redis, no
  message bus. SQLite handles ~thousands of writes per minute on a
  laptop and is more than enough for a student demo.
- **Detection lives in one file.** `honeypot.py` is intentionally small
  and self-contained so that during the project defense I can open it
  and walk through every rule in 5 minutes.
- **Dashboard is decoupled.** The dashboard talks to the app only
  through `/api/stats`, `/api/logs`, and `/api/export.csv`. This means
  the same data could feed Grafana / Splunk / a CLI tool with no
  changes to the app.

---

## 5. Implementation

The project is written in Python 3 with Flask 3 and Flask-SQLAlchemy.
The code base is split into three small modules:

- `models.py` — the `AttackLog` SQLAlchemy model. Single table, ten
  columns, two indexes. Intentionally fat (no joins) for ease of
  querying.
- `honeypot.py` — the detection rules. Pure functions that take in
  request data and return an attack-type string. No Flask import here
  on purpose, so the module is easy to unit-test.
- `app.py` — the Flask glue. Routes, request logging, dashboard auth,
  the API endpoints, and the CSV export.

The fake login page (`templates/index.html`) uses a fictional brand —
*Cygnus Networks* — with a custom inline SVG logo. The dark theme,
gradient hex pattern, and corporate footer are all hand-written CSS
(`static/style.css`) rather than a third-party UI kit, so I can talk
through every styling decision during the defense. The same stylesheet
is used by the dashboard, which keeps the visual identity consistent.

The dashboard (`templates/dashboard.html` + `static/dashboard.js`)
intentionally avoids any front-end framework. Two `fetch()` calls run
on a 5-second interval (paused automatically when the tab is hidden),
the JSON is rendered into vanilla DOM, and Chart.js is used for the two
charts. Filters (IP substring + attack-type dropdown) are forwarded as
query parameters to `/api/logs` for server-side filtering, which keeps
the network payload small even when the database grows.

### 5.1 Detection rules

The detection logic is implemented in `classify_attack()` in
`honeypot.py`. The rules are evaluated in priority order — first match
wins:

1. **SQL injection** — regex set covering `' OR 1=1`, `UNION SELECT`,
   inline comments (`--`, `';`), `xp_cmdshell`, `information_schema`,
   blind-SQLi primitives (`SLEEP()`, `BENCHMARK()`), and a few common
   variations.
2. **Directory traversal** — regex covering raw `../`, encoded
   `%2e%2e%2f`, and well-known target paths (`/etc/passwd`,
   `/etc/shadow`, `boot.ini`).
3. **Sensitive paths** — substring match against a curated list
   (`/.env`, `/.git`, `/wp-login.php`, `/phpmyadmin`, `/backup.sql`,
   etc.).
4. **Scanner User-Agents** — case-insensitive substring match against a
   list of known offensive tools (`sqlmap`, `nikto`, `nuclei`, `nmap`,
   `masscan`, `hydra`, `gobuster`, `wpscan`, `ffuf`, `wfuzz`, `burp`,
   …).
5. **Brute force** — if a credential submission comes in and the same
   IP has already submitted ≥ 4 attempts within the last 60 seconds.
6. **Login attempt** — fallback for anything that looks like a normal
   credential submission.
7. **Admin scan** — fallback for everything else (random recon paths
   hitting the catch-all route).

The choice of priority is justified empirically: SQL injection and
path traversal payloads are very specific and rarely produce false
positives, while brute force / login attempt are more generic
fall-throughs. Putting brute force first would mask the fact that an
attacker is using SQLi *during* a brute-force burst, which is a useful
distinction during analysis.

### 5.2 Persistence

Each detected event is saved twice: into the SQLite database (for the
dashboard / API) and into a plain text file (`logs/attacks.log`, one
line per event). The dual-write design is on purpose: even when the
dashboard is down or the database file gets corrupted, the analyst
still has a grep-friendly trail. This mirrors the way real
infrastructure typically combines structured logs (e.g. Splunk) with
flat files (`/var/log/...`).

### 5.3 Optional features

A handful of optional enrichments can be enabled via environment
variables:

- **GeoIP** — best-effort lookup against `ip-api.com` (free, no key)
  with a small in-memory cache. The country / city columns are
  displayed in the *Top attacker IPs* table.
- **Telegram alerts** — for the three "loud" categories
  (`SQL_INJECTION`, `BRUTE_FORCE`, `DIRECTORY_TRAVERSAL`) the honeypot
  fires a one-line Telegram message. Useful for live demos.
- **Dashboard auth** — HTTP basic auth on `/dashboard` and the API
  endpoints when `DASHBOARD_USER` / `DASHBOARD_PASS` are set.
- **Docker support** — a slim `python:3.12-slim`-based container, with
  a `docker-compose.yml` that pins the host port to `127.0.0.1`.

---

## 6. Testing methodology

Testing was done in two phases.

**Phase 1 — manual sanity checks.** I started the app on
`127.0.0.1:5000` and used `curl` to hit each detection branch,
confirming the resulting database row had the expected `attack_type`.
This is the kind of thing I will reproduce live during the defense:

```bash
curl -X POST http://127.0.0.1:5000/login \
  --data "username=admin'--&password=anything"
# expected attack_type: SQL_INJECTION

curl http://127.0.0.1:5000/files?name=../../../../etc/passwd
# expected: DIRECTORY_TRAVERSAL

curl -A "sqlmap/1.7" http://127.0.0.1:5000/admin
# expected: SCANNER
```

**Phase 2 — load with the simulator.** The bundled
`tools/simulate_attacks.sh` script chains the six attack categories in
quick succession against the local honeypot. It exercises every code
path in the classifier and produces enough rows for the charts to
become meaningful.

I also did a small ergonomic check on the dashboard:

- start the app cold, no database → dashboard shows "no data yet"
- run the simulator → KPIs populate within ~5 seconds
- pause the dashboard → live indicator turns orange, polling stops
- export CSV → downloaded file opens cleanly in LibreOffice Calc

For the report appendix I export a CSV after a typical run.

---

## 7. Results

The honeypot behaves as designed: every request reaching it is
classified, persisted, and surfaced on the dashboard. The classifier
correctly tags SQL injection payloads, traversal attempts, sensitive
file probes, and scanner User-Agents in my local tests. The brute force
detector triggers reliably after the fourth login attempt within the
configured 60-second window.

The dashboard remains responsive with a database of several thousand
rows (this is the upper bound I tested). Chart.js handles the bar
chart and the 24-hour timeline without lag. The recent-attacks table
caps at 100 rows by default to keep the polling payload small; the
underlying API supports `limit=` up to 1000 if needed.

A representative screenshot set is referenced in `screenshots/`.

---

## 8. Challenges faced

Three things gave me trouble during the project.

1. **False positives in the SQLi regex.** My first version of the
   regex matched anything with a single quote, including legitimate
   passwords like `O'Brien`. Since the goal of a honeypot is to
   maximise true positives without polluting the dataset, I tightened
   the regex to require additional context (`'--`, `' OR 1=1`,
   `UNION SELECT`, …) instead of just `'`. There is still a residual
   false-positive rate, but in a real product I would feed every
   match into a second-stage parser like libinjection.
2. **Brute force vs login attempt.** Telling them apart cleanly
   requires history, and my first naive approach kept *every* row
   in memory. I rewrote it to pull only the last 2 minutes of
   `(timestamp, ip)` from SQLite — small payload, indexed query, much
   nicer.
3. **Designing the dashboard.** Most "free" SOC dashboards I looked at
   are either ugly or massively over-engineered. I ended up writing
   the CSS by hand to get a dark, slightly neon look that still feels
   readable on a projector. This took longer than expected but I
   learned a lot about CSS variables and grid layouts in the process.

---

## 9. Future improvements

A few directions I would push if I had more time:

- **Proper SQLi detection.** Replace the regex pile with libinjection
  bindings (`pyinjection` / `libinjection`). Much higher precision,
  used by ModSecurity and Cloudflare.
- **Real-time updates via WebSocket.** The current 5-second polling
  works fine, but a WebSocket channel would feel more "SOC-grade".
- **Local GeoIP database.** Replacing `ip-api.com` with a MaxMind
  GeoLite2 file would make the project work fully offline, which
  matters for a closed lab.
- **Pluggable detectors.** A small loader that picks up every
  `*.py` file in `detectors/` and registers it as a rule. Lets me
  (or other students) add new rules without touching `honeypot.py`.
- **Attacker session reconstruction.** Group requests by IP +
  User-Agent + time window and replay them as a "session" in the UI.
  Great for storytelling during incident reviews.
- **Active response.** Optional `iptables` integration to drop traffic
  from IPs that cross a threshold — moving the project from passive
  honeypot to lightweight tarpit.

---

## 10. Conclusion

Building this project was a good way to put a lot of theoretical
material into practice in a single, end-to-end deliverable. I now
have:

- a clear understanding of the honeypot taxonomy and where this
  project sits within it;
- hands-on experience with Flask, SQLAlchemy, Chart.js, and Docker;
- a working pipeline that ingests requests, classifies them with a
  small set of detection rules, persists them, and visualizes them in
  a dashboard;
- a feel for the trade-offs between false positives, false negatives,
  and analyst fatigue.

The project is intentionally small. The point was not to ship
production software but to demonstrate that I can take a security idea
("watch what attackers try"), break it down into concrete components,
implement them cleanly, and explain every decision. The next logical
step — and the one I'd love to keep working on — is to harden the
detection (libinjection, real GeoIP, session reconstruction) and to
deploy it inside a small lab network to see what *real* internet
background noise looks like.

---

## 11. References

[1] L. Spitzner, *Honeypots: Tracking Hackers*. Addison-Wesley, 2002.

[2] N. Provos and T. Holz, *Virtual Honeypots: From Botnet Tracking to
    Intrusion Detection*. Addison-Wesley, 2007.

[3] OWASP Foundation, *OWASP Top 10*, 2021. https://owasp.org/www-project-top-ten/

[4] OWASP Foundation, *SQL Injection Prevention Cheat Sheet*.
    https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html

[5] The Honeynet Project. https://www.honeynet.org/

[6] Cowrie SSH/Telnet honeypot. https://github.com/cowrie/cowrie

[7] Conpot ICS/SCADA honeypot. https://github.com/mushorg/conpot

[8] MaxMind GeoLite2 free database.
    https://dev.maxmind.com/geoip/geolite2-free-geolocation-data
