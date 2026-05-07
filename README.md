# Web Honeypot Security Monitor

> Final-year cybersecurity student project — a Flask-based **web
> honeypot** that mimics a corporate admin login page, logs everything
> attackers try against it, and visualizes the captured activity on a
> SOC-style dashboard.

[![python](https://img.shields.io/badge/python-3.10%2B-3776ab.svg)]()
[![flask](https://img.shields.io/badge/flask-3.0-000000.svg)]()
[![status](https://img.shields.io/badge/status-academic%20project-green.svg)]()

The whole thing is intentionally lightweight. The goal is not to ship
production software but to demonstrate, end-to-end, how a honeypot can
be built, what kinds of attacks show up against an exposed web login,
and how a SOC analyst could visualize the resulting data.

> ⚠️ **Educational project — do not deploy publicly.** Run it inside an
> isolated VM (VirtualBox / VMware / KVM) on a local-only network, or
> behind a firewall on `127.0.0.1`. See [Security & ethics](#security--ethics).

---

## Table of contents

- [Demo](#demo)
- [What it does](#what-it-does)
- [Architecture](#architecture)
- [Project layout](#project-layout)
- [Quick start (Linux / Ubuntu)](#quick-start-linux--ubuntu)
- [Quick start (Docker)](#quick-start-docker)
- [Configuration (`.env`)](#configuration-env)
- [Testing the honeypot](#testing-the-honeypot)
- [Dashboard](#dashboard)
- [API endpoints](#api-endpoints)
- [Database schema](#database-schema)
- [Bonus features](#bonus-features)
- [Security & ethics](#security--ethics)
- [Future work](#future-work)
- [License](#license)

---

## Demo

The fake admin portal — looks like a normal corporate Single Sign-On
page (the bait):

`http://127.0.0.1:5000/`

The honeypot SOC dashboard — for the defender (you):

`http://127.0.0.1:5000/dashboard`

Place real screenshots inside `screenshots/` after running the project;
the report uses them in its `Results` chapter.

---

## What it does

The system has three moving parts:

1. **A fake admin login page** at `/`, `/login`, `/admin`, `/admin/login`.
   It uses a fictional company brand (Cygnus Networks) and looks like a
   real corporate portal, with realistic styling, error messages, and a
   helpdesk email. It accepts any credentials → always responds with
   *Invalid username or password*.
2. **A honeypot logger** that, on every request, runs a small attack
   classifier (`honeypot.py`) and persists the result to a SQLite
   database **and** to a plain-text log file (`logs/attacks.log`).
3. **A SOC-style monitoring dashboard** at `/dashboard` that pulls JSON
   from `/api/stats` and `/api/logs` to display KPIs, charts (Chart.js),
   recent activity and a top-attackers list. The dashboard supports
   filtering by IP / attack type, CSV export, pause / resume, and
   auto-refresh every 5 seconds.

### Detected attack categories

| Category               | How it's matched                                                |
| ---------------------- | --------------------------------------------------------------- |
| `SQL_INJECTION`        | Regex on submitted username / password / path (e.g. `' OR 1=1`) |
| `DIRECTORY_TRAVERSAL`  | Regex on the path (`../`, `%2e%2e/`, `/etc/passwd`, …)          |
| `SENSITIVE_PATH`       | Match against a known list (`/.env`, `/wp-login.php`, …)        |
| `SCANNER`              | User-Agent fingerprint (`sqlmap`, `nikto`, `nuclei`, …)         |
| `BRUTE_FORCE`          | ≥ 4 login attempts from the same IP within 60s                  |
| `LOGIN_ATTEMPT`        | Any other credential submission                                 |
| `ADMIN_SCAN`           | Catch-all for random admin/recon paths                          |

The matching rules live in `honeypot.py` and are deliberately readable
so they can be discussed during the project defense.

---

## Architecture

```
                ┌────────────────┐
   Attacker ──▶ │  Fake admin    │  (Flask routes: /, /login, /admin, …)
                │  login page    │
                └──────┬─────────┘
                       │ form / path data
                       ▼
                ┌────────────────┐
                │  Classifier    │  honeypot.py
                │  (regex + UA)  │
                └──────┬─────────┘
                       │ AttackLog row
                       ▼
                ┌────────────────┐        ┌─────────────────┐
                │  SQLite DB     │ ──────▶│  /api/stats     │
                │  + text log    │        │  /api/logs      │
                └────────────────┘        │  /api/export.csv│
                                          └────────┬────────┘
                                                   │ JSON / CSV
                                                   ▼
                                          ┌─────────────────┐
                                          │  SOC Dashboard  │
                                          │  (HTML + JS +   │
                                          │   Chart.js)     │
                                          └─────────────────┘
```

---

## Project layout

```
web-honeypot-security-monitor/
├── app.py                  # Flask app, routes, glue
├── models.py               # SQLAlchemy AttackLog model
├── honeypot.py             # Regex / UA / brute-force detection rules
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── .env.example            # copy to .env and tweak
│
├── templates/
│   ├── index.html          # fake admin login page
│   └── dashboard.html      # SOC monitoring dashboard
│
├── static/
│   ├── style.css           # shared dark theme
│   └── dashboard.js        # vanilla JS + Chart.js
│
├── tools/
│   └── simulate_attacks.sh # curl-based "self-attack" script
│
├── logs/                   # plain-text attack log lives here
├── screenshots/            # for the report
└── report/                 # written project report
```

---

## Quick start (Linux / Ubuntu)

Tested on Ubuntu 22.04 / 24.04 with Python 3.10 and 3.12.

```bash
# 1. clone (or download the project folder)
git clone https://github.com/ganar19/web-honeypot-security-monitor.git
cd web-honeypot-security-monitor

# 2. create + activate a virtualenv
python3 -m venv .venv
source .venv/bin/activate

# 3. install the deps
pip install -r requirements.txt

# 4. copy the env template
cp .env.example .env
# (optionally edit .env to enable GeoIP, dashboard auth, telegram alerts…)

# 5. run the honeypot
python app.py
#   * Running on http://127.0.0.1:5000
```

Open two browser tabs:

- `http://127.0.0.1:5000/` — the bait (fake admin portal)
- `http://127.0.0.1:5000/dashboard` — your SOC dashboard

Then run the attack simulator from another terminal:

```bash
./tools/simulate_attacks.sh
```

The dashboard should populate within a few seconds.

---

## Quick start (Docker)

If you'd rather containerize it (recommended for the demo VM):

```bash
docker compose up --build
# dashboard: http://127.0.0.1:5000/dashboard
```

The compose file binds the port to `127.0.0.1` only on purpose — the
container is **not** reachable from outside the host.

---

## Configuration (`.env`)

All knobs are environment variables. A `.env.example` is provided.

| Variable           | Default                       | Purpose                                              |
| ------------------ | ----------------------------- | ---------------------------------------------------- |
| `HONEYPOT_DB`      | `sqlite:///honeypot.db`       | SQLAlchemy URL for the database                       |
| `HONEYPOT_SECRET`  | `change-me-in-production`     | Flask session secret (only used for flash messages)   |
| `HOST`             | `127.0.0.1`                   | Bind address — keep on loopback                       |
| `PORT`             | `5000`                        | TCP port                                              |
| `FLASK_DEBUG`      | `0`                           | Enable Flask debugger (never `1` for the demo)        |
| `DASHBOARD_USER`   | _(unset)_                     | If set with `DASHBOARD_PASS`, dashboard requires HTTP basic auth |
| `DASHBOARD_PASS`   | _(unset)_                     | See above                                            |
| `ENABLE_GEOIP`     | `0`                           | `1` enables GeoIP enrichment via ip-api.com           |
| `TELEGRAM_TOKEN`   | _(unset)_                     | Bot token for Telegram alerts                         |
| `TELEGRAM_CHAT_ID` | _(unset)_                     | Chat ID receiving alerts                              |

> When `DASHBOARD_USER` / `DASHBOARD_PASS` are not set, the dashboard is
> open. The app prints a warning at startup. This is fine for an
> isolated lab VM — set both in any other environment.

---

## Testing the honeypot

There are two ways to drive traffic at the honeypot.

### Option A — the bundled simulation script

Hit it from your VM with:

```bash
./tools/simulate_attacks.sh                    # → http://127.0.0.1:5000
./tools/simulate_attacks.sh http://lab-vm:5000 # → custom target
```

It runs through six categories:

1. brute force (6 quick logins from the same IP)
2. SQL injection on the login form
3. directory traversal in URLs
4. sensitive file probing (`/.env`, `/wp-login.php`, …)
5. scanner User-Agent fingerprints (`sqlmap`, `nikto`)
6. random admin path enumeration

### Option B — manual `curl` examples

Brute force:

```bash
for i in $(seq 1 6); do
  curl -s -o /dev/null -X POST http://127.0.0.1:5000/login \
    --data "username=admin&password=hunter${i}"
done
```

SQL injection on the login form:

```bash
curl -s -o /dev/null -X POST http://127.0.0.1:5000/login \
  --data "username=admin'--&password=anything"
```

Directory traversal:

```bash
curl -s -o /dev/null \
  "http://127.0.0.1:5000/files?name=../../../../etc/passwd"
```

Sensitive file scan:

```bash
curl -s -o /dev/null http://127.0.0.1:5000/.env
curl -s -o /dev/null http://127.0.0.1:5000/wp-login.php
```

Scanner fingerprint:

```bash
curl -s -o /dev/null -A "sqlmap/1.7" http://127.0.0.1:5000/admin
```

Each request shows up on the dashboard within ~5 seconds (or hit
*refresh*).

---

## Dashboard

`/dashboard` shows:

- four KPI cards: total attacks, unique IPs, SQL injections, brute-force events
- bar chart of attacks by category
- 24-hour timeline (line chart)
- top 10 attacker IPs (with country if GeoIP is enabled)
- live recent-attacks table (filterable by IP and attack type)
- buttons: refresh, pause / resume, export CSV

Auto-refresh runs every 5 seconds and is paused automatically when the
browser tab is hidden.

---

## API endpoints

All endpoints respect the optional dashboard HTTP basic auth.

### `GET /api/stats`

```json
{
  "total": 42,
  "unique_ips": 7,
  "sqli": 5,
  "brute_force": 1,
  "by_type": {
    "SQL_INJECTION": 5,
    "BRUTE_FORCE": 1,
    "DIRECTORY_TRAVERSAL": 3,
    "SENSITIVE_PATH": 12,
    "SCANNER": 2,
    "LOGIN_ATTEMPT": 14,
    "ADMIN_SCAN": 5
  },
  "top_ips": [
    {"ip": "10.0.0.4", "country": null, "count": 18}
  ],
  "timeline": [
    {"hour": "13:00", "count": 0},
    {"hour": "14:00", "count": 12}
  ]
}
```

### `GET /api/logs?limit=100&type=SQL_INJECTION&ip=10.0.0`

Returns an array of attack rows ordered by most recent.

```json
[
  {
    "id": 17,
    "ip": "10.0.0.4",
    "username": "admin'--",
    "password": "anything",
    "user_agent": "curl/8.5.0",
    "timestamp": "2024-04-12T18:42:11Z",
    "attack_type": "SQL_INJECTION",
    "path": "/login",
    "country": null,
    "city": null
  }
]
```

### `GET /api/export.csv`

Downloads the full log as a CSV — convenient for the report appendix.

---

## Database schema

Single table, kept simple on purpose:

```text
attack_log
├── id            INTEGER PRIMARY KEY
├── ip_address    VARCHAR(64)   indexed
├── username      VARCHAR(128)
├── password      VARCHAR(256)
├── user_agent    VARCHAR(512)
├── timestamp     DATETIME      indexed   (UTC)
├── attack_type   VARCHAR(64)   indexed
├── path          VARCHAR(512)
├── country       VARCHAR(64)             (only if GeoIP enabled)
└── city          VARCHAR(128)            (only if GeoIP enabled)
```

You can poke at it directly with `sqlite3 honeypot.db`.

---

## Bonus features

- **CSV export** — `/api/export.csv` dumps every row.
- **GeoIP enrichment** — set `ENABLE_GEOIP=1` and the country / city
  columns are filled via `ip-api.com` (no API key required for low
  traffic). Cached in memory per IP to keep the upstream API happy.
- **Telegram alerts** — set `TELEGRAM_TOKEN` and `TELEGRAM_CHAT_ID` and
  the honeypot will DM you whenever a `SQL_INJECTION`, `BRUTE_FORCE` or
  `DIRECTORY_TRAVERSAL` event lands.
- **Dashboard auth** — set `DASHBOARD_USER` and `DASHBOARD_PASS` to put
  the dashboard behind HTTP basic auth.
- **Docker support** — `docker compose up --build`, port bound to
  `127.0.0.1` only by default, persistent volume for the SQLite DB.
- **Search / filter** — IP substring + attack-type dropdown on the
  recent-attacks table (server-side filtering on `/api/logs`).

---

## Security & ethics

This project is intended **only** for educational and defensive use:

- Run it **inside an isolated VM** (VirtualBox / VMware / KVM, or a
  small `docker compose` stack), on a host network you control.
- **Do not expose it on the public internet.** Even though the app does
  nothing dangerous itself, exposing it publicly may attract real
  attackers, generate noisy traffic, and may be against your hosting
  provider's terms of service.
- The bind address defaults to `127.0.0.1`. The Docker port mapping is
  also pinned to `127.0.0.1` on purpose.
- Captured credentials are stored as-is. **Never** test the honeypot
  with credentials you actually use anywhere else.
- Only run the simulation script (`tools/simulate_attacks.sh`) against
  your own honeypot.
- The fake company name (Cygnus Networks) is fictional; do not use a
  real organization's branding for the bait.

This project is for learning. Use responsibly.

---

## Future work

- Distinguish between credential stuffing and brute force more
  precisely (e.g. burst vs slow-and-low).
- Persist attacker session fingerprints (TLS / JA3, header order).
- Replace ip-api.com with a local MaxMind GeoLite2 DB for offline use.
- Add a small WebSocket channel so the dashboard updates in real time
  without polling.
- Pluggable detectors (drop a `.py` file in `detectors/` and it gets
  picked up automatically).
- Optional `fail2ban`-style auto-blocking via `iptables` when an IP
  crosses a threshold.

---

## License

Released for academic use. Please credit the original repository if you
reuse parts of this code in your own coursework.
