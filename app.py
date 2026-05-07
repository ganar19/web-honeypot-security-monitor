"""
Web Honeypot Security Monitor — main Flask application.

This file glues together:
    * the fake "Cygnus Networks" admin login page (the bait)
    * the honeypot logger that records every suspicious request
    * the SOC-style dashboard that shows the captured data

Educational project — DO NOT expose this on a public network.
Run inside an isolated VM (VirtualBox / VMware / Docker) only.
"""

import csv
import io
import logging
import os
from datetime import datetime, timedelta
from functools import wraps

from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    flash,
    jsonify,
    render_template,
    request,
)

from honeypot import BRUTE_FORCE_WINDOW, classify_attack
from models import AttackLog, db

# ---------------------------------------------------------------------------
# App / config
# ---------------------------------------------------------------------------

# Load .env if present (handy when running outside Docker)
load_dotenv()

APP_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(APP_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = os.environ.get(
    "HONEYPOT_DB", "sqlite:///" + os.path.join(APP_DIR, "honeypot.db")
)
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
app.secret_key = os.environ.get("HONEYPOT_SECRET", "change-me-in-production")

db.init_app(app)

# Plain text log file — useful as a fallback when the dashboard is closed
# or when I want to grep things from the terminal during the demo.
file_logger = logging.getLogger("honeypot")
file_logger.setLevel(logging.INFO)
_handler = logging.FileHandler(os.path.join(LOG_DIR, "attacks.log"))
_handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
file_logger.addHandler(_handler)


with app.app_context():
    db.create_all()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _real_ip():
    """Return the client IP, honoring X-Forwarded-For if behind a proxy."""
    fwd = request.headers.get("X-Forwarded-For")
    if fwd:
        # X-F-F can be a chain of IPs, the first one is the real client
        return fwd.split(",")[0].strip()
    return request.remote_addr or "0.0.0.0"


def _recent_attempts(seconds=BRUTE_FORCE_WINDOW * 2):
    """Pull the last few minutes of (timestamp, ip) so we can detect bursts."""
    since = datetime.utcnow() - timedelta(seconds=seconds)
    rows = (
        db.session.query(AttackLog.timestamp, AttackLog.ip_address)
        .filter(AttackLog.timestamp >= since)
        .all()
    )
    return rows


# Tiny in-memory cache so we don't hit the GeoIP API on every single request.
_geo_cache = {}


def _geo_lookup(ip):
    """Best-effort GeoIP lookup using ip-api.com. Disabled by default."""
    if os.environ.get("ENABLE_GEOIP", "0") != "1":
        return None, None
    if ip in _geo_cache:
        return _geo_cache[ip]
    try:
        import requests  # imported locally to keep cold start fast

        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=2)
        data = r.json()
        if data.get("status") == "success":
            res = (data.get("country"), data.get("city"))
            _geo_cache[ip] = res
            return res
    except Exception:
        # GeoIP is best effort — never let it break the honeypot
        pass
    _geo_cache[ip] = (None, None)
    return None, None


def _maybe_send_telegram(log):
    """If TELEGRAM_TOKEN + TELEGRAM_CHAT_ID are set, fire a Telegram alert."""
    token = os.environ.get("TELEGRAM_TOKEN")
    chat_id = os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat_id:
        return
    # only alert on noisy / dangerous categories, otherwise the chat would explode
    if log.attack_type not in ("SQL_INJECTION", "BRUTE_FORCE", "DIRECTORY_TRAVERSAL"):
        return
    try:
        import requests

        msg = (
            f"[honeypot] {log.attack_type}\n"
            f"IP: {log.ip_address}\n"
            f"Path: {log.path}\n"
            f"User: {log.username}"
        )
        requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            data={"chat_id": chat_id, "text": msg},
            timeout=3,
        )
    except Exception:
        # alerts are best-effort
        pass


def _record(attack_type, username=None, password=None, path=None):
    """Persist an attack event to both the DB and the text log."""
    ip = _real_ip()
    ua = (request.headers.get("User-Agent", "") or "")[:500]
    country, city = _geo_lookup(ip)

    log = AttackLog(
        ip_address=ip,
        username=(username or "")[:128],
        password=(password or "")[:256],
        user_agent=ua,
        attack_type=attack_type,
        path=(path or request.path)[:500],
        country=country,
        city=city,
    )
    db.session.add(log)
    db.session.commit()

    file_logger.info(
        "%s ip=%s ua=%r path=%s user=%s pass=%s",
        attack_type,
        ip,
        ua,
        log.path,
        log.username,
        log.password,
    )

    _maybe_send_telegram(log)
    return log


def _classify_request(username="", password="", path=None):
    return classify_attack(
        path=path or request.path,
        username=username,
        password=password,
        user_agent=request.headers.get("User-Agent", ""),
        recent_logs=_recent_attempts(),
        ip=_real_ip(),
    )


# ---------------------------------------------------------------------------
# Dashboard auth (HTTP basic, optional)
# ---------------------------------------------------------------------------

def _check_dashboard_auth():
    user = os.environ.get("DASHBOARD_USER")
    pwd = os.environ.get("DASHBOARD_PASS")
    if not user or not pwd:
        # No creds configured -> dashboard is open. The README warns about this.
        return True
    auth = request.authorization
    return bool(auth and auth.username == user and auth.password == pwd)


def dashboard_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not _check_dashboard_auth():
            return Response(
                "Authentication required.",
                401,
                {"WWW-Authenticate": 'Basic realm="SOC Dashboard"'},
            )
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Public (fake) routes — these are the bait
# ---------------------------------------------------------------------------

@app.route("/", methods=["GET", "POST"])
@app.route("/login", methods=["GET", "POST"])
@app.route("/admin", methods=["GET", "POST"])
@app.route("/admin/login", methods=["GET", "POST"])
def fake_login():
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        attack_type = _classify_request(username=username, password=password)
        _record(attack_type, username=username, password=password)

        # Always reject — the trap is sticky on purpose.
        flash("Invalid username or password. This portal is monitored.", "error")
        return render_template("index.html"), 401

    # GET — if the path looks like an admin probe, log the recon too.
    if request.path not in ("/", "/login"):
        atk = _classify_request()
        if atk in ("ADMIN_SCAN", "SENSITIVE_PATH", "SCANNER"):
            _record(atk)

    return render_template("index.html")


# Realistic decoys: return 404 so the attacker thinks the file just isn't there,
# but record the attempt for the dashboard.
@app.route("/wp-login.php", methods=["GET", "POST"])
@app.route("/wp-admin/", methods=["GET"])
@app.route("/phpmyadmin/", methods=["GET"])
@app.route("/.env", methods=["GET"])
@app.route("/.git/config", methods=["GET"])
@app.route("/config.php", methods=["GET"])
@app.route("/server-status", methods=["GET"])
@app.route("/xmlrpc.php", methods=["GET", "POST"])
def sensitive_decoy():
    _record(_classify_request())
    return Response("Not Found", status=404)


@app.route("/favicon.ico")
def favicon():
    # silence the noise — every browser asks for this
    return Response(status=204)


# ---------------------------------------------------------------------------
# Dashboard + APIs
# ---------------------------------------------------------------------------

@app.route("/dashboard")
@dashboard_required
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/stats")
@dashboard_required
def api_stats():
    """Aggregate numbers used by the dashboard cards + charts."""
    total = db.session.query(AttackLog).count()
    unique_ips = db.session.query(AttackLog.ip_address).distinct().count()

    def _count(t):
        return db.session.query(AttackLog).filter_by(attack_type=t).count()

    by_type = {
        "SQL_INJECTION": _count("SQL_INJECTION"),
        "BRUTE_FORCE": _count("BRUTE_FORCE"),
        "DIRECTORY_TRAVERSAL": _count("DIRECTORY_TRAVERSAL"),
        "SENSITIVE_PATH": _count("SENSITIVE_PATH"),
        "SCANNER": _count("SCANNER"),
        "LOGIN_ATTEMPT": _count("LOGIN_ATTEMPT"),
        "ADMIN_SCAN": _count("ADMIN_SCAN"),
    }

    # top 10 noisiest IPs
    top_rows = (
        db.session.query(
            AttackLog.ip_address,
            AttackLog.country,
            db.func.count(AttackLog.id),
        )
        .group_by(AttackLog.ip_address, AttackLog.country)
        .order_by(db.func.count(AttackLog.id).desc())
        .limit(10)
        .all()
    )
    top_ips = [
        {"ip": ip, "country": country, "count": c}
        for ip, country, c in top_rows
    ]

    # last 24h timeline (per hour) — used for the small line chart
    since = datetime.utcnow() - timedelta(hours=24)
    timeline = []
    for h in range(24):
        start = since + timedelta(hours=h)
        end = start + timedelta(hours=1)
        c = (
            db.session.query(AttackLog)
            .filter(AttackLog.timestamp >= start, AttackLog.timestamp < end)
            .count()
        )
        timeline.append({"hour": start.strftime("%H:00"), "count": c})

    return jsonify(
        {
            "total": total,
            "unique_ips": unique_ips,
            "sqli": by_type["SQL_INJECTION"],
            "brute_force": by_type["BRUTE_FORCE"],
            "by_type": by_type,
            "top_ips": top_ips,
            "timeline": timeline,
        }
    )


@app.route("/api/logs")
@dashboard_required
def api_logs():
    """Recent attack rows, with optional type/IP filters."""
    try:
        limit = min(int(request.args.get("limit", 100)), 1000)
    except ValueError:
        limit = 100

    atk_type = request.args.get("type")
    ip = request.args.get("ip")

    q = db.session.query(AttackLog)
    if atk_type:
        q = q.filter(AttackLog.attack_type == atk_type)
    if ip:
        q = q.filter(AttackLog.ip_address.like(f"%{ip}%"))

    rows = q.order_by(AttackLog.timestamp.desc()).limit(limit).all()
    return jsonify([r.to_dict() for r in rows])


@app.route("/api/export.csv")
@dashboard_required
def api_export_csv():
    """Download the full log as CSV — useful for the report appendix."""
    rows = db.session.query(AttackLog).order_by(AttackLog.timestamp.desc()).all()
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(
        [
            "id",
            "timestamp",
            "ip",
            "country",
            "city",
            "attack_type",
            "path",
            "username",
            "password",
            "user_agent",
        ]
    )
    for r in rows:
        w.writerow(
            [
                r.id,
                r.timestamp.isoformat(),
                r.ip_address,
                r.country,
                r.city,
                r.attack_type,
                r.path,
                r.username,
                r.password,
                r.user_agent,
            ]
        )
    return Response(
        out.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=honeypot_logs.csv"},
    )


# ---------------------------------------------------------------------------
# Catch-all — anything else hitting the server is recon noise
# ---------------------------------------------------------------------------

@app.route("/<path:path>", methods=["GET", "POST"])
def catch_all(path):
    # don't accidentally swallow internal endpoints
    if path.startswith(("api/", "static/")) or path == "dashboard":
        abort(404)
    atk = _classify_request()
    _record(atk)
    return Response("Not Found", status=404)


# ---------------------------------------------------------------------------
# Entrypoint
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Default to localhost — never accidentally bind 0.0.0.0 in dev.
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "5000"))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"

    if not os.environ.get("DASHBOARD_USER"):
        print(
            "[!] DASHBOARD_USER / DASHBOARD_PASS are not set — the /dashboard "
            "endpoint is OPEN. Set them in .env before exposing the app."
        )

    app.run(host=host, port=port, debug=debug)
