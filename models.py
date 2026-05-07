"""
models.py
---------
Database models for the honeypot.

I kept the schema small on purpose: one table is enough to support the
dashboard and the report. If I ever extend this project I would split
the user-agent string into a separate table to save storage, but for a
student demo a single fat table is way easier to query.
"""

from datetime import datetime

from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class AttackLog(db.Model):
    """One row per suspicious request hitting the fake admin portal."""

    __tablename__ = "attack_log"

    id = db.Column(db.Integer, primary_key=True)

    # network info
    ip_address = db.Column(db.String(64), nullable=False, index=True)
    user_agent = db.Column(db.String(512))

    # what they tried
    username = db.Column(db.String(128))
    password = db.Column(db.String(256))
    path = db.Column(db.String(512))

    # classification + when
    attack_type = db.Column(db.String(64), nullable=False, index=True)
    timestamp = db.Column(db.DateTime, default=datetime.utcnow, index=True)

    # optional GeoIP enrichment (filled in only if ENABLE_GEOIP=1)
    country = db.Column(db.String(64))
    city = db.Column(db.String(128))

    def to_dict(self):
        # keys are kept short so the dashboard JSON stays small
        return {
            "id": self.id,
            "ip": self.ip_address,
            "username": self.username,
            "password": self.password,
            "user_agent": self.user_agent,
            "timestamp": self.timestamp.isoformat() + "Z",
            "attack_type": self.attack_type,
            "path": self.path,
            "country": self.country,
            "city": self.city,
        }

    def __repr__(self):
        return f"<AttackLog {self.attack_type} from {self.ip_address}>"
