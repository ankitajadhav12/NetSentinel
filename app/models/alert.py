from datetime import datetime, timezone
from app import db


class DetectionRule(db.Model):
    __tablename__ = "detection_rules"

    id = db.Column(db.Integer, primary_key=True)
    rule_key = db.Column(db.String(64), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(48), nullable=False)
    description = db.Column(db.Text, nullable=False)
    threshold_count = db.Column(db.Integer, nullable=False)
    time_window_seconds = db.Column(db.Integer, nullable=False)
    severity = db.Column(db.String(16), nullable=False)
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    updated_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class SecurityAlert(db.Model):
    __tablename__ = "security_alerts"

    id = db.Column(db.Integer, primary_key=True)
    rule_id = db.Column(db.Integer, db.ForeignKey("detection_rules.id", ondelete="SET NULL"), nullable=True)
    rule_name = db.Column(db.String(120), nullable=False)
    category = db.Column(db.String(48), nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    destination_ip = db.Column(db.String(45), nullable=True)
    severity = db.Column(db.String(16), nullable=False, index=True)
    status = db.Column(db.String(16), nullable=False, default="OPEN", index=True)
    title = db.Column(db.String(255), nullable=False)
    description = db.Column(db.Text, nullable=False)
    evidence_json = db.Column(db.Text, nullable=False)
    recommended_action = db.Column(db.Text, nullable=False)
    event_count = db.Column(db.Integer, nullable=False, default=1)
    first_seen = db.Column(db.DateTime, nullable=False)
    last_seen = db.Column(db.DateTime, nullable=False)
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    resolved_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    notes = db.relationship("InvestigationNote", backref="alert", cascade="all, delete-orphan", lazy=True)


class SuspiciousIP(db.Model):
    __tablename__ = "suspicious_ips"

    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(45), unique=True, nullable=False)
    ip_type = db.Column(db.String(16), nullable=False)
    risk_score = db.Column(db.Integer, nullable=False, default=0)
    total_events = db.Column(db.Integer, nullable=False, default=0)
    alert_count = db.Column(db.Integer, nullable=False, default=0)
    first_seen = db.Column(db.DateTime, nullable=False)
    last_seen = db.Column(db.DateTime, nullable=False)
    notes = db.Column(db.String(500), nullable=True)
    is_blocked = db.Column(db.Boolean, nullable=False, default=False)


class InvestigationNote(db.Model):
    __tablename__ = "investigation_notes"

    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey("security_alerts.id", ondelete="CASCADE"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    author_name = db.Column(db.String(32), nullable=False)
    note = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))
