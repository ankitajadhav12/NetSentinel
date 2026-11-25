from datetime import datetime, timezone
from app import db


class UploadedFile(db.Model):
    __tablename__ = "uploaded_files"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    original_filename = db.Column(db.String(255), nullable=False)
    stored_filename = db.Column(db.String(255), nullable=False)
    file_format = db.Column(db.String(16), nullable=False)
    file_size_bytes = db.Column(db.Integer, nullable=False)
    total_records = db.Column(db.Integer, nullable=False, default=0)
    parsed_records = db.Column(db.Integer, nullable=False, default=0)
    malformed_records = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(32), nullable=False, default="PROCESSED")
    uploaded_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))

    events = db.relationship("NetworkEvent", backref="source_file", lazy=True)


class NetworkEvent(db.Model):
    __tablename__ = "network_events"

    id = db.Column(db.Integer, primary_key=True)
    file_id = db.Column(db.Integer, db.ForeignKey("uploaded_files.id", ondelete="SET NULL"), nullable=True)
    timestamp = db.Column(db.DateTime, nullable=False, index=True)
    source_ip = db.Column(db.String(45), nullable=False, index=True)
    destination_ip = db.Column(db.String(45), nullable=False, index=True)
    source_port = db.Column(db.Integer, nullable=True)
    destination_port = db.Column(db.Integer, nullable=True)
    protocol = db.Column(db.String(16), nullable=False, index=True)
    http_method = db.Column(db.String(12), nullable=True)
    status_code = db.Column(db.Integer, nullable=True)
    bytes_transferred = db.Column(db.Integer, nullable=False, default=0)
    direction = db.Column(db.String(16), nullable=False, default="INBOUND")
    action = db.Column(db.String(24), nullable=False, default="ALLOW")
    is_simulated = db.Column(db.Boolean, nullable=False, default=False, index=True)
    raw_summary = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, nullable=False, default=lambda: datetime.now(timezone.utc))


class TrafficStatistic(db.Model):
    __tablename__ = "traffic_statistics"

    id = db.Column(db.Integer, primary_key=True)
    bucket_time = db.Column(db.DateTime, nullable=False)
    total_events = db.Column(db.Integer, nullable=False, default=0)
    total_bytes = db.Column(db.Integer, nullable=False, default=0)
    tcp_count = db.Column(db.Integer, nullable=False, default=0)
    udp_count = db.Column(db.Integer, nullable=False, default=0)
    icmp_count = db.Column(db.Integer, nullable=False, default=0)
    http_count = db.Column(db.Integer, nullable=False, default=0)
    alert_count = db.Column(db.Integer, nullable=False, default=0)
    is_simulated = db.Column(db.Boolean, nullable=False, default=False)
