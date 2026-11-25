import os
from datetime import datetime, timezone
from flask import Blueprint, current_app, flash, redirect, render_template, request, send_file, url_for
from flask_login import current_user, login_required
import io
from app import db
from app.models import (
    AuditLog,
    DetectionRule,
    InvestigationNote,
    NetworkEvent,
    SecurityAlert,
    SuspiciousIP,
    UploadedFile,
    User,
    log_audit_event,
)
from app.services.detection_engine import run_detection_engine
from app.services.ip_analyzer import build_ip_profile
from app.services.log_analyzer import parse_log_payload
from app.services.report_generator import build_security_pdf
from app.utils.decorators import admin_required
from app.utils.validators import safe_upload_names, validate_ip_address, validate_upload

main_bp = Blueprint("main", __name__)


@main_bp.route("/")
def landing():
    return render_template("landing.html")


@main_bp.route("/dashboard")
@login_required
def dashboard():
    total_events = NetworkEvent.query.count()
    total_threats = SecurityAlert.query.count()
    critical_alerts = SecurityAlert.query.filter(SecurityAlert.severity == "CRITICAL", SecurityAlert.status != "RESOLVED").count()
    high_alerts = SecurityAlert.query.filter(SecurityAlert.severity == "HIGH", SecurityAlert.status != "RESOLVED").count()
    suspicious_ips = SuspiciousIP.query.count()
    total_bytes = db.session.query(db.func.coalesce(db.func.sum(NetworkEvent.bytes_transferred), 0)).scalar() or 0
    recent_events = NetworkEvent.query.order_by(NetworkEvent.id.desc()).limit(10).all()
    recent_alerts = SecurityAlert.query.order_by(SecurityAlert.id.desc()).limit(8).all()
    return render_template(
        "dashboard.html",
        kpis={
            "total_events": total_events,
            "total_threats": total_threats,
            "critical_alerts": critical_alerts,
            "high_alerts": high_alerts,
            "suspicious_ips": suspicious_ips,
            "total_bytes": total_bytes,
        },
        recent_events=recent_events,
        recent_alerts=recent_alerts,
    )


@main_bp.route("/monitoring")
@login_required
def monitoring():
    events = NetworkEvent.query.order_by(NetworkEvent.id.desc()).limit(25).all()
    return render_template("monitoring.html", events=events)


@main_bp.route("/logs", methods=["GET", "POST"])
@login_required
def log_analyzer():
    parse_summary = None
    if request.method == "POST":
        uploaded = request.files.get("logfile")
        if not uploaded:
            flash("No log file selected.", "danger")
            return redirect(url_for("main.log_analyzer"))

        raw_bytes = uploaded.read()
        err = validate_upload(
            uploaded.filename or "",
            len(raw_bytes),
            current_app.config["ALLOWED_EXTENSIONS"],
            current_app.config["MAX_CONTENT_LENGTH"],
        )
        if err:
            flash(err, "danger")
            return redirect(url_for("main.log_analyzer"))

        safe_orig, stored_name, ext = safe_upload_names(uploaded.filename or "upload.log")
        fmt = "CSV" if ext == "csv" else "JSON" if ext == "json" else "TEXT"
        parse_summary = parse_log_payload(raw_bytes.decode("utf-8", errors="replace"), fmt)

        file_record = UploadedFile(
            user_id=current_user.id,
            original_filename=safe_orig,
            stored_filename=stored_name,
            file_format=fmt,
            file_size_bytes=len(raw_bytes),
            total_records=parse_summary["total_records"],
            parsed_records=parse_summary["parsed_records"],
            malformed_records=parse_summary["malformed_records"],
            status="PROCESSED" if parse_summary["parsed_records"] > 0 else "NO_VALID_RECORDS",
        )
        db.session.add(file_record)
        db.session.flush()

        for ev in parse_summary["events"]:
            db.session.add(NetworkEvent(file_id=file_record.id, is_simulated=False, **ev))
        db.session.commit()

        detection = run_detection_engine()
        log_audit_event(
            current_user.id,
            current_user.username,
            "LOG_FILE_ANALYZED",
            "uploaded_file",
            file_record.id,
            f"Uploaded {safe_orig}: {parse_summary['parsed_records']} parsed, {parse_summary['malformed_records']} malformed.",
            request.remote_addr,
        )
        flash(
            f"Parsed {parse_summary['parsed_records']} records; created {detection['alerts_created']} new alerts.",
            "success",
        )

    uploads = UploadedFile.query.order_by(UploadedFile.id.desc()).limit(20).all()
    return render_template("log_analyzer.html", uploads=uploads, parse_summary=parse_summary)


@main_bp.route("/threats", methods=["GET", "POST"])
@login_required
def threat_detection():
    if request.method == "POST":
        if request.form.get("action") == "run_scan":
            summary = run_detection_engine()
            log_audit_event(current_user.id, current_user.username, "DETECTION_SCAN", "engine", None, str(summary), request.remote_addr)
            flash(f"Scan complete: {summary['alerts_created']} created, {summary['alerts_updated']} updated.", "success")
        elif request.form.get("action") == "update_rule" and current_user.is_admin():
            rule = db.session.get(DetectionRule, int(request.form.get("rule_id", 0)))
            if rule:
                rule.threshold_count = max(1, int(request.form.get("threshold_count", rule.threshold_count)))
                rule.time_window_seconds = max(5, int(request.form.get("time_window_seconds", rule.time_window_seconds)))
                rule.severity = request.form.get("severity", rule.severity)
                rule.enabled = request.form.get("enabled") == "on"
                db.session.commit()
                log_audit_event(current_user.id, current_user.username, "RULE_UPDATED", "detection_rule", rule.id, f"Updated {rule.rule_key}", request.remote_addr)
                flash(f"Updated rule '{rule.name}'.", "success")

    rules = DetectionRule.query.order_by(DetectionRule.id.asc()).all()
    return render_template("threat_detection.html", rules=rules)


@main_bp.route("/alerts", methods=["GET", "POST"])
@login_required
def alerts():
    if request.method == "POST":
        alert_id = int(request.form.get("alert_id", 0))
        alert = db.session.get(SecurityAlert, alert_id)
        if alert:
            action = request.form.get("action")
            if action in {"INVESTIGATING", "RESOLVED"}:
                alert.status = action
                alert.assigned_to = current_user.id
                alert.resolved_at = datetime.now(timezone.utc) if action == "RESOLVED" else None
                db.session.commit()
                log_audit_event(current_user.id, current_user.username, "ALERT_STATUS_CHANGED", "security_alert", alert.id, f"Set to {action}", request.remote_addr)
            elif action == "add_note":
                note_text = (request.form.get("note") or "").strip()
                if note_text:
                    db.session.add(InvestigationNote(alert_id=alert.id, user_id=current_user.id, author_name=current_user.username, note=note_text))
                    db.session.commit()
                    log_audit_event(current_user.id, current_user.username, "ALERT_NOTE_ADDED", "security_alert", alert.id, "Added investigation note", request.remote_addr)

    q = (request.args.get("q") or "").strip()
    sev = (request.args.get("severity") or "").strip()
    status = (request.args.get("status") or "").strip()
    query = SecurityAlert.query
    if q:
        query = query.filter((SecurityAlert.source_ip.contains(q)) | (SecurityAlert.title.contains(q)))
    if sev in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
        query = query.filter_by(severity=sev)
    if status in {"OPEN", "INVESTIGATING", "RESOLVED"}:
        query = query.filter_by(status=status)

    alert_list = query.order_by(SecurityAlert.id.desc()).limit(100).all()
    return render_template("alerts.html", alerts=alert_list)


@main_bp.route("/ip-intelligence")
@login_required
def ip_intelligence():
    target_ip = (request.args.get("ip") or "").strip()
    profile = None
    if target_ip:
        if validate_ip_address(target_ip):
            events = NetworkEvent.query.filter((NetworkEvent.source_ip == target_ip) | (NetworkEvent.destination_ip == target_ip)).all()
            alerts = SecurityAlert.query.filter((SecurityAlert.source_ip == target_ip) | (SecurityAlert.destination_ip == target_ip)).all()
            sus = SuspiciousIP.query.filter_by(ip_address=target_ip).first()
            profile = build_ip_profile(target_ip, events, alerts, sus)
        else:
            flash("Invalid IPv4 or IPv6 address.", "danger")

    suspicious = SuspiciousIP.query.order_by(SuspiciousIP.risk_score.desc()).limit(50).all()
    return render_template("ip_intel.html", profile=profile, suspicious=suspicious, query_ip=target_ip)


@main_bp.route("/network-visualization")
@login_required
def network_graph():
    return render_template("network_graph.html")


@main_bp.route("/analytics")
@login_required
def analytics():
    return render_template("analytics.html")


@main_bp.route("/reports", methods=["GET", "POST"])
@login_required
def reports():
    if request.method == "POST":
        days = max(1, min(90, int(request.form.get("days", 7))))
        total_events = NetworkEvent.query.count()
        alerts = SecurityAlert.query.order_by(SecurityAlert.id.desc()).all()
        suspicious_ips = SuspiciousIP.query.order_by(SuspiciousIP.risk_score.desc()).all()
        pdf_bytes = build_security_pdf(current_user.username, days, total_events, alerts, suspicious_ips)
        log_audit_event(current_user.id, current_user.username, "REPORT_EXPORTED", "pdf_report", None, f"Exported {days}d PDF report", request.remote_addr)
        return send_file(
            io.BytesIO(pdf_bytes),
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"netsentinel_report_{days}d.pdf",
        )
    return render_template("reports.html")


@main_bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    if request.method == "POST" and current_user.is_admin():
        if request.form.get("action") == "clear_simulated":
            deleted = NetworkEvent.query.filter_by(is_simulated=True).delete()
            db.session.commit()
            log_audit_event(current_user.id, current_user.username, "SIMULATED_CLEARED", "network_events", None, f"Deleted {deleted} simulated events.", request.remote_addr)
            flash(f"Removed {deleted} simulated events.", "success")

    audit_logs = AuditLog.query.order_by(AuditLog.id.desc()).limit(80).all()
    users = User.query.order_by(User.id.asc()).all() if current_user.is_admin() else []
    return render_template("settings.html", audit_logs=audit_logs, users=users)


@main_bp.route("/sample-dataset")
def download_sample():
    sample_path = os.path.join(os.path.dirname(current_app.root_path), "sample_data", "sample_network_logs.csv")
    return send_file(sample_path, as_attachment=True, download_name="netsentinel_sample_logs.csv")
