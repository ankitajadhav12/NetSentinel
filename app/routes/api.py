from flask import Blueprint, jsonify, request
from flask_login import current_user, login_required
from app import db
from app.models import NetworkEvent, SecurityAlert, SuspiciousIP, log_audit_event
from app.services.detection_engine import run_detection_engine
from app.services.graph_analyzer import build_network_graph
from app.services.traffic_processor import generate_controlled_simulation

api_bp = Blueprint("api", __name__)


@api_bp.route("/monitoring/live")
@login_required
def live_monitoring():
    events = NetworkEvent.query.order_by(NetworkEvent.id.desc()).limit(25).all()
    proto_rows = (
        db.session.query(NetworkEvent.protocol, db.func.count(NetworkEvent.id))
        .group_by(NetworkEvent.protocol)
        .all()
    )
    return jsonify(
        {
            "observed": NetworkEvent.query.filter_by(is_simulated=False).count(),
            "simulated": NetworkEvent.query.filter_by(is_simulated=True).count(),
            "protocols": [{"protocol": p, "count": c} for p, c in proto_rows],
            "recent": [
                {
                    "id": e.id,
                    "timestamp": e.timestamp.isoformat(),
                    "source_ip": e.source_ip,
                    "destination_ip": e.destination_ip,
                    "destination_port": e.destination_port,
                    "protocol": e.protocol,
                    "action": e.action,
                    "is_simulated": e.is_simulated,
                }
                for e in events
            ],
        }
    )


@api_bp.route("/monitoring/simulate", methods=["POST"])
@login_required
def simulate_traffic():
    payload = request.get_json(silent=True) or {}
    scenario = str(payload.get("scenario", "mixed"))
    count = generate_controlled_simulation(scenario)
    detection = run_detection_engine()
    log_audit_event(
        current_user.id,
        current_user.username,
        "SIMULATION_TRIGGERED",
        "simulation",
        scenario,
        f"Generated {count} simulated events.",
        request.remote_addr,
    )
    return jsonify({"simulated_count": count, "detection": detection}), 201


@api_bp.route("/network/graph")
@login_required
def network_graph_data():
    return jsonify(build_network_graph())


@api_bp.route("/analytics/overview")
@login_required
def analytics_overview():
    protos = (
        db.session.query(NetworkEvent.protocol, db.func.count(NetworkEvent.id))
        .group_by(NetworkEvent.protocol)
        .all()
    )
    cats = (
        db.session.query(SecurityAlert.category, db.func.count(SecurityAlert.id))
        .group_by(SecurityAlert.category)
        .all()
    )
    sevs = (
        db.session.query(SecurityAlert.severity, db.func.count(SecurityAlert.id))
        .group_by(SecurityAlert.severity)
        .all()
    )
    top_ips = SuspiciousIP.query.order_by(SuspiciousIP.risk_score.desc()).limit(8).all()

    return jsonify(
        {
            "protocols": [{"protocol": p, "count": c} for p, c in protos],
            "categories": [{"category": cat, "count": c} for cat, c in cats],
            "severities": [{"severity": s, "count": c} for s, c in sevs],
            "top_suspicious_ips": [{"ip": i.ip_address, "risk_score": i.risk_score} for i in top_ips],
        }
    )
