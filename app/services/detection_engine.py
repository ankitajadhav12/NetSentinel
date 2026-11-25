import json
from collections import defaultdict
from datetime import timedelta
from app import db
from app.models import DetectionRule, NetworkEvent, SecurityAlert, SuspiciousIP
from app.services.anomaly_detector import detect_baseline_anomalies
from app.services.ip_analyzer import classify_ip_address

SEVERITY_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def seed_default_rules() -> None:
    if DetectionRule.query.count() > 0:
        return
    defaults = [
        DetectionRule(
            rule_key="brute_force",
            name="Brute Force Authentication Attempts",
            category="BRUTE_FORCE",
            description="Detects repeated failed authentication attempts from a single IP within a sliding time window.",
            threshold_count=5,
            time_window_seconds=300,
            severity="HIGH",
            enabled=True,
        ),
        DetectionRule(
            rule_key="port_scan",
            name="Multi-Port Reconnaissance Scan",
            category="PORT_SCAN",
            description="Detects a single source IP probing multiple distinct destination ports within a short window.",
            threshold_count=8,
            time_window_seconds=120,
            severity="HIGH",
            enabled=True,
        ),
        DetectionRule(
            rule_key="ddos_spike",
            name="High-Frequency / DDoS-Like Traffic Spike",
            category="TRAFFIC_SPIKE",
            description="Flags unusually high request frequencies requiring verification against legitimate workloads.",
            threshold_count=35,
            time_window_seconds=60,
            severity="MEDIUM",
            enabled=True,
        ),
        DetectionRule(
            rule_key="suspicious_ip_repeat",
            name="Repeat Offender IP Escalation",
            category="SUSPICIOUS_IP",
            description="Escalates IPs triggering multiple distinct threat categories.",
            threshold_count=2,
            time_window_seconds=3600,
            severity="HIGH",
            enabled=True,
        ),
        DetectionRule(
            rule_key="baseline_anomaly",
            name="Statistical Baseline Traffic Anomaly",
            category="ANOMALY",
            description="Computes z-score deviation against historical per-minute traffic volume buckets.",
            threshold_count=3,
            time_window_seconds=60,
            severity="MEDIUM",
            enabled=True,
        ),
    ]
    db.session.add_all(defaults)
    db.session.commit()


def _upsert_alert(
    rule_id: int | None,
    rule_name: str,
    category: str,
    source_ip: str,
    destination_ip: str | None,
    severity: str,
    title: str,
    description: str,
    evidence: dict,
    recommended_action: str,
    event_count: int,
    first_seen,
    last_seen,
) -> bool:
    existing = (
        SecurityAlert.query.filter_by(category=category, source_ip=source_ip)
        .filter(SecurityAlert.status != "RESOLVED")
        .order_by(SecurityAlert.id.desc())
        .first()
    )
    if existing:
        if SEVERITY_RANK.get(severity, 1) > SEVERITY_RANK.get(existing.severity, 1):
            existing.severity = severity
        existing.title = title
        existing.description = description
        existing.evidence_json = json.dumps(evidence)
        existing.event_count = max(existing.event_count, event_count)
        existing.first_seen = min(existing.first_seen, first_seen)
        existing.last_seen = max(existing.last_seen, last_seen)
        return False

    alert = SecurityAlert(
        rule_id=rule_id,
        rule_name=rule_name,
        category=category,
        source_ip=source_ip,
        destination_ip=destination_ip,
        severity=severity,
        status="OPEN",
        title=title,
        description=description,
        evidence_json=json.dumps(evidence),
        recommended_action=recommended_action,
        event_count=event_count,
        first_seen=first_seen,
        last_seen=last_seen,
    )
    db.session.add(alert)
    return True


def detect_brute_force_events(events: list, threshold: int, window_seconds: int) -> list:
    failed = [
        e
        for e in events
        if e.action in {"FAILED_AUTH", "FAILED"}
        or e.status_code in {401, 403}
        or (e.destination_port == 22 and e.action == "DENY")
    ]
    if len(failed) < threshold:
        return []
    window = timedelta(seconds=window_seconds)
    left = 0
    best: list = []
    for right in range(len(failed)):
        while left < right and (failed[right].timestamp - failed[left].timestamp) > window:
            left += 1
        cur = failed[left : right + 1]
        if len(cur) > len(best):
            best = cur
    return best if len(best) >= threshold else []


def detect_port_scan_events(events: list, threshold: int, window_seconds: int) -> tuple[list, list[int]]:
    with_ports = [e for e in events if e.destination_port is not None]
    if len(with_ports) < threshold:
        return [], []
    window = timedelta(seconds=window_seconds)
    left = 0
    best_slice: list = []
    best_ports: list[int] = []
    for right in range(len(with_ports)):
        while left < right and (with_ports[right].timestamp - with_ports[left].timestamp) > window:
            left += 1
        cur = with_ports[left : right + 1]
        distinct = sorted({e.destination_port for e in cur})
        if len(distinct) > len(best_ports):
            best_ports = distinct
            best_slice = cur
    return (best_slice, best_ports) if len(best_ports) >= threshold else ([], [])


def run_detection_engine() -> dict:
    rules = {r.rule_key: r for r in DetectionRule.query.filter_by(enabled=True).all()}
    events = NetworkEvent.query.order_by(NetworkEvent.timestamp.asc(), NetworkEvent.id.asc()).all()

    by_source = defaultdict(list)
    bucket_totals: dict[str, int] = defaultdict(int)
    for ev in events:
        by_source[ev.source_ip].append(ev)
        bucket_key = ev.timestamp.strftime("%Y-%m-%dT%H:%M:00Z")
        bucket_totals[bucket_key] += 1

    created = 0
    updated = 0

    brute_rule = rules.get("brute_force")
    if brute_rule:
        for src_ip, src_events in by_source.items():
            matched = detect_brute_force_events(src_events, brute_rule.threshold_count, brute_rule.time_window_seconds)
            if matched:
                sev = "CRITICAL" if len(matched) >= brute_rule.threshold_count * 2 else brute_rule.severity
                is_new = _upsert_alert(
                    brute_rule.id,
                    brute_rule.name,
                    "BRUTE_FORCE",
                    src_ip,
                    matched[0].destination_ip,
                    sev,
                    f"Repeated Failed Auth Attempts from {src_ip}",
                    f"{len(matched)} failed authentication attempts observed within {brute_rule.time_window_seconds}s.",
                    {"observed_attempts": len(matched), "threshold": brute_rule.threshold_count},
                    "Enforce rate-limiting/lockout on target service and block unauthorized source IP.",
                    len(matched),
                    matched[0].timestamp,
                    matched[-1].timestamp,
                )
                created += int(is_new)
                updated += int(not is_new)

    scan_rule = rules.get("port_scan")
    if scan_rule:
        for src_ip, src_events in by_source.items():
            matched, ports = detect_port_scan_events(src_events, scan_rule.threshold_count, scan_rule.time_window_seconds)
            if matched:
                sev = "CRITICAL" if len(ports) >= scan_rule.threshold_count * 2 else scan_rule.severity
                is_new = _upsert_alert(
                    scan_rule.id,
                    scan_rule.name,
                    "PORT_SCAN",
                    src_ip,
                    matched[0].destination_ip,
                    sev,
                    f"Multi-Port Scan Detected from {src_ip}",
                    f"{src_ip} probed {len(ports)} distinct ports within {scan_rule.time_window_seconds}s.",
                    {"distinct_port_count": len(ports), "ports_sample": ports[:20]},
                    "Verify if authorized scanner; otherwise block inbound SYN probes and audit exposed ports.",
                    len(matched),
                    matched[0].timestamp,
                    matched[-1].timestamp,
                )
                created += int(is_new)
                updated += int(not is_new)

    spike_rule = rules.get("ddos_spike")
    if spike_rule:
        window = timedelta(seconds=spike_rule.time_window_seconds)
        for src_ip, src_events in by_source.items():
            if len(src_events) < spike_rule.threshold_count:
                continue
            left = 0
            best: list = []
            for right in range(len(src_events)):
                while left < right and (src_events[right].timestamp - src_events[left].timestamp) > window:
                    left += 1
                cur = src_events[left : right + 1]
                if len(cur) > len(best):
                    best = cur
            if len(best) >= spike_rule.threshold_count:
                sev = "HIGH" if len(best) >= spike_rule.threshold_count * 2 else spike_rule.severity
                is_new = _upsert_alert(
                    spike_rule.id,
                    spike_rule.name,
                    "TRAFFIC_SPIKE",
                    src_ip,
                    best[0].destination_ip,
                    sev,
                    f"High-Frequency Traffic Burst from {src_ip}",
                    f"{len(best)} requests observed within {spike_rule.time_window_seconds}s. Verify before confirming volumetric attack.",
                    {"requests_in_window": len(best), "caveat": "Requires verification against legitimate burst clients."},
                    "Inspect HTTP 5xx rates and apply upstream rate-limiting if abusive.",
                    len(best),
                    best[0].timestamp,
                    best[-1].timestamp,
                )
                created += int(is_new)
                updated += int(not is_new)

    anomaly_rule = rules.get("baseline_anomaly")
    if anomaly_rule and bucket_totals:
        series = [{"bucket_time": k, "events": v} for k, v in sorted(bucket_totals.items())]
        for anomaly in detect_baseline_anomalies(series, z_threshold=max(1.8, anomaly_rule.threshold_count * 0.75)):
            is_new = _upsert_alert(
                anomaly_rule.id,
                anomaly_rule.name,
                "ANOMALY",
                "0.0.0.0",
                None,
                "HIGH" if anomaly["z_score"] >= 3.0 else anomaly_rule.severity,
                f"Baseline Traffic Volume Anomaly ({anomaly['z_score']}σ)",
                f"Bucket {anomaly['bucket_time']} recorded {anomaly['bucket_events']} events vs baseline mean {anomaly['baseline_mean']}.",
                anomaly,
                "Review traffic composition and top source hosts in the flagged window.",
                anomaly["bucket_events"],
                events[0].timestamp,
                events[-1].timestamp,
            )
            created += int(is_new)
            updated += int(not is_new)

    db.session.flush()
    _refresh_suspicious_ips()
    db.session.commit()

    return {"events_scanned": len(events), "alerts_created": created, "alerts_updated": updated}


def _refresh_suspicious_ips() -> None:
    alerts = SecurityAlert.query.all()
    grouped: dict[str, list[SecurityAlert]] = defaultdict(list)
    for a in alerts:
        if a.source_ip and a.source_ip != "0.0.0.0":
            grouped[a.source_ip].append(a)

    for ip, ip_alerts in grouped.items():
        total_events = NetworkEvent.query.filter_by(source_ip=ip).count()
        max_weight = max(
            {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 8}.get(a.severity, 8)
            for a in ip_alerts
        )
        score = min(100, max_weight + len(ip_alerts) * 16 + min(25, total_events // 4))
        first_seen = min(a.first_seen for a in ip_alerts)
        last_seen = max(a.last_seen for a in ip_alerts)

        rec = SuspiciousIP.query.filter_by(ip_address=ip).first()
        if rec:
            rec.risk_score = score
            rec.total_events = total_events
            rec.alert_count = len(ip_alerts)
            rec.first_seen = min(rec.first_seen, first_seen)
            rec.last_seen = max(rec.last_seen, last_seen)
        else:
            db.session.add(
                SuspiciousIP(
                    ip_address=ip,
                    ip_type=classify_ip_address(ip),
                    risk_score=score,
                    total_events=total_events,
                    alert_count=len(ip_alerts),
                    first_seen=first_seen,
                    last_seen=last_seen,
                )
            )
