import ipaddress


def classify_ip_address(raw_ip: str) -> str:
    ip_obj = ipaddress.ip_address(raw_ip.strip())
    if ip_obj.is_loopback:
        return "LOOPBACK"
    if ip_obj.is_link_local:
        return "LINK_LOCAL"
    if ip_obj.is_private:
        return "PRIVATE"
    if ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
        return "RESERVED"
    return "PUBLIC"


def build_ip_profile(raw_ip: str, events: list, alerts: list, suspicious_record=None) -> dict:
    ip_str = raw_ip.strip()
    ip_obj = ipaddress.ip_address(ip_str)
    ip_class = classify_ip_address(ip_str)

    as_source = sum(1 for e in events if e.source_ip == ip_str)
    as_dest = sum(1 for e in events if e.destination_ip == ip_str)
    total_bytes = sum(int(e.bytes_transferred or 0) for e in events)
    distinct_ports = len({e.destination_port for e in events if e.source_ip == ip_str and e.destination_port is not None})
    failed_auth = sum(
        1
        for e in events
        if e.source_ip == ip_str
        and (e.action in {"DENY", "FAILED", "FAILED_AUTH", "DROP"} or e.status_code in {401, 403})
    )

    proto_counts: dict[str, int] = {}
    port_counts: dict[int, int] = {}
    for e in events:
        proto_counts[e.protocol] = proto_counts.get(e.protocol, 0) + 1
        if e.destination_port is not None:
            port_counts[e.destination_port] = port_counts.get(e.destination_port, 0) + 1

    return {
        "ip": ip_str,
        "valid": True,
        "version": ip_obj.version,
        "classification": ip_class,
        "data_source_note": "Local NetSentinel telemetry & ipaddress CIDR classification (no external geolocation or third-party feeds invented).",
        "suspicious_record": suspicious_record,
        "summary": {
            "as_source_count": as_source,
            "as_dest_count": as_dest,
            "total_bytes": total_bytes,
            "distinct_dest_ports": distinct_ports,
            "failed_auth_count": failed_auth,
        },
        "protocols": sorted(proto_counts.items(), key=lambda x: x[1], reverse=True),
        "top_ports": sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:10],
        "alert_count": len(alerts),
    }
