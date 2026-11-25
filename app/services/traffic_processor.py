from datetime import datetime, timedelta, timezone
from app import db
from app.models import NetworkEvent


def generate_controlled_simulation(scenario: str = "mixed") -> int:
    now = datetime.now(timezone.utc)
    records: list[NetworkEvent] = []

    if scenario in {"normal", "mixed"}:
        for i in range(6):
            records.append(
                NetworkEvent(
                    timestamp=now - timedelta(seconds=(6 - i) * 5),
                    source_ip=f"10.20.1.{10 + i}",
                    destination_ip="10.20.10.5",
                    source_port=43000 + i,
                    destination_port=443,
                    protocol="HTTPS",
                    http_method="GET",
                    status_code=200,
                    bytes_transferred=950,
                    direction="INTERNAL",
                    action="ALLOW",
                    is_simulated=True,
                    raw_summary="[SIMULATED] Baseline corporate HTTPS request",
                )
            )

    if scenario in {"brute_force", "mixed"}:
        for i in range(7):
            records.append(
                NetworkEvent(
                    timestamp=now - timedelta(seconds=(7 - i) * 4),
                    source_ip="185.220.101.47",
                    destination_ip="10.20.10.5",
                    source_port=51200 + i,
                    destination_port=22,
                    protocol="SSH",
                    bytes_transferred=380,
                    direction="INBOUND",
                    action="FAILED_AUTH",
                    is_simulated=True,
                    raw_summary="[SIMULATED] Repeated SSH authentication failure",
                )
            )

    if scenario in {"port_scan", "mixed"}:
        for idx, port in enumerate([21, 22, 23, 25, 80, 110, 443, 445, 3306, 3389, 8080]):
            records.append(
                NetworkEvent(
                    timestamp=now - timedelta(seconds=(11 - idx) * 2),
                    source_ip="45.155.205.91",
                    destination_ip="10.20.10.12",
                    source_port=58000 + idx,
                    destination_port=port,
                    protocol="TCP",
                    bytes_transferred=64,
                    direction="INBOUND",
                    action="DENY",
                    is_simulated=True,
                    raw_summary=f"[SIMULATED] TCP probe to port {port}",
                )
            )

    if scenario in {"traffic_spike", "mixed"}:
        for i in range(38):
            records.append(
                NetworkEvent(
                    timestamp=now - timedelta(milliseconds=(38 - i) * 250),
                    source_ip="198.51.100.77",
                    destination_ip="10.20.10.20",
                    source_port=61000 + i,
                    destination_port=443,
                    protocol="HTTPS",
                    http_method="GET",
                    status_code=503 if i % 6 == 0 else 200,
                    bytes_transferred=920,
                    direction="INBOUND",
                    action="ALLOW",
                    is_simulated=True,
                    raw_summary="[SIMULATED] High-frequency HTTP request burst",
                )
            )

    db.session.add_all(records)
    db.session.commit()
    return len(records)


def authorized_live_capture(interface: str, packet_count: int = 20, authorized: bool = False) -> list[dict]:
    """
    Optional Scapy integration strictly gated behind explicit operator authorization.
    Never performs unauthorized scanning or interception.
    """
    if not authorized:
        raise PermissionError("Explicit authorization flag is required for live packet capture.")

    try:
        from scapy.all import IP, TCP, UDP, sniff  # type: ignore
    except ImportError as exc:
        raise RuntimeError("Scapy is not installed in the active environment.") from exc

    captured = sniff(iface=interface, count=min(packet_count, 100), timeout=10)
    results = []
    for pkt in captured:
        if IP in pkt:
            proto = "TCP" if TCP in pkt else "UDP" if UDP in pkt else "IP"
            results.append(
                {
                    "timestamp": datetime.now(timezone.utc),
                    "source_ip": pkt[IP].src,
                    "destination_ip": pkt[IP].dst,
                    "source_port": int(pkt[TCP].sport) if TCP in pkt else (int(pkt[UDP].sport) if UDP in pkt else None),
                    "destination_port": int(pkt[TCP].dport) if TCP in pkt else (int(pkt[UDP].dport) if UDP in pkt else None),
                    "protocol": proto,
                    "bytes_transferred": len(pkt),
                    "direction": "INBOUND",
                    "action": "ALLOW",
                    "is_simulated": False,
                }
            )
    return results
