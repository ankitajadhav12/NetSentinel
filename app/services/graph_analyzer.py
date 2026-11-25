import networkx as nx
from app.models import NetworkEvent, SuspiciousIP
from app.services.ip_analyzer import classify_ip_address


def build_network_graph(limit_events: int = 1000) -> dict:
    events = NetworkEvent.query.order_by(NetworkEvent.id.desc()).limit(limit_events).all()
    suspicious_map = {s.ip_address: s.risk_score for s in SuspiciousIP.query.all()}

    graph = nx.DiGraph()
    for ev in events:
        src = ev.source_ip
        dst = ev.destination_ip
        if not graph.has_node(src):
            graph.add_node(src, ip_type=classify_ip_address(src), risk_score=suspicious_map.get(src, 0))
        if not graph.has_node(dst):
            graph.add_node(dst, ip_type=classify_ip_address(dst), risk_score=suspicious_map.get(dst, 0))

        if graph.has_edge(src, dst):
            graph[src][dst]["weight"] += 1
            graph[src][dst]["bytes"] += int(ev.bytes_transferred or 0)
            graph[src][dst]["protocols"].add(ev.protocol)
            if ev.action in {"DENY", "FAILED_AUTH", "DROP"}:
                graph[src][dst]["has_denied"] = True
        else:
            graph.add_edge(
                src,
                dst,
                weight=1,
                bytes=int(ev.bytes_transferred or 0),
                protocols={ev.protocol},
                has_denied=ev.action in {"DENY", "FAILED_AUTH", "DROP"},
            )

    nodes = [
        {
            "id": node_id,
            "ip_type": attrs["ip_type"],
            "risk_score": attrs["risk_score"],
            "is_suspicious": attrs["risk_score"] >= 25,
            "in_degree": graph.in_degree(node_id),
            "out_degree": graph.out_degree(node_id),
        }
        for node_id, attrs in graph.nodes(data=True)
    ]

    edges = [
        {
            "source": u,
            "target": v,
            "weight": attrs["weight"],
            "total_bytes": attrs["bytes"],
            "protocols": sorted(attrs["protocols"]),
            "has_denied": attrs["has_denied"],
        }
        for u, v, attrs in sorted(graph.edges(data=True), key=lambda e: e[2]["weight"], reverse=True)[:60]
    ]

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "suspicious_nodes": sum(1 for n in nodes if n["is_suspicious"]),
        },
    }
