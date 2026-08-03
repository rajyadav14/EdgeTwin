from __future__ import annotations
import networkx as nx

REGIONS = ["India", "US-East", "Europe", "Singapore", "Australia", "Brazil"]

def build_topology(edge_count: int, origin_latency_ms: float, edge_latency_ms: float):
    graph = nx.DiGraph()
    graph.add_node("DNS", kind="dns")
    graph.add_node("LoadBalancer", kind="load_balancer")
    graph.add_node("Origin", kind="origin")
    graph.add_node("Database", kind="database")
    graph.add_node("Storage", kind="storage")
    graph.add_edge("DNS", "LoadBalancer", latency_ms=5)
    graph.add_edge("LoadBalancer", "Origin", latency_ms=origin_latency_ms)
    graph.add_edge("Origin", "Database", latency_ms=8)
    graph.add_edge("Origin", "Storage", latency_ms=12)
    for i in range(edge_count):
        region = REGIONS[i % len(REGIONS)]
        edge = f"Edge-{i+1} ({region})"
        graph.add_node(edge, kind="edge", region=region)
        graph.add_edge("DNS", edge, latency_ms=edge_latency_ms)
        graph.add_edge(edge, "Origin", latency_ms=origin_latency_ms)
    return graph
