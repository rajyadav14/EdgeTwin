from __future__ import annotations
from dataclasses import replace
from itertools import product
import pandas as pd
from .models import Scenario
from .simulator import DigitalTwinSimulator

OBJECTIVES = {
    "Lowest latency": lambda m: m["p95_latency_ms"],
    "Highest origin offload": lambda m: -m["origin_offload"],
    "Lowest cloud cost": lambda m: m["bandwidth_to_origin_gb"] + m["origin_requests"] / 100000,
    "Maximum availability": lambda m: -m["availability"],
}

OBJECTIVE_ALIASES = {
    "lowest_latency": "Lowest latency",
    "highest_origin_offload": "Highest origin offload",
    "lowest_cloud_cost": "Lowest cloud cost",
    "maximum_availability": "Maximum availability",
}


def _resolve_objective(objective: str):
    canonical = OBJECTIVE_ALIASES.get(objective, objective)
    return OBJECTIVES.get(canonical, OBJECTIVES["Lowest latency"])

def optimize(base: Scenario, objective: str = "Lowest latency"):
    candidates = []
    ttl_values = sorted(set([max(30, base.ttl_s // 2), base.ttl_s, base.ttl_s * 2]))
    capacities = sorted(set([max(base.edge_count, base.cache_capacity_objects // 2), base.cache_capacity_objects, base.cache_capacity_objects * 2]))
    edge_counts = sorted(set([max(2, base.edge_count), min(8, base.edge_count + 2)]))
    for ttl, capacity, edge_count in product(ttl_values, capacities, edge_counts):
        candidate = replace(base, duration_s=min(base.duration_s, 120), ttl_s=ttl, cache_capacity_objects=capacity, edge_count=edge_count)
        _, metrics = DigitalTwinSimulator(candidate).run()
        if metrics:
            candidates.append({"ttl_s": ttl, "cache_capacity_objects": capacity, "edge_count": edge_count, **metrics})
    frame = pd.DataFrame(candidates)
    if frame.empty:
        return None, frame
    objective_fn = _resolve_objective(objective)
    frame["objective_score"] = frame.apply(objective_fn, axis=1)
    frame = frame.sort_values("objective_score").reset_index(drop=True)
    return frame.iloc[0].to_dict(), frame


def _candidate_frame(base: Scenario) -> pd.DataFrame:
    candidates = []
    ttl_values = sorted(set([max(30, base.ttl_s // 2), base.ttl_s, base.ttl_s * 2]))
    capacities = sorted(set([max(base.edge_count, base.cache_capacity_objects // 2), base.cache_capacity_objects, base.cache_capacity_objects * 2]))
    edge_counts = sorted(set([max(2, base.edge_count), min(8, base.edge_count + 2)]))
    for ttl, capacity, edge_count in product(ttl_values, capacities, edge_counts):
        candidate = replace(base, duration_s=min(base.duration_s, 120), ttl_s=ttl, cache_capacity_objects=capacity, edge_count=edge_count)
        _, metrics = DigitalTwinSimulator(candidate).run()
        if metrics:
            candidates.append({"ttl_s": ttl, "cache_capacity_objects": capacity, "edge_count": edge_count, **metrics})
    return pd.DataFrame(candidates)


def _norm(series: pd.Series, minimize: bool = True) -> pd.Series:
    span = float(series.max() - series.min())
    if span <= 0:
        return pd.Series([0.0] * len(series), index=series.index)
    x = (series - series.min()) / span
    return x if minimize else 1 - x


def _pareto_mask(costs: pd.DataFrame) -> pd.Series:
    vals = costs.to_numpy(dtype=float)
    n = len(vals)
    efficient = [True] * n
    for i in range(n):
        if not efficient[i]:
            continue
        for j in range(n):
            if i == j or not efficient[j]:
                continue
            dominates = (vals[j] <= vals[i]).all() and (vals[j] < vals[i]).any()
            if dominates:
                efficient[i] = False
                break
    return pd.Series(efficient, index=costs.index)


def optimize_pareto(base: Scenario, min_availability: float = 0.0, max_cloud_cost: float | None = None):
    frame = _candidate_frame(base)
    if frame.empty:
        return frame, frame

    if min_availability > 0:
        frame = frame[frame["availability"] >= min_availability]
    if max_cloud_cost is not None:
        frame = frame[(frame["bandwidth_to_origin_gb"] + frame["origin_requests"] / 100000) <= max_cloud_cost]
    if frame.empty:
        return frame, frame

    frame = frame.copy()
    frame["cloud_cost"] = frame["bandwidth_to_origin_gb"] + frame["origin_requests"] / 100000

    costs = pd.DataFrame({
        "latency": frame["p95_latency_ms"],
        "cost": frame["cloud_cost"],
        "availability_cost": 1 - frame["availability"],
        "offload_cost": 1 - frame["origin_offload"],
    }, index=frame.index)
    frame["pareto_efficient"] = _pareto_mask(costs)

    frame["latency_n"] = _norm(frame["p95_latency_ms"], minimize=True)
    frame["cost_n"] = _norm(frame["cloud_cost"], minimize=True)
    frame["availability_n"] = _norm(frame["availability"], minimize=False)
    frame["offload_n"] = _norm(frame["origin_offload"], minimize=False)
    frame["tradeoff_score"] = 0.35 * frame["latency_n"] + 0.25 * frame["cost_n"] + 0.25 * frame["availability_n"] + 0.15 * frame["offload_n"]

    front = frame[frame["pareto_efficient"]].sort_values(["tradeoff_score", "p95_latency_ms"]).reset_index(drop=True)
    all_candidates = frame.sort_values(["pareto_efficient", "tradeoff_score"], ascending=[False, True]).reset_index(drop=True)
    return front, all_candidates
