from __future__ import annotations
import json
from datetime import datetime, timezone
import duckdb
import pandas as pd

class ResultStore:
    def __init__(self, path: str = "cloudedge.duckdb"):
        self.path = path
        self.con = duckdb.connect(path)
        self.con.execute("""CREATE TABLE IF NOT EXISTS runs (
            run_id VARCHAR, created_at TIMESTAMP, scenario_json VARCHAR, metrics_json VARCHAR
        )""")
        self.con.execute("""CREATE TABLE IF NOT EXISTS run_timeseries (
            run_id VARCHAR, bucket BIGINT, request_rate DOUBLE, avg_latency_ms DOUBLE,
            error_rate DOUBLE, origin_rate DOUBLE, cache_hit_rate DOUBLE, failover_rate DOUBLE,
            anomaly BOOLEAN, anomaly_score DOUBLE
        )""")
        self.con.execute("""CREATE TABLE IF NOT EXISTS run_kpis (
            run_id VARCHAR, kpi VARCHAR, value DOUBLE
        )""")

    def save(self, scenario: dict, metrics: dict, requests: pd.DataFrame, timeseries: pd.DataFrame | None = None) -> str:
        run_id = datetime.now(timezone.utc).strftime("run_%Y%m%d_%H%M%S_%f")
        self.con.execute("INSERT INTO runs VALUES (?, ?, ?, ?)", [run_id, datetime.now(timezone.utc), json.dumps(scenario), json.dumps(metrics)])
        self.con.register("request_df", requests)
        self.con.execute(f"CREATE OR REPLACE TABLE {run_id} AS SELECT * FROM request_df")
        if timeseries is not None and not timeseries.empty:
            wanted = ["bucket", "request_rate", "avg_latency_ms", "error_rate", "origin_rate", "cache_hit_rate", "failover_rate", "anomaly", "anomaly_score"]
            ts = timeseries.copy()
            for c in wanted:
                if c not in ts.columns:
                    ts[c] = None
            ts = ts[wanted]
            ts.insert(0, "run_id", run_id)
            self.con.register("ts_df", ts)
            self.con.execute("""
                INSERT INTO run_timeseries (run_id, bucket, request_rate, avg_latency_ms, error_rate, origin_rate, cache_hit_rate, failover_rate, anomaly, anomaly_score)
                SELECT run_id, bucket, request_rate, avg_latency_ms, error_rate, origin_rate, cache_hit_rate, failover_rate, anomaly, anomaly_score
                FROM ts_df
            """)
        kpis = pd.DataFrame([{"run_id": run_id, "kpi": k, "value": float(v)} for k, v in metrics.items() if isinstance(v, (int, float))])
        if not kpis.empty:
            self.con.register("kpi_df", kpis)
            self.con.execute("INSERT INTO run_kpis SELECT * FROM kpi_df")
        return run_id

    def list_runs(self) -> pd.DataFrame:
        return self.con.execute("SELECT run_id, created_at, scenario_json, metrics_json FROM runs ORDER BY created_at DESC").df()

    def compare_latest(self, limit: int = 12) -> pd.DataFrame:
        runs = self.list_runs().head(max(2, limit)).copy()
        if runs.empty:
            return pd.DataFrame()
        runs["metrics"] = runs.metrics_json.apply(lambda x: json.loads(x) if isinstance(x, str) else {})
        rows = []
        prev = None
        for _, r in runs.iterrows():
            cur = r["metrics"]
            if prev is None:
                prev = cur
            for k, v in cur.items():
                if not isinstance(v, (int, float)):
                    continue
                pv = prev.get(k) if isinstance(prev.get(k), (int, float)) else None
                rows.append({
                    "run_id": r["run_id"],
                    "created_at": r["created_at"],
                    "metric": k,
                    "value": float(v),
                    "delta_vs_previous": (float(v) - float(pv)) if pv is not None else None,
                })
            prev = cur
        return pd.DataFrame(rows)
