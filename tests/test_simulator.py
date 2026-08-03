from cloudedge.models import Scenario
from cloudedge.simulator import DigitalTwinSimulator
from cloudedge.analytics import build_timeseries, detect_anomalies

def test_simulation_produces_metrics():
    s = Scenario(duration_s=10, requests_per_second=20, object_count=50, cache_capacity_objects=30)
    df, metrics = DigitalTwinSimulator(s).run()
    assert len(df) > 0
    assert 0 <= metrics["cache_hit_ratio"] <= 1
    assert 0 <= metrics["availability"] <= 1
    assert metrics["p95_latency_ms"] >= 0

def test_origin_failure_creates_errors():
    s = Scenario(duration_s=20, requests_per_second=30, failure_type="origin", failure_start_s=0, failure_duration_s=20, failure_severity=1.0, stale_if_error=False)
    _, metrics = DigitalTwinSimulator(s).run()
    assert metrics["error_rate"] > 0

def test_anomaly_pipeline():
    s = Scenario(duration_s=50, requests_per_second=20, traffic_pattern="flash_crowd")
    df, _ = DigitalTwinSimulator(s).run()
    ts = detect_anomalies(build_timeseries(df))
    assert "anomaly" in ts.columns

def test_cdn_outage_has_detection_errors_and_failover():
    s = Scenario(duration_s=90, requests_per_second=35, failure_type="cdn_provider", failure_start_s=10, failure_duration_s=60, failure_severity=1.0, cdn_traffic_split=.9, health_detection_delay_s=8, dns_convergence_s=15, secondary_cdn_capacity_ratio=.8)
    df, metrics = DigitalTwinSimulator(s).run()
    assert metrics["incident_error_rate"] > 0
    assert metrics["failover_requests"] > 0
    failed_over = df[df.failover]
    assert not failed_over.empty
    assert not failed_over.path.str.contains("CDNPrimary").all()


def test_all_presets_execute():
    from cloudedge.scenarios import PRESETS
    for name, preset in PRESETS.items():
        values = {k: v for k, v in preset.items() if k in Scenario.__dataclass_fields__}
        values.update(name=name, duration_s=45, requests_per_second=8, failure_start_s=min(10, int(preset.get("failure_start_s", 10))), failure_duration_s=25)
        df, metrics = DigitalTwinSimulator(Scenario(**values)).run()
        assert len(df) > 0, name
        assert 0 <= metrics["availability"] <= 1, name
