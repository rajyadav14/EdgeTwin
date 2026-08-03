from __future__ import annotations
from dataclasses import dataclass, asdict
from typing import Literal

FailureType = Literal[
    "none", "edge", "origin", "region", "dns", "congestion", "packet_loss",
    "load_balancer", "database", "storage", "certificate", "route_leak",
    "cdn_provider", "cloud_provider", "interconnect", "replication_lag",
    "auth", "quota", "configuration", "capacity",
]
TrafficPattern = Literal[
    "normal", "flash_crowd", "regional_surge", "bot", "purge", "api_spike",
    "video_launch", "cache_busting", "slowloris", "mixed_attack",
    "ecommerce_sale", "software_release", "gaming_launch", "mobile_api",
    "credential_stuffing", "live_event",
]
EvictionPolicy = Literal["lru", "fifo", "random"]

@dataclass
class Scenario:
    name: str = "Baseline"
    description: str = "Healthy globally distributed web delivery."
    duration_s: int = 300
    requests_per_second: int = 150
    object_count: int = 1000
    avg_object_size_kb: int = 256
    ttl_s: int = 300
    cache_capacity_objects: int = 500
    edge_count: int = 4
    origin_latency_ms: float = 120.0
    edge_latency_ms: float = 25.0
    bandwidth_mbps: float = 1000.0
    traffic_pattern: TrafficPattern = "normal"
    failure_type: FailureType = "none"
    failure_start_s: int = 75
    failure_duration_s: int = 120
    failure_severity: float = 0.7
    stale_if_error: bool = True
    request_collapsing: bool = True
    cache_key_variants: int = 1
    eviction_policy: EvictionPolicy = "lru"
    bot_fraction: float = 0.0
    regional_skew: float = 0.0
    purge_at_s: int = 150
    packet_loss_rate: float = 0.0
    waf_enabled: bool = True
    waf_block_rate: float = 0.85
    rate_limit_rps: int = 500
    tls_enabled: bool = True
    origin_retries: int = 1
    health_check_interval_s: int = 10
    seed: int = 42

    # Multi-CDN and multi-cloud controls.
    multi_cdn_enabled: bool = True
    primary_cdn: str = "Akamai"
    secondary_cdn: str = "CloudFront"
    cdn_traffic_split: float = 0.75
    steering_policy: str = "health"
    primary_cloud: str = "Linode (Akamai Cloud)"
    secondary_cloud: str = "AWS"
    cloud_traffic_split: float = 0.80
    origin_failover_enabled: bool = True
    active_active: bool = False
    data_replication: str = "async"
    replication_lag_ms: int = 120
    health_check_threshold: int = 3

    # Real-world incident dynamics.
    health_detection_delay_s: int = 12
    dns_convergence_s: int = 20
    client_dns_cache_s: int = 30
    recovery_validation_s: int = 20
    secondary_cdn_capacity_ratio: float = 0.85
    secondary_cloud_capacity_ratio: float = 0.85
    failover_success_rate: float = 0.96
    retry_amplification: float = 1.25
    brownout_fraction: float = 0.15
    overload_429_fraction: float = 0.35
    canary_fraction: float = 0.10

    def to_dict(self) -> dict:
        return asdict(self)
