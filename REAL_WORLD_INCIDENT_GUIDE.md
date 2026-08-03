# CloudEdge Lab — Real-World Incident Simulation Guide

## What changed

The simulator no longer treats failover as instantaneous. Every infrastructure incident can now move through these phases:

1. **Baseline** — normal operation before the fault.
2. **Undetected** — the fault exists, but health checks have not declared the component unhealthy.
3. **Converging** — steering, DNS, anycast withdrawal or origin failover is only partially complete.
4. **Mitigated** — most eligible traffic uses the alternate path, but capacity and consistency risks remain.
5. **Recovery** — the failed component has returned but traffic is held back while probes and validation run.
6. **Recovered** — routing is stable again.

This is why a primary CDN outage now shows both customer errors and successful failovers rather than an unrealistic 100% availability result.

## Core realism controls

- **Health detection delay:** time before probes declare a component unhealthy.
- **Steering/DNS convergence:** time for traffic policy, recursive resolvers and clients to move.
- **Failover success rate:** percentage of eligible requests successfully moved.
- **Secondary CDN reserved capacity:** available headroom during CDN failover.
- **Secondary cloud reserved capacity:** available headroom during origin-region failover.
- **Overload load shedding:** percentage of overloaded requests returned as HTTP 429 rather than timing out.
- **Recovery validation:** hold period before declaring recovery complete.

## Scenario behavior matrix

| Scenario | Real incident behavior now modeled | Primary visible symptoms |
|---|---|---|
| Primary CDN Provider Outage | detection delay, DNS/client-cache pinning, gradual failover, secondary capacity | 502/503/504, failovers, 429, p95 spike |
| Primary Cloud Region Outage | health detection, connection failures, origin failover, replica lag, limited standby capacity | 503, failovers, stale reads, overload |
| DNS Steering Failure | resolver timeout, stale answers and slow convergence | DNS failures, 502/503/504, regional differences |
| Edge POP Failure | brief packet loss before anycast withdrawal and neighboring-POP routing | POP errors followed by reroute latency |
| Origin Datacenter Outage | stale-if-error for cacheable objects and delayed origin failover for misses | stale responses, 503, failovers |
| Cloud Interconnect Degradation | jitter, loss, retransmission and alternate-path pressure | tail latency, retries, 504 |
| Packet Loss and Retry Storm | retry budget, retry amplification and exhaustion | retransmissions, origin pressure, 504 |
| Route Leak | long path, intermittent loss and partial reachability | p95/p99 spike, occasional 504 |
| Database Saturation | queueing, connection-pool exhaustion and timeouts | slow API calls, 504, circuit-breaker behavior |
| Storage Read Errors | intermittent read failure and successful retries | 500, high latency, partial recovery |
| Identity Failure | only authenticated/API flows depend on the failed identity service | login/API 503 while cached content remains healthy |
| API Quota Exhaustion | priority traffic continues while excess calls are throttled | HTTP 429, reduced backend load |
| Configuration Rollout Error | canary exposure grows before rollback | gradually increasing 502 failures |
| Regional Capacity Exhaustion | load shedding plus cross-region failover | 429/503, failover, latency |
| Replication Lag | successful reads from a lagging secondary database | stale data without infrastructure 5xx |
| WAF Credential Attack | blocks, bypasses and backend pressure | 403, limited bot leakage, rate pressure |
| Cache-Busting Attack | fragmented keys and origin amplification | cache-hit collapse, origin load, 429/503 |
| Cache Purge Storm | synchronized misses and refill queueing | origin spike, latency and partial errors |
| Streaming Premiere | synchronized segment demand and bandwidth pressure | congestion and high tail latency |
| Software Release | large-object egress saturation | slow downloads and network timeouts |
| TLS Certificate Expiry | handshake failure before content delivery | 525 and packet stop at CDN/TLS endpoint |

## Recommended outage demonstration

Use **Primary CDN Provider Outage** with:

- Simulation: 300 seconds
- Baseline: 180 RPS
- Primary share: 85%
- Failure start: T+60
- Failure duration: 140 seconds
- Health detection: 12 seconds
- DNS convergence: 25 seconds
- Secondary capacity: 78%
- Failover success: 95%

Expected timeline:

- **T+60–72:** requests still enter the failed primary CDN and fail.
- **T+72–97:** traffic gradually moves; cached resolver answers still cause failures.
- **T+97 onward:** most traffic uses the secondary CDN, but overload can create latency and 429 responses.
- **After incident end:** recovery validation prevents immediate traffic restoration.

## How to investigate a run

1. Open **Command Center** and confirm the incident phase and moving packet route.
2. Open **Packet Forensics → Problems first** to inspect exact failed nodes.
3. Use **Failovers** to verify that successful packets bypass the failed provider.
4. Check **Observability** for the error-rate, cache-hit, origin-rate and failover-rate timeline.
5. Open **AI Investigation** to generate the RCA and action plan.
6. Export telemetry and validate `incident_phase`, `attempted_cdn`, `cdn_provider`, `failed_node`, `capacity_state`, `status_code` and `steering_reason`.

## Important interpretation

- **WAF 403 responses** are security blocks, not availability failures.
- **HTTP 429** represents intentional load shedding and counts as customer impact in this build.
- **Stale reads** may return HTTP 200 but remain a data-consistency incident.
- A scenario can be serious even when availability is high; use p95/p99 latency, stale reads, retries and origin load together.
