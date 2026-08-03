# CloudEdge Lab Enterprise

CloudEdge Lab Enterprise is a visual multi-CDN and multi-cloud digital twin. It simulates how web, API, video and download traffic moves from users through DNS, WAF, CDN edge locations, cloud traffic steering, origins, databases, object storage and identity services.

It is designed for architecture reviews, SRE game days, incident training, cache optimization, resilience testing and evidence-led RCA generation.

<img width="1535" height="674" alt="Screenshot 2026-08-03 at 8 47 53 PM" src="https://github.com/user-attachments/assets/2d56fda5-a248-48eb-a87c-d284b3cef6e9" />







## What makes this edition different

- Animated packet movement using the route actually selected by the simulator.
- Two-CDN traffic steering with weighted, latency, geo, health or cost policies.
- Two-cloud origin routing with active-passive or active-active behavior.
- Cross-cloud origin failover and health-check convergence delay.
- Asynchronous replication lag and stale secondary-read simulation.
- Provider-level telemetry for every request.
- Realistic security, delivery, cloud, network, data and configuration incidents.
- Built-in evidence engine plus optional OpenRouter investigation.
- Detailed RCA, immediate containment plan, owners, corrective actions and verification checklist.

## Product screens

### 1. Command Center

The main operations screen displays:

- Real-time animated packet flow.
- Current CDN and cloud selection.
- Failover activation.
- Cache decision and response source.
- WAF blocks and exact block reasons.
- Infrastructure drops at the exact service.
- Live operations console.
- Request, availability, latency, offload and resilience metrics.

### 2. Packet Forensics

Select an individual request and replay every hop:

```text
Client
  → DNS
  → WAF
  → Primary or secondary CDN
  → Edge POP
  → Traffic Director
  → Primary or secondary cloud
  → Load Balancer
  → Primary or failover origin
  → Database, storage or identity service
  → Client
```

Each request records:

- Request ID and timestamp.
- User region and selected edge.
- CDN provider and cloud provider.
- Origin pool.
- Steering reason.
- Failover status.
- Cache hit, miss or stale state.
- WAF action and threat classification.
- Data consistency state.
- TLS state.
- HTTP response, latency and retry count.
- Exact packet path and failure stage.

### 3. Observability

The observability workspace includes:

- Request rate and origin-dependency timeline.
- Cache-hit and error-rate timeline.
- Failover-rate timeline.
- ML anomaly markers.
- CDN-to-cloud outcome sunburst.
- Latency distribution.
- Provider delivery comparison.
- Cloud-origin routing comparison.
- Complete request telemetry export.

### 4. AI Investigation

The evidence engine correlates:

- Incident onset and peak.
- Failed components and packet paths.
- Selected CDN and cloud routes.
- Cross-provider failovers.
- DNS and health-check behavior.
- Cache hit ratio, stale content and request collapsing.
- Origin load and bandwidth.
- WAF decisions and bypasses.
- Retries and packet loss.
- Replication lag and stale reads.
- Status codes and affected regions.

The report contains:

1. Executive assessment.
2. Customer impact.
3. Incident timeline.
4. Primary root cause.
5. Supporting evidence.
6. Multi-CDN and multi-cloud routing assessment.
7. Contributing factors.
8. Immediate containment plan.
9. Corrective-action table with owners and success measures.
10. Recovery verification checklist.
11. Confidence and limitations.

The local evidence engine works without an API key. OpenRouter can optionally expand the verified evidence into a more detailed principal-SRE narrative.

## Real-world scenario library

The project includes these scenario presets:

### Multi-CDN and cloud resilience

- Healthy Multi-CDN / Multi-Cloud.
- Primary CDN Provider Outage.
- Primary Cloud Region Outage.
- Cloud Interconnect Degradation.
- Cross-Cloud Replication Lag.
- DNS Steering Failure.
- Regional Capacity Exhaustion.

### High-demand business events

- Global E-commerce Sale.
- Streaming Premiere with Origin Shield.
- India Regional Surge.
- Software Release Download Spike.
- Gaming Launch API Saturation.

### Security incidents

- WAF Bot and Credential Attack.
- Cache-Busting Query Attack.
- Expired TLS Certificate.
- Identity Provider Authentication Failure.

### Delivery and application failures

- Global Cache Purge Storm.
- API Gateway Quota Exhaustion.
- Origin Configuration Rollout Error.
- Origin Datacenter Outage.
- Edge POP Failure.
- Packet Loss and Retry Storm.
- Database Saturation.
- Object Storage Read Errors.
- Route Leak / Suboptimal Path.

## Architecture

```text
Streamlit product UI
        ↓
Scenario Studio
        ↓
Traffic, security and failure generator
        ↓
Multi-CDN steering engine
        ↓
Edge cache and request-collapsing model
        ↓
Multi-cloud origin-routing and failover model
        ↓
Database, storage, identity and replication model
        ↓
Packet-level telemetry and metrics
        ↓
Isolation Forest anomaly detection
        ↓
Evidence engine and optional OpenRouter analysis
        ↓
Interactive dashboards, packet replay and RCA report
```

## Technology stack

- Frontend: Streamlit.
- Simulation: Python discrete-event request model.
- Topology: NetworkX.
- Analytics: pandas and NumPy.
- ML anomaly detection: Isolation Forest.
- Charts: Plotly.
- Animated network: HTML, CSS and JavaScript embedded in Streamlit.
- AI: local evidence engine and optional OpenRouter.
- Database: DuckDB.
- Load testing: k6.
- Packaging: Docker and Docker Compose.
- Testing: pytest.

## Quick start

### Requirements

- Python 3.10 or newer.
- pip.
- 4 GB RAM minimum; 8 GB recommended for larger simulations.
- Docker is optional.
- OpenRouter API key is optional.

### Windows

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
streamlit run app.py
```

### Linux or macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

Open:

```text
http://localhost:8501
```

## Docker deployment

```bash
cp .env.example .env
docker compose up --build
```

Open `http://localhost:8501`.

Stop the application:

```bash
docker compose down
```

## Optional OpenRouter setup

Edit `.env`:

```env
OPENROUTER_API_KEY=sk-or-v1-your-key
OPENROUTER_MODEL=openrouter/free
APP_URL=http://localhost:8501
CLOUDEDGE_DB=cloudedge.duckdb
```

Never commit the populated `.env` file.

## Recommended first demonstration

1. Select **Primary CDN Provider Outage**.
2. Keep two CDNs enabled.
3. Set primary CDN traffic share to 85%.
4. Set the failure to begin at T+60 seconds.
5. Launch the digital twin.
6. Watch primary-CDN packets move to the secondary CDN.
7. Open Packet Forensics and filter for failovers.
8. Open Multi-Cloud to inspect routing distribution.
9. Generate the AI investigation and download the RCA.

Then repeat with **Primary Cloud Region Outage** to observe origin failover and health-check convergence.

## How to build a custom scenario

Use the sidebar controls in this order:

1. Choose traffic volume and duration.
2. Configure primary and secondary CDN providers.
3. Set the primary-CDN traffic share and steering policy.
4. Configure primary and secondary clouds.
5. Choose active-active or active-passive origins.
6. Configure replication mode and lag.
7. Set cache TTL, capacity, key variants and stale behavior.
8. Configure WAF effectiveness and hostile-traffic percentage.
9. Select a failure type, start time, duration and severity.
10. Launch the simulation and inspect all product tabs.

## Scenario accuracy model

This is a digital-twin training and design tool, not a provider emulator. Provider names are routing labels. The simulator models common CDN and cloud behaviors such as weighted steering, health-based failover, cache misses, stale serving, request collapsing, retries, replication lag and dependency failure. It does not call or inspect real provider accounts.

## Running tests

```bash
pytest -q
```

Expected result:

```text
3 passed
```

## Performance guidance

For a fast demonstration:

- Duration: 120–300 seconds.
- Baseline traffic: 100–300 RPS.
- Edge POPs: 4.
- Objects: 1,000–5,000.

For a heavier run:

- Increase duration and traffic gradually.
- Avoid simultaneously maximizing duration, RPS and object count on low-memory systems.
- Use telemetry CSV export before clearing the current run.

## Troubleshooting

### Streamlit does not start

```bash
python --version
pip install -r requirements.txt
streamlit run app.py
```

### OpenRouter report fails

The application automatically falls back to the local evidence-based RCA. Confirm the API key and model name in `.env`.

### A failure scenario shows limited impact

- Confirm the failure start is inside the simulation window.
- Increase failure severity.
- Increase failure duration.
- Reduce cache TTL or capacity when testing origin failures.
- Disable stale-if-error to expose more origin impact.
- Disable failover when testing complete primary-origin loss.

### The secondary cloud is not receiving traffic

Enable active-active origins or select a primary-cloud failure with automatic failover enabled.

### WAF-blocked requests appear beyond WAF

Blocked paths terminate at WAF. The background architecture remains visible, but the animated packet and packet-forensics path stop at the blocking component.

## Project structure

```text
cloudedge_lab/
├── app.py
├── cloudedge/
│   ├── ai.py
│   ├── analytics.py
│   ├── cache.py
│   ├── models.py
│   ├── optimizer.py
│   ├── scenarios.py
│   ├── simulator.py
│   ├── storage.py
│   ├── topology.py
│   └── visualizer.py
├── tests/
├── scenarios/
├── k6/
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── .env.example
```

## Production extension roadmap

To connect this laboratory to real telemetry later, add adapters for:

- OpenTelemetry traces and metrics.
- Prometheus or Grafana-compatible metrics.
- CDN access logs.
- Cloud load-balancer and origin logs.
- DNS query and health-check logs.
- WAF event streams.
- Cloud provider billing exports.
- Real synthetic probes.

Keep live customer data anonymized and never send confidential logs to a public AI model without an approved privacy and security process.

## Streamlit duplicate Plotly element IDs

Recent Streamlit releases require unique keys when visually identical Plotly figures can be rendered in more than one tab or container. This build assigns an explicit, stable `key=` to every `plotly_chart` call. If you extend the dashboard, use the same pattern:

```python
st.plotly_chart(figure, use_container_width=True, key="unique_chart_name")
```

Use a distinct key for every chart location. For request-specific replay charts, incorporating the request ID is acceptable.
