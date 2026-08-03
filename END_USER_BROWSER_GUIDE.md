# End-User Browser Simulator Guide

## Purpose

The End-User Browser tab converts the same simulated packet telemetry used by the digital twin into a browser-facing experience. It does not open real external websites and does not generate production traffic. It safely reproduces what an end user would see during each scenario.

## Browser behaviors represented

- Successful page load through the selected CDN and cloud
- Slow page with skeleton loading when latency exceeds 2.5 seconds
- HTTP 403 access-denied page for WAF blocks
- HTTP 429 rate-limit page
- HTTP 502, 503 and 504 service-unavailable pages
- Network unreachable or interrupted page for dropped requests
- Stale-content banner when failover serves replicated or cached stale data
- Browser-style resource waterfall for HTML, CSS, JavaScript, image and XHR resources
- Console entries for failover, retries, cache decision, provider route and data state

## How to use

1. Start CloudEdge Lab with `streamlit run app.py`.
2. Choose a scenario in Scenario Studio.
3. Set the simulation window so the failure starts and ends inside the window.
4. Run the simulation.
5. Open **End-User Browser**.
6. Use pause, play, back, reload and speed controls.
7. Compare the browser-visible experience with Packet Forensics and AI Investigation.

## Recommended demonstrations

### Primary CDN Provider Outage

Expected sequence:

- Healthy page loads before the incident
- Browser errors during detection delay
- Mixed failures and successful secondary-CDN loads during convergence
- Successful but slower loads after failover
- Healthy page loads after recovery

### WAF Bot and Credential Attack

Expected sequence:

- Suspicious requests show Access Denied, HTTP 403
- Legitimate users continue to receive normal pages
- Any bypassed malicious request may reach the backend and add latency or errors

### Database Saturation

Expected sequence:

- Pages initially load slowly
- XHR calls show high duration
- Some requests return HTTP 504
- Circuit-breaker or load-shedding behavior may appear

### Cross-Cloud Replication Lag

Expected sequence:

- Page loads successfully from the secondary cloud
- A warning banner shows that cached or replicated data may be outdated
- DevTools records `Data state: stale`

### Packet Loss and Retry Storm

Expected sequence:

- Slow page loading
- Retry count in the browser console
- Some requests recover
- Others display connection failure

## Interpreting the resource waterfall

- `document`: main HTML navigation
- `app.css`: stylesheet retrieval
- `app.js`: application bundle retrieval
- `hero.webp`: representative image resource
- `/api/session`: representative backend API call

A status of `(failed)` means that the browser never received that resource because the main route or upstream service failed.

## Important limitation

This is a digital-twin browser, not Chromium or Safari. It models browser-visible outcomes from simulator telemetry. A later production extension could connect Playwright to a controlled test site and ingest Chrome DevTools Protocol traces, but that should remain isolated from production customer traffic.
