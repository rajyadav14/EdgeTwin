from __future__ import annotations
import json, os, requests
import pandas as pd
API_URL='https://openrouter.ai/api/v1/chat/completions'

def investigation_evidence(df:pd.DataFrame,ts:pd.DataFrame,metrics:dict,scenario:dict)->dict:
    failures=df[df.status_code>=500]; blocked=df[df.packet_state=='blocked']; impacted=df[df.packet_state!='delivered']
    onset=float(impacted.timestamp_s.min()) if not impacted.empty else None
    peak_bucket=None
    if ts is not None and not ts.empty:
        peak=ts.sort_values(['error_rate','avg_latency_ms'],ascending=False).iloc[0];peak_bucket=float(peak.bucket)
        telemetry_conf=min(1.0,max(0.0,0.35+0.35*(0 if df.empty else 1)+0.15*(1 if ts is not None and not ts.empty else 0)+0.15*(1 if len(metrics)>8 else 0)))
        causal_conf=min(1.0,max(0.0,0.25+0.35*(1 if scenario.get('failure_type','none')!='none' else 0)+0.20*(1 if not impacted.empty else 0)+0.20*(1 if int(metrics.get('failover_requests',0))>0 else 0)))
        hypothesis_gap=max(0.0,1.0-((telemetry_conf+causal_conf)/2))
        return {
      'incident_window':{'configured_start_s':scenario.get('failure_start_s'),'configured_end_s':scenario.get('failure_start_s',0)+scenario.get('failure_duration_s',0),'observed_first_impact_s':onset,'peak_bucket_s':peak_bucket},
      'impact':{'total_requests':len(df),'failed_5xx':int(len(failures)),'blocked_4xx':int(len(blocked)),'affected_requests':int(len(impacted)),'affected_regions':impacted.region.value_counts().head(5).to_dict() if not impacted.empty else {},'affected_stages':impacted.drop_stage.replace('',pd.NA).dropna().value_counts().to_dict() if not impacted.empty else {}},
      'events':df.event.value_counts().head(10).to_dict(),'sources':df.source.value_counts().head(10).to_dict(),'status_codes':df.status_code.value_counts().to_dict(),
      'latency':{'avg_ms':metrics.get('avg_latency_ms'),'p95_ms':metrics.get('p95_latency_ms'),'p99_ms':metrics.get('p99_latency_ms')},
      'cache':{'hit_ratio':metrics.get('cache_hit_ratio'),'origin_offload':metrics.get('origin_offload'),'stale_served':metrics.get('stale_served'),'collapsed':metrics.get('collapsed_requests')},
      'security':{'bots':int(df.is_bot.sum()),'waf_blocked':int((df.waf_action=='blocked').sum()) if 'waf_action' in df else 0,'bypassed_bots':int(((df.is_bot)&(df.waf_action=='passed')).sum()) if 'waf_action' in df else 0,'top_threats':blocked.block_reason.value_counts().head(5).to_dict() if not blocked.empty else {}},
            'routing':{'cdn_distribution':df.cdn_provider.value_counts().to_dict() if 'cdn_provider' in df else {},'cloud_distribution':df.cloud_provider.value_counts().to_dict() if 'cloud_provider' in df else {},'failover_requests':int(df.failover.sum()) if 'failover' in df else 0,'steering_reasons':df.steering_reason.value_counts().to_dict() if 'steering_reason' in df else {},'stale_data_reads':int((df.data_state=='stale').sum()) if 'data_state' in df else 0},
            'confidence':{'telemetry_confidence':round(telemetry_conf,2),'causal_confidence':round(causal_conf,2),'hypothesis_gap':round(hypothesis_gap,2)},
      'sample_failures':failures[['request_id','timestamp_s','region','event','drop_stage','status_code','latency_ms','path','cdn_provider','cloud_provider','failover']].head(10).to_dict('records') if not failures.empty else []
    }

def local_report(metrics:dict,causes:list[dict],scenario:dict,evidence:dict|None=None)->str:
    e=evidence or {}; top=causes[0] if causes else {'cause':'No dominant fault','score':.2,'evidence':'No material anomaly','action':'Continue monitoring'}
    impact=e.get('impact',{}); window=e.get('incident_window',{}); security=e.get('security',{}); conf=e.get('confidence',{})
    affected=impact.get('affected_requests',metrics.get('dropped_requests',0)+metrics.get('blocked_requests',0))
    pct=affected/max(1,metrics.get('requests',1))
    return f'''# CloudEdge Lab — Incident Investigation & RCA

## 1. Executive assessment
The simulated incident **{scenario.get('name','Unnamed scenario')}** processed **{metrics.get('requests',0):,} requests**. Approximately **{affected:,} requests ({pct:.1%})** were blocked, dropped, or otherwise impacted. Availability was **{metrics.get('availability',0):.2%}** and p95 latency reached **{metrics.get('p95_latency_ms',0):.0f} ms**.

The strongest evidence points to **{top['cause']}** with **{top['score']:.0%} confidence**. This is not based on one number: it correlates the configured failure, the first observed impact, failure-stage concentration, HTTP outcomes, latency movement, cache behavior, security decisions, and packet paths.

## 2. Customer impact
- **Scope:** {affected:,} affected requests across {len(impact.get('affected_regions',{}))} observed regions.
- **User experience:** HTTP errors, WAF denials, timeouts, retransmissions, or elevated response time depending on the packet path.
- **Availability:** {metrics.get('availability',0):.2%}; **error rate:** {metrics.get('error_rate',0):.2%}.
- **Latency:** average {metrics.get('avg_latency_ms',0):.0f} ms, p95 {metrics.get('p95_latency_ms',0):.0f} ms, p99 {metrics.get('p99_latency_ms',0):.0f} ms.
- **Protection/offload:** cache hit {metrics.get('cache_hit_ratio',0):.2%}; origin offload {metrics.get('origin_offload',0):.2%}; stale responses {metrics.get('stale_served',0):,}.

## 3. Incident timeline
- **T+0s:** Baseline traffic begins and services are healthy.
- **T+{window.get('configured_start_s','?')}s:** The configured fault or attack window begins.
- **T+{window.get('observed_first_impact_s','not observed')}s:** First impacted packet is recorded.
- **T+{window.get('peak_bucket_s','not observed')}s:** Highest combined error/latency bucket is observed.
- **T+{window.get('configured_end_s','?')}s:** Configured incident window ends; recovery should be validated against post-event metrics.

## 4. Root cause
**Primary cause:** {top['cause']}.

**Evidence:** {top['evidence']} The packet telemetry also shows the largest impact concentration at: **{json.dumps(impact.get('affected_stages',{}),default=str)}**. Dominant events were **{json.dumps(e.get('events',{}),default=str)}**.

## 5. Multi-CDN and multi-cloud routing assessment
- **Primary CDN:** {scenario.get('primary_cdn')} with configured share {scenario.get('cdn_traffic_split',0):.0%}.
- **Secondary CDN:** {scenario.get('secondary_cdn')} and multi-CDN enabled: {scenario.get('multi_cdn_enabled')}.
- **Primary cloud:** {scenario.get('primary_cloud')}; **secondary cloud:** {scenario.get('secondary_cloud')}.
- **Observed failovers:** {metrics.get('failover_requests',0):,}; secondary-cloud requests: {metrics.get('secondary_cloud_requests',0):,}.
- **Data-consistency warnings:** {metrics.get('stale_data_reads',0):,} stale secondary reads.

## 6. Contributing factors
1. **Origin dependency:** {metrics.get('origin_requests',0):,} requests reached origin; offload was {metrics.get('origin_offload',0):.1%}.
2. **Cache posture:** hit ratio was {metrics.get('cache_hit_ratio',0):.1%}; fragmented keys, low TTL, purge activity, or insufficient capacity can amplify backend load.
3. **Retry behavior:** {metrics.get('retransmissions',0):,} retransmissions may have increased latency and backend pressure.
4. **Security load:** {security.get('bots',0):,} bot requests were observed; {security.get('waf_blocked',0):,} were blocked and {security.get('bypassed_bots',0):,} passed WAF inspection.
5. **Failure-domain concentration:** regional or component-local failures can become global when routing, failover, or health-check convergence is slow.

## 7. Immediate containment plan
1. Isolate or drain the unhealthy component identified in packet traces.
2. Enable regional/origin failover and confirm health-check propagation.
3. Serve stale content where policy permits; temporarily increase TTL for stable objects.
4. Apply targeted WAF/rate-limit controls to hostile signatures rather than broad blocking.
5. Cap retries and add jitter to prevent retry amplification.
6. Validate recovery using 5xx rate, p95 latency, origin RPS, queue depth, and cache-hit ratio.

## 8. Corrective actions
| Priority | Action | Owner | Success measure |
|---|---|---|---|
| P0 | {top['action']} | SRE/CDN Ops | Error rate returns below baseline threshold |
| P0 | Add automated traffic drain and failover validation | Platform | No requests routed to failed node after health convergence |
| P1 | Tune cache keys, TTL and stale-if-error | CDN Engineering | Higher offload with no freshness regression |
| P1 | Add stage-level packet tracing and correlated request IDs | Observability | RCA can identify failing hop within minutes |
| P1 | Tune WAF, bot scoring and rate limits | Security | High malicious-block rate with low false positives |
| P2 | Run game-day tests for this scenario | Reliability | Recovery objective met in repeated drills |

## 9. Verification checklist
- Confirm traffic no longer reaches the failed dependency.
- Compare pre-incident, incident, and recovery p95/p99 latency.
- Confirm origin RPS and bandwidth return to expected levels.
- Check that cache hit ratio recovers after purge or cold-cache periods.
- Sample successful and failed packet paths to verify routing.
- Validate WAF false-positive and bypass rates.
- Confirm no secondary saturation in database, storage, or load balancer.

## 10. Confidence and limitations
Confidence is **{top['score']:.0%}** because this conclusion is derived from simulated telemetry and known injected conditions. Confidence decomposition: telemetry **{conf.get('telemetry_confidence','n/a')}**, causal **{conf.get('causal_confidence','n/a')}**, hypothesis gap **{conf.get('hypothesis_gap','n/a')}**. In a production incident, it should be confirmed with DNS logs, WAF events, edge access logs, load-balancer health, origin traces, database/storage telemetry, and network path measurements. No facts outside the supplied simulation evidence were assumed.
'''

def generate_ai_report(metrics,causes,scenario,model=None,evidence=None):
    if not os.getenv('OPENROUTER_API_KEY'): return local_report(metrics,causes,scenario,evidence)
    model=model or os.getenv('OPENROUTER_MODEL','openrouter/free')
    prompt={'scenario':scenario,'metrics':metrics,'ranked_causes':causes,'investigation_evidence':evidence,'required_sections':['Executive assessment','Customer impact','Incident timeline','Detection','Investigation narrative','Root cause','Contributing factors','Immediate containment','Corrective actions table','Preventive actions','Verification plan','Confidence and limitations'],'rules':['Use only supplied evidence','Explain correlations, not only metrics','Differentiate root cause from contributing factors','Use clear operational language','Provide owners, priority, and success measures','Do not invent production facts']}
    r=requests.post(API_URL,timeout=90,headers={'Authorization':f"Bearer {os.environ['OPENROUTER_API_KEY']}",'Content-Type':'application/json','HTTP-Referer':os.getenv('APP_URL','http://localhost:8501'),'X-Title':'CloudEdge Lab Pro'},json={'model':model,'messages':[{'role':'system','content':'You are a principal CDN/SRE incident commander. Produce a detailed, evidence-led RCA and investigation report.'},{'role':'user','content':json.dumps(prompt,default=str)}],'temperature':.15,'max_tokens':4000})
    r.raise_for_status();return r.json()['choices'][0]['message']['content']
