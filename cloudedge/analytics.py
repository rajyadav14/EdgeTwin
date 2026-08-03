from __future__ import annotations
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

FEATURES=["request_rate","avg_latency_ms","error_rate","origin_rate","cache_hit_rate","failover_rate"]

def _clip01(x: float) -> float:
    return float(min(1.0, max(0.0, x)))

def build_timeseries(df:pd.DataFrame,bucket_s:int=5)->pd.DataFrame:
    if df.empty:return pd.DataFrame(columns=["bucket",*FEATURES])
    x=df.copy();x["bucket"]=(x.timestamp_s//bucket_s).astype(int)*bucket_s
    g=x.groupby("bucket").agg(request_rate=("request_id","count"),avg_latency_ms=("latency_ms","mean"),error_rate=("status_code",lambda s:(s>=500).mean()),origin_rate=("source",lambda s:(s=="origin").mean()),cache_hit_rate=("source",lambda s:(s=="edge-cache").mean()),failover_rate=("failover","mean")).reset_index();g["request_rate"]/=bucket_s;return g

def detect_anomalies(ts:pd.DataFrame)->pd.DataFrame:
    out=ts.copy()
    if len(out)<8:out["anomaly"]=False;out["anomaly_score"]=0.;return out
    vals=out[FEATURES].replace([np.inf,-np.inf],0).fillna(0);m=IsolationForest(contamination="auto",random_state=42);out["anomaly"]=m.fit_predict(vals)==-1;out["anomaly_score"]=-m.score_samples(vals);return out

def explain_anomalies(ts:pd.DataFrame)->pd.DataFrame:
    out=ts.copy()
    if out.empty:
        out["anomaly_reason"]=[]
        out["top_signal"]=[]
        return out
    vals=out[FEATURES].replace([np.inf,-np.inf],0).fillna(0)
    mu=vals.mean()
    sigma=vals.std(ddof=0).replace(0,1e-9)
    z=(vals-mu)/sigma
    abs_z=z.abs()
    out["top_signal"]=abs_z.idxmax(axis=1)
    reasons=[]
    for i,row in z.iterrows():
        signals=[]
        if row["error_rate"]>1.5:signals.append("error spike")
        if row["avg_latency_ms"]>1.5:signals.append("latency spike")
        if row["request_rate"]>1.5:signals.append("traffic surge")
        if row["cache_hit_rate"]<-1.5:signals.append("cache-hit collapse")
        if row["origin_rate"]>1.5:signals.append("origin dependency surge")
        if row["failover_rate"]>1.5:signals.append("failover surge")
        if not signals:
            top=abs_z.loc[i].idxmax()
            signals.append(f"{top} deviation")
        reasons.append(", ".join(signals[:3]))
    out["anomaly_reason"]=reasons
    return out

def slo_summary(df:pd.DataFrame,metrics:dict,target_availability:float=.999,windows_s:tuple[int,...]=(60,300,900))->dict:
    total=max(1,int(metrics.get("requests",len(df) if not df.empty else 1)))
    err=max(0,int((df.customer_error if "customer_error" in df else (df.status_code>=500)).sum())) if not df.empty else int(round(total*metrics.get("error_rate",0)))
    current_availability=1-(err/total)
    allowed_errors=max(1,int(round((1-target_availability)*total)))
    budget_used=err/allowed_errors if allowed_errors>0 else 1.0
    budget_remaining=max(0.0,1.0-_clip01(budget_used))

    burns=[]
    if not df.empty and "timestamp_s" in df and "customer_error" in df:
        end=float(df.timestamp_s.max())
        for w in windows_s:
            seg=df[df.timestamp_s>=max(0.0,end-float(w))]
            if seg.empty:
                burns.append({"window_s":w,"error_rate":0.0,"burn_rate":0.0,"window_requests":0})
                continue
            er=float(seg.customer_error.mean())
            baseline=max(1e-9,1-target_availability)
            burns.append({"window_s":w,"error_rate":er,"burn_rate":er/baseline,"window_requests":int(len(seg))})
    else:
        baseline=max(1e-9,1-target_availability)
        er=float(metrics.get("error_rate",0.0))
        for w in windows_s:
            burns.append({"window_s":w,"error_rate":er,"burn_rate":er/baseline,"window_requests":total})

    return {
        "target_availability":target_availability,
        "current_availability":current_availability,
        "allowed_errors":allowed_errors,
        "observed_errors":err,
        "error_budget_used_ratio":float(budget_used),
        "error_budget_remaining_ratio":float(budget_remaining),
        "burn_windows":burns,
        "critical_burn":any(x["burn_rate"]>=14 for x in burns),
        "high_burn":any(x["burn_rate"]>=6 for x in burns),
    }

def incident_severity(metrics:dict,slo:dict|None=None)->dict:
    slo=slo or {}
    err=float(metrics.get("error_rate",0.0))
    p95=float(metrics.get("p95_latency_ms",0.0))
    impact=float(metrics.get("dropped_requests",0)+metrics.get("blocked_requests",0))/max(1,float(metrics.get("requests",1)))
    overload=float(metrics.get("overload_events",0))/max(1,float(metrics.get("requests",1)))
    burn=max([float(x.get("burn_rate",0.0)) for x in slo.get("burn_windows",[])],default=0.0)
    score=100*(0.40*_clip01(err/0.15)+0.22*_clip01((p95-250)/1800)+0.20*_clip01(impact/0.25)+0.10*_clip01(overload/0.10)+0.08*_clip01(burn/14))
    band="low" if score<25 else "moderate" if score<55 else "high" if score<80 else "critical"
    return {"score":round(score,1),"band":band,"max_burn_rate":round(burn,2)}

def rank_causes(metrics:dict,scenario:dict,ts:pd.DataFrame)->list[dict]:
    causes=[]
    def add(c,s,e,a):causes.append({"cause":c,"score":round(min(1.,s),2),"evidence":e,"action":a})
    f=scenario.get("failure_type","none")
    mapping={
      "cdn_provider":("Primary CDN service failure",.96,"Traffic was diverted from the primary CDN.","Keep health-based multi-CDN steering enabled and validate DNS convergence."),
      "cloud_provider":("Primary cloud origin failure",.95,"Requests required cross-cloud origin failover.","Drain the unhealthy cloud region and validate secondary capacity and data consistency."),
      "interconnect":("CDN-to-cloud interconnect degradation",.92,"Latency, loss and retries concentrated on the origin path.","Shift to alternate transit/interconnect and cap retry amplification."),
      "replication_lag":("Cross-cloud data replication lag",.90,"Secondary-cloud reads were marked stale.","Reduce replication lag, enforce read-after-write routing and define consistency policy."),
      "dns":("DNS/traffic-steering failure",.94,"Resolution or health-steering timeouts were observed.","Lower health-check convergence time and validate secondary DNS steering."),
      "auth":("Authentication dependency failure",.91,"Requests failed at the identity service.","Fail open only where safe, add dependency isolation and cache non-sensitive auth metadata."),
      "quota":("Provider quota exhaustion",.90,"Requests were throttled before backend execution.","Raise quotas, distribute load and add quota-aware admission control."),
      "configuration":("Invalid origin routing configuration",.95,"The load balancer returned invalid-upstream errors.","Rollback configuration and add canary validation before global rollout."),
      "capacity":("Regional capacity exhaustion",.88,"The primary cloud region could not absorb demand.","Pre-scale secondary regions and use load shedding for non-critical traffic."),
    }
    if f in mapping:add(*mapping[f])
    if metrics.get("error_rate",0)>.01:add("Active service degradation",.55+metrics["error_rate"],f"5xx error rate reached {metrics['error_rate']:.2%}.","Isolate the failing hop and verify recovery with stage-level telemetry.")
    if metrics.get("cache_hit_ratio",1)<.5:add("Low cache protection",.72,f"Cache-hit ratio was {metrics['cache_hit_ratio']:.2%}.","Increase cacheability, normalize keys and protect origin with stale content and collapsing.")
    if scenario.get("cache_key_variants",1)>2:add("Cache-key fragmentation",min(1,scenario["cache_key_variants"]/20),f"{scenario['cache_key_variants']} variants were configured.","Remove non-semantic query parameters and headers from the cache key.")
    if metrics.get("p95_latency_ms",0)>300:add("End-to-end latency saturation",min(1,metrics["p95_latency_ms"]/1200),f"p95 latency reached {metrics['p95_latency_ms']:.0f} ms.","Use closer origins, alternate paths and lower origin dependency.")
    if metrics.get("failover_requests",0)>0:add("Failover dependency",.78,f"{metrics['failover_requests']:,} requests used an alternate CDN or cloud route.","Confirm failover capacity, consistency and health-check convergence.")
    slo=slo_summary(pd.DataFrame(),metrics)
    max_burn=max([x.get("burn_rate",0.0) for x in slo.get("burn_windows",[])],default=0.0)
    if max_burn>=6:
        add("SLO burn-rate breach",min(1.0,.55+max_burn/20),f"Observed burn rate peaked at {max_burn:.1f}× budget consumption.","Trigger incident policy, reduce error budget burn, and enforce progressive traffic protection.")
    if not causes:add("No critical fault detected",.2,"Metrics remained within healthy simulated bounds.","Continue monitoring and run a failure scenario for comparison.")
    return sorted(causes,key=lambda x:x["score"],reverse=True)
