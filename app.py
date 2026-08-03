from __future__ import annotations
import base64
import os
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from cloudedge.models import Scenario
from cloudedge.scenarios import PRESETS
from cloudedge.simulator import DigitalTwinSimulator
import cloudedge.analytics as analytics
from cloudedge.optimizer import optimize,optimize_pareto
from cloudedge.ai import generate_ai_report,local_report,investigation_evidence
from cloudedge.storage import ResultStore
from cloudedge.visualizer import live_network_html,packet_replay_figure,topology_figure,incident_health,browser_simulator_html

build_timeseries=analytics.build_timeseries
detect_anomalies=analytics.detect_anomalies
rank_causes=analytics.rank_causes

def _explain_fallback(ts):
    out=ts.copy()
    if "top_signal" not in out.columns:out["top_signal"]="n/a"
    if "anomaly_reason" not in out.columns:out["anomaly_reason"]="n/a"
    return out

def _slo_fallback(df,metrics,target_availability=.999):
    return {"target_availability":target_availability,"current_availability":float(metrics.get("availability",1.0)),"allowed_errors":0,"observed_errors":0,"error_budget_used_ratio":0.0,"error_budget_remaining_ratio":1.0,"burn_windows":[],"critical_burn":False,"high_burn":False}

def _severity_fallback(metrics,slo=None):
    return {"score":0.0,"band":"low","max_burn_rate":0.0}

explain_anomalies=getattr(analytics,"explain_anomalies",_explain_fallback)
slo_summary=getattr(analytics,"slo_summary",_slo_fallback)
incident_severity=getattr(analytics,"incident_severity",_severity_fallback)

st.set_page_config(page_title="CloudEdge Lab Enterprise",page_icon="🌐",layout="wide",initial_sidebar_state="expanded")
st.markdown('''<style>
.block-container{padding-top:.55rem;max-width:1950px}.stApp{background:radial-gradient(circle at 65% -10%,rgba(43,137,214,.16),transparent 35%),#07111b}.hero{padding:20px 24px;border:1px solid rgba(95,164,217,.3);border-radius:22px;background:linear-gradient(120deg,rgba(10,31,50,.98),rgba(15,26,44,.96));box-shadow:0 20px 60px rgba(0,0,0,.28);margin-bottom:10px}.hero h1{margin:0;font-size:2.05rem}.hero p{margin:.38rem 0;color:#a8bfd1}.chip{display:inline-block;margin:7px 5px 0 0;padding:4px 9px;border-radius:20px;background:#0d3857;color:#78ddff;font-size:.72rem;border:1px solid #295a78}[data-testid="stMetric"]{background:linear-gradient(180deg,rgba(19,46,70,.83),rgba(8,25,40,.86));border:1px solid rgba(91,147,187,.3);padding:12px;border-radius:15px}[data-testid="stMetricValue"]{font-size:1.48rem}.status{padding:12px 15px;border-radius:14px;border-left:4px solid #42df9a;background:rgba(66,223,154,.07)}.status.bad{border-left-color:#ff6177;background:rgba(255,75,99,.08)}.scenario-card{padding:12px 15px;border-radius:14px;border:1px solid rgba(86,145,188,.28);background:rgba(10,29,46,.72);color:#a9bfd0}.stTabs [data-baseweb="tab-list"]{gap:6px}.stTabs [data-baseweb="tab"]{border-radius:10px;background:rgba(18,46,68,.55);padding:8px 13px}</style>
<div class="hero"><h1>🌐 CloudEdge Lab Enterprise</h1><p>Multi-CDN and multi-cloud digital twin for realistic traffic, security, resilience, cache and incident-response engineering.</p><span class="chip">LIVE PACKET FLOW</span><span class="chip">MULTI-CDN STEERING</span><span class="chip">CROSS-CLOUD FAILOVER</span><span class="chip">AI INVESTIGATION</span><span class="chip">GAME DAYS</span></div>''',unsafe_allow_html=True)

def pv(p,k,d):return p.get(k,d)
@st.cache_resource
def get_store():return ResultStore(os.getenv("CLOUDEDGE_DB","cloudedge.duckdb"))
def render_html_iframe(html:str,height:int):
    src="data:text/html;charset=utf-8;base64,"+base64.b64encode(html.encode("utf-8")).decode("ascii")
    st.iframe(src,height=height)

with st.sidebar:
    st.header("🎛️ Scenario Studio")
    preset_name=st.selectbox("Real-world scenario",list(PRESETS));p=PRESETS[preset_name]
    st.markdown(f'<div class="scenario-card">{p.get("description","")}</div>',unsafe_allow_html=True)
    duration_s=st.slider("Simulation window",30,900,300,30)
    requests_per_second=st.slider("Baseline traffic (RPS)",10,1000,int(pv(p,"requests_per_second",180)),10)
    with st.expander("🌍 Multi-CDN",expanded=True):
        multi_cdn_enabled=st.toggle("Enable two CDNs",bool(pv(p,"multi_cdn_enabled",True)))
        cdn_providers=["Akamai","CloudFront","Cloudflare","Fastly","Azure Front Door","Google Cloud CDN","Generic CDN"]
        pcdn=pv(p,"primary_cdn","Akamai");primary_cdn=st.selectbox("Primary CDN",cdn_providers,index=cdn_providers.index(pcdn) if pcdn in cdn_providers else 0)
        secondary_options=[x for x in cdn_providers if x!=primary_cdn];scdn=pv(p,"secondary_cdn","CloudFront");secondary_cdn=st.selectbox("Secondary CDN",secondary_options,index=secondary_options.index(scdn) if scdn in secondary_options else 0)
        cdn_traffic_split=st.slider("Primary CDN traffic share",0.,1.,float(pv(p,"cdn_traffic_split",.75)),.05)
        steering_policy=st.selectbox("Steering policy",["latency","health","geo","weighted","cost"])
    with st.expander("☁️ Multi-cloud origins",expanded=True):
        cloud_providers=["Linode (Akamai Cloud)","AWS","Azure","GCP","Oracle Cloud","Private DC"]
        pcl=pv(p,"primary_cloud","Linode (Akamai Cloud)");primary_cloud=st.selectbox("Primary cloud",cloud_providers,index=cloud_providers.index(pcl) if pcl in cloud_providers else 0)
        secondary_cloud_options=[x for x in cloud_providers if x!=primary_cloud];scl=pv(p,"secondary_cloud","AWS");secondary_cloud=st.selectbox("Secondary cloud",secondary_cloud_options,index=secondary_cloud_options.index(scl) if scl in secondary_cloud_options else 0)
        active_active=st.toggle("Active-active origins",bool(pv(p,"active_active",False)))
        cloud_traffic_split=st.slider("Primary cloud share",0.,1.,float(pv(p,"cloud_traffic_split",.80)),.05)
        origin_failover_enabled=st.toggle("Automatic origin failover",bool(pv(p,"origin_failover_enabled",True)))
        data_replication=st.selectbox("Data replication",["async","sync","read-replica"])
        replication_lag_ms=st.slider("Replication lag (ms)",0,5000,int(pv(p,"replication_lag_ms",120)),50)
    with st.expander("⚡ Delivery architecture"):
        edge_count=st.slider("Edge POPs",2,8,int(pv(p,"edge_count",4)));origin_latency_ms=st.slider("Origin RTT (ms)",20,1000,int(pv(p,"origin_latency_ms",120)),10);edge_latency_ms=st.slider("Edge RTT (ms)",2,200,int(pv(p,"edge_latency_ms",25)));bandwidth_mbps=st.slider("Origin bandwidth Mbps",10,10000,int(pv(p,"bandwidth_mbps",1000)),10);object_count=st.number_input("Unique objects",10,100000,int(pv(p,"object_count",1000)),100);avg_object_size_kb=st.number_input("Average object KB",1,102400,int(pv(p,"avg_object_size_kb",256)),32)
    with st.expander("🧊 Cache and protection"):
        ttl_s=st.slider("TTL seconds",0,3600,int(pv(p,"ttl_s",300)),30);cache_capacity_objects=st.slider("Cache capacity",20,10000,int(pv(p,"cache_capacity_objects",500)),20);cache_key_variants=st.slider("Cache-key variants",1,60,int(pv(p,"cache_key_variants",1)));eviction_policy=st.selectbox("Eviction",["lru","fifo","random"]);request_collapsing=st.toggle("Request collapsing",True);stale_if_error=st.toggle("Serve stale on error",True)
    with st.expander("🛡️ Traffic and WAF"):
        traffic_options=["normal","flash_crowd","regional_surge","ecommerce_sale","video_launch","software_release","gaming_launch","mobile_api","api_spike","credential_stuffing","cache_busting","purge","mixed_attack"]
        tp=pv(p,"traffic_pattern","normal");traffic_pattern=st.selectbox("Traffic pattern",traffic_options,index=traffic_options.index(tp) if tp in traffic_options else 0);bot_fraction=st.slider("Hostile traffic fraction",0.,1.,float(pv(p,"bot_fraction",0.)),.05);regional_skew=st.slider("Regional concentration",0.,1.,float(pv(p,"regional_skew",0.)),.05);waf_enabled=st.toggle("WAF enabled",bool(pv(p,"waf_enabled",True)));waf_block_rate=st.slider("WAF effectiveness",0.,1.,float(pv(p,"waf_block_rate",.85)),.01);rate_limit_rps=st.slider("Rate limit RPS",50,3000,int(pv(p,"rate_limit_rps",500)),50)
    with st.expander("🔥 Failure injection",expanded=True):
        failure_options=["none","cdn_provider","cloud_provider","interconnect","replication_lag","dns","edge","origin","region","packet_loss","database","storage","certificate","route_leak","auth","quota","configuration","capacity"]
        ft=pv(p,"failure_type","none");failure_type=st.selectbox("Failure type",failure_options,index=failure_options.index(ft) if ft in failure_options else 0);default_start=min(int(pv(p,"failure_start_s",max(10,duration_s//4))),max(0,duration_s-20));failure_start_s=st.slider("Start at T+",0,max(0,duration_s-10),default_start,5);max_failure=max(10,duration_s-failure_start_s);failure_duration_s=st.slider("Duration",10,max_failure,min(int(pv(p,"failure_duration_s",60)),max_failure),5);failure_severity=st.slider("Impact severity",.1,1.,float(pv(p,"failure_severity",.7)),.05);packet_loss_rate=st.slider("Packet-loss rate",0.,.8,float(pv(p,"packet_loss_rate",0.)),.02);origin_retries=st.slider("Retry attempts",0,5,int(pv(p,"origin_retries",1)));purge_at_s=st.slider("Purge at T+",0,duration_s,min(int(pv(p,"purge_at_s",150)),duration_s),10)
        st.caption("Real-world detection, convergence and capacity")
        health_detection_delay_s=st.slider("Health detection delay (s)",0,60,int(pv(p,"health_detection_delay_s",12)),1)
        dns_convergence_s=st.slider("Steering/DNS convergence (s)",0,120,int(pv(p,"dns_convergence_s",20)),2)
        recovery_validation_s=st.slider("Recovery validation (s)",0,90,int(pv(p,"recovery_validation_s",20)),5)
        secondary_cdn_capacity_ratio=st.slider("Secondary CDN reserved capacity",.1,1.5,float(pv(p,"secondary_cdn_capacity_ratio",.85)),.05)
        secondary_cloud_capacity_ratio=st.slider("Secondary cloud reserved capacity",.1,1.5,float(pv(p,"secondary_cloud_capacity_ratio",.85)),.05)
        failover_success_rate=st.slider("Failover success rate",.5,1.,float(pv(p,"failover_success_rate",.96)),.01)
        overload_429_fraction=st.slider("Overload load-shedding share",0.,1.,float(pv(p,"overload_429_fraction",.35)),.05)
    seed=st.number_input("Simulation seed",1,99999,42)
    run_clicked=st.button("▶ Launch digital twin",type="primary",width="stretch")

scenario=Scenario(name=preset_name,description=p.get("description",""),duration_s=duration_s,requests_per_second=requests_per_second,object_count=int(object_count),avg_object_size_kb=int(avg_object_size_kb),ttl_s=ttl_s,cache_capacity_objects=cache_capacity_objects,edge_count=edge_count,origin_latency_ms=origin_latency_ms,edge_latency_ms=edge_latency_ms,bandwidth_mbps=bandwidth_mbps,traffic_pattern=traffic_pattern,failure_type=failure_type,failure_start_s=failure_start_s,failure_duration_s=failure_duration_s,failure_severity=failure_severity,stale_if_error=stale_if_error,request_collapsing=request_collapsing,cache_key_variants=cache_key_variants,eviction_policy=eviction_policy,bot_fraction=bot_fraction,regional_skew=regional_skew,purge_at_s=purge_at_s,packet_loss_rate=packet_loss_rate,waf_enabled=waf_enabled,waf_block_rate=waf_block_rate,rate_limit_rps=rate_limit_rps,origin_retries=origin_retries,seed=int(seed),multi_cdn_enabled=multi_cdn_enabled,primary_cdn=primary_cdn,secondary_cdn=secondary_cdn,cdn_traffic_split=cdn_traffic_split,steering_policy=steering_policy,primary_cloud=primary_cloud,secondary_cloud=secondary_cloud,cloud_traffic_split=cloud_traffic_split,origin_failover_enabled=origin_failover_enabled,active_active=active_active,data_replication=data_replication,replication_lag_ms=replication_lag_ms,health_detection_delay_s=health_detection_delay_s,dns_convergence_s=dns_convergence_s,recovery_validation_s=recovery_validation_s,secondary_cdn_capacity_ratio=secondary_cdn_capacity_ratio,secondary_cloud_capacity_ratio=secondary_cloud_capacity_ratio,failover_success_rate=failover_success_rate,overload_429_fraction=overload_429_fraction)

if run_clicked:
    with st.spinner("Generating traffic, steering across CDNs and clouds, injecting faults and correlating packet telemetry..."):
        df,metrics=DigitalTwinSimulator(scenario).run();ts=explain_anomalies(detect_anomalies(build_timeseries(df)));slo=slo_summary(df,metrics,target_availability=.999);severity=incident_severity(metrics,slo);causes=rank_causes(metrics,scenario.to_dict(),ts);evidence=investigation_evidence(df,ts,metrics,scenario.to_dict());st.session_state.update(df=df,metrics=metrics,ts=ts,slo=slo,severity=severity,causes=causes,evidence=evidence,scenario=scenario.to_dict(),report=None)

command,browser,forensics,observe,investigate,architecture,resilience,optimize_tab,runs=st.tabs(["🟢 Command Center","🌐 End-User Browser","📡 Packet Forensics","📈 Observability","🤖 AI Investigation","🕸 Architecture","☁️ Multi-Cloud","⚙ Optimizer","💾 Runs"])
with command:
    if "df" not in st.session_state:
        st.info("Select a real-world scenario and launch the digital twin. Start with Primary CDN Provider Outage or Primary Cloud Region Outage.");st.plotly_chart(topology_figure(edge_count,scenario=scenario.to_dict()), width="stretch", key="command_center_initial_topology")
    else:
        m=st.session_state.metrics;df=st.session_state.df;sev=st.session_state.get("severity",{});slo=st.session_state.get("slo",{});vals=[("Requests",f"{m['requests']:,}"),("Availability",f"{m['availability']:.2%}"),("Cache hit",f"{m['cache_hit_ratio']:.1%}"),("p95",f"{m['p95_latency_ms']:.0f} ms"),("Dropped",f"{m['dropped_requests']:,}"),("WAF blocked",f"{m['blocked_requests']:,}"),("Failovers",f"{m['failover_requests']:,}"),("Stale reads",f"{m['stale_data_reads']:,}"),("Origin offload",f"{m['origin_offload']:.1%}"),("Severity",f"{sev.get('band','n/a')} · {sev.get('score',0)}"),("SLO burn",f"{max([x.get('burn_rate',0) for x in slo.get('burn_windows',[])],default=0):.1f}x")];cols=st.columns(len(vals))
        for c,(a,b) in zip(cols,vals):c.metric(a,b)
        impacted=m['dropped_requests']+m['blocked_requests'];st.markdown(f'<div class="status {"bad" if impacted else ""}"><b>{"INCIDENT ACTIVE" if impacted else "SYSTEM HEALTHY"}</b><br>{impacted:,} requests were blocked or dropped. The animation below uses the exact scenario route, provider selection, failover decision and failure point.</div>',unsafe_allow_html=True)
        render_html_iframe(live_network_html(df,st.session_state.scenario),height=730)
        c1,c2=st.columns([1.2,1])
        with c1:
            fig=px.line(st.session_state.ts,x="bucket",y=["avg_latency_ms"],title="Incident progression");bad=st.session_state.ts[st.session_state.ts.anomaly];fig.add_trace(go.Scatter(x=bad.bucket,y=bad.avg_latency_ms,mode="markers",name="ML anomaly",marker=dict(size=11,symbol="x")));st.plotly_chart(fig, width="stretch", key="command_center_incident_progression")
        with c2:
            st.subheader("Live operations feed");events=df[(df.packet_state!="delivered")|(df.retries>0)|(df.failover)].tail(12).sort_values("timestamp_s",ascending=False)
            for _,r in events.head(9).iterrows():
                icon="🟣" if r.packet_state=="blocked" else ("🔴" if r.packet_state=="dropped" else "🟡");st.markdown(f"{icon} **T+{r.timestamp_s:.1f}s · #{r.request_id}**  \n{r.event.replace('_',' ').title()} · {r.cdn_provider} → {r.cloud_provider} · HTTP {r.status_code}")
with browser:
    if "df" not in st.session_state:
        st.info("Run a simulation first.")
    else:
        st.subheader("End-user browser experience")
        st.caption("A safe simulated browser driven by the same request telemetry. It shows what a user would see: slow loading, access denied, rate limiting, network failure, upstream 5xx, stale content and successful recovery.")
        render_html_iframe(browser_simulator_html(st.session_state.df,st.session_state.scenario),height=770)
        b1,b2,b3,b4=st.columns(4)
        d=st.session_state.df
        b1.metric("Browser-visible errors",f"{int(((d.status_code>=400)&(d.status_code!=403)).sum()):,}")
        b2.metric("Security blocks",f"{int((d.status_code==403).sum()):,}")
        b3.metric("Slow navigations",f"{int((d.latency_ms>2500).sum()):,}")
        b4.metric("Stale pages",f"{int((d.get('data_state','consistent')=='stale').sum()) if 'data_state' in d.columns else 0:,}")
with forensics:
    if "df" not in st.session_state:st.info("Run a simulation first.")
    else:
        df=st.session_state.df;mode=st.radio("Packet filter",["Problems first","Failovers","Blocked","Dropped","All"],horizontal=True)
        view=df if mode=="All" else df[df.failover] if mode=="Failovers" else df[df.packet_state==mode.lower()] if mode in {"Blocked","Dropped"} else df[(df.packet_state!="delivered")|(df.failover)|(df.retries>0)]
        if view.empty:st.success("No packets match this filter.")
        else:
            rid=st.selectbox("Request",view.request_id.tail(500).tolist()[::-1]);row=df[df.request_id==rid].iloc[0];st.plotly_chart(packet_replay_figure(row,int(st.session_state.scenario['edge_count']),st.session_state.scenario), width="stretch", key=f"packet_replay_{int(rid)}")
            a,b,c,d,e=st.columns(5);a.metric("Outcome",row.packet_state.upper());b.metric("HTTP",int(row.status_code));c.metric("Latency",f"{row.latency_ms:.0f} ms");d.metric("CDN",row.cdn_provider);e.metric("Cloud",row.cloud_provider)
            st.markdown(f"**Packet story:** Request #{int(row.request_id)} entered from **{row.region}**, was steered to **{row.cdn_provider}**, then to **{row.cloud_provider}** using **{row.steering_reason}**. It {'used failover and ' if row.failover else ''}{'stopped at '+str(row.drop_stage)+' because '+str(row.block_reason or row.event) if row.packet_state!='delivered' else 'completed from '+str(row.source)+'.'}")
            values=[row.waf_action,row.threat_type or "None",row.cache_status,row.origin_pool,bool(row.failover),row.data_state,row.tls_state,row.event]
            safe_values=["" if pd.isna(v) else str(v) for v in values]
            st.code(row.path,language=None);st.dataframe(pd.DataFrame({"Field":["WAF action","Threat","Cache","Origin pool","Failover","Data state","TLS","Event"],"Value":safe_values}),hide_index=True,width="stretch")
with observe:
    if "df" not in st.session_state:st.info("Run a simulation first.")
    else:
        df=st.session_state.df;ts=st.session_state.ts;c1,c2=st.columns(2);c1.plotly_chart(px.area(ts,x="bucket",y=["request_rate","origin_rate","failover_rate"],title="Traffic, origin dependency and failover"), width="stretch", key="observe_traffic_origin_failover");c2.plotly_chart(px.line(ts,x="bucket",y=["cache_hit_rate","error_rate"],title="Cache protection and error rate"), width="stretch", key="observe_cache_error")
        c3,c4=st.columns(2);c3.plotly_chart(px.sunburst(df,path=["cdn_provider","cloud_provider","packet_state","event"],title="Provider and outcome drill-down"), width="stretch", key="observe_provider_outcome");c4.plotly_chart(px.histogram(df,x="latency_ms",color="packet_state",nbins=70,title="Latency distribution"), width="stretch", key="observe_latency_distribution")
        c5,c6=st.columns(2);c5.plotly_chart(px.bar(df.groupby(["cdn_provider","packet_state"]).size().reset_index(name="requests"),x="cdn_provider",y="requests",color="packet_state",title="CDN delivery outcomes"), width="stretch", key="observe_cdn_outcomes");c6.plotly_chart(px.bar(df.groupby(["cloud_provider","origin_pool"]).size().reset_index(name="requests"),x="cloud_provider",y="requests",color="origin_pool",title="Cloud-origin routing"), width="stretch", key="observe_cloud_origin_routing")
        slo=st.session_state.get("slo",{});sev=st.session_state.get("severity",{});burn=pd.DataFrame(slo.get("burn_windows",[]));o1,o2,o3,o4=st.columns(4);o1.metric("SLO target",f"{slo.get('target_availability',.999):.3%}");o2.metric("Budget used",f"{slo.get('error_budget_used_ratio',0):.1%}");o3.metric("Budget remaining",f"{slo.get('error_budget_remaining_ratio',0):.1%}");o4.metric("Severity",f"{sev.get('band','n/a')} ({sev.get('score',0)})")
        if not burn.empty:st.plotly_chart(px.bar(burn,x="window_s",y="burn_rate",title="SLO burn rate by window (x budget)",text_auto=".1f"), width="stretch", key="observe_slo_burn")
        anom=ts[ts.anomaly][["bucket","anomaly_score","top_signal","anomaly_reason"]].sort_values("anomaly_score",ascending=False).head(20) if "anomaly" in ts else pd.DataFrame()
        if not anom.empty:st.dataframe(anom,hide_index=True,width="stretch")
        st.dataframe(df.tail(2000),hide_index=True,width="stretch",height=430);st.download_button("Download complete telemetry",df.to_csv(index=False),"cloudedge_multicloud_telemetry.csv","text/csv",width="stretch")
with investigate:
    if "df" not in st.session_state:st.info("Run a simulation first.")
    else:
        st.subheader("Evidence-ranked investigation");st.dataframe(pd.DataFrame(st.session_state.causes),hide_index=True,width="stretch");ev=st.session_state.evidence;c1,c2,c3,c4=st.columns(4);c1.metric("First impact",f"T+{ev['incident_window']['observed_first_impact_s']}s");c2.metric("Affected requests",f"{ev['impact']['affected_requests']:,}");c3.metric("Failover requests",f"{ev.get('routing',{}).get('failover_requests',0):,}");c4.metric("Affected stages",len(ev['impact']['affected_stages']))
        model=st.text_input("OpenRouter model",os.getenv("OPENROUTER_MODEL","openrouter/free"));st.info("OpenRouter connected: AI expands verified evidence into a principal-SRE investigation." if os.getenv("OPENROUTER_API_KEY") else "No API key: the built-in evidence engine still creates a complete RCA and action plan.")
        if st.button("🧠 Generate complete investigation, RCA and action plan",type="primary",width="stretch"):
            with st.spinner("Correlating provider routing, packet paths, failover, cache, security, data consistency and failure domains..."):
                try:st.session_state.report=generate_ai_report(st.session_state.metrics,st.session_state.causes,st.session_state.scenario,model,st.session_state.evidence)
                except Exception as ex:st.warning(f"AI provider unavailable; local report generated. {ex}");st.session_state.report=local_report(st.session_state.metrics,st.session_state.causes,st.session_state.scenario,st.session_state.evidence)
        if st.session_state.get("report"):st.markdown(st.session_state.report);st.download_button("Download RCA report",st.session_state.report,"cloudedge_enterprise_rca.md","text/markdown",width="stretch")
with architecture:
    sc=st.session_state.get("scenario",scenario.to_dict());st.plotly_chart(topology_figure(int(sc['edge_count']),incident_health(sc),sc), width="stretch", key="architecture_topology");st.markdown(f"**Active design:** Client → DNS → WAF → **{sc['primary_cdn']} / {sc['secondary_cdn']}** → Edge → Traffic Director → **{sc['primary_cloud']} / {sc['secondary_cloud']}** → Load Balancer → Origins → Database, storage or identity. Every visual uses this selected scenario and architecture.")
with resilience:
    if "df" not in st.session_state:st.info("Run a simulation to see resilience behavior.")
    else:
        df=st.session_state.df;m=st.session_state.metrics;c1,c2,c3,c4=st.columns(4);c1.metric("Primary CDN share",f"{m['primary_cdn_share']:.1%}");c2.metric("Failover traffic",f"{m['failover_requests']:,}");c3.metric("Secondary cloud",f"{m['secondary_cloud_requests']:,}");c4.metric("Stale data reads",f"{m['stale_data_reads']:,}")
        sc=st.session_state.scenario;timeline=go.Figure();timeline.add_trace(go.Bar(y=["Simulation"],x=[sc['duration_s']],base=[0],orientation="h",name="Simulation window"));timeline.add_trace(go.Bar(y=["Failure injection"],x=[sc['failure_duration_s']],base=[sc['failure_start_s']],orientation="h",name="Incident window"));timeline.update_layout(title="Configured incident and routing window",barmode="overlay",xaxis_title="T+ seconds",height=280);st.plotly_chart(timeline, width="stretch", key="multicloud_incident_timeline")
        st.dataframe(df.groupby(["cdn_provider","cloud_provider","origin_pool","failover","packet_state"]).size().reset_index(name="requests").sort_values("requests",ascending=False),hide_index=True,width="stretch")
with optimize_tab:
    if "metrics" not in st.session_state:st.info("Run a baseline first.")
    else:
        objective=st.selectbox("Optimization objective",["lowest_latency","highest_origin_offload","lowest_cloud_cost","maximum_availability"])
        advanced=st.toggle("Use multi-objective Pareto optimization",True)
        min_availability=st.slider("Min availability constraint",0.0,1.0,0.0,.01)
        max_cloud_cost=st.number_input("Max cloud-cost proxy (GB + req/100k)",0.0,1000000.0,0.0,0.1)
        if st.button("Run configuration search",width="stretch"):
            with st.spinner("Testing candidate CDN configurations..."):
                if advanced:
                    front,opt_df=optimize_pareto(Scenario(**st.session_state.scenario),min_availability=min_availability,max_cloud_cost=max_cloud_cost if max_cloud_cost>0 else None)
                    st.session_state.front_df=front
                    st.session_state.opt_df=opt_df
                    st.session_state.best=front.iloc[0].to_dict() if not front.empty else None
                else:
                    best,opt_df=optimize(Scenario(**st.session_state.scenario),objective);st.session_state.best=best;st.session_state.opt_df=opt_df
        if st.session_state.get("best"):
            b=st.session_state.best;st.success(f"Recommended: TTL {int(b['ttl_s'])}s · cache {int(b['cache_capacity_objects'])} objects · {int(b['edge_count'])} edge POPs")
            if advanced and st.session_state.get("front_df") is not None:
                st.caption("Pareto-efficient set")
                st.dataframe(st.session_state.front_df,hide_index=True,width="stretch")
            st.dataframe(st.session_state.opt_df,hide_index=True,width="stretch")
with runs:
    if "metrics" in st.session_state and st.button("Save current run",width="stretch"):st.success(f"Saved as {get_store().save(st.session_state.scenario,st.session_state.metrics,st.session_state.df,st.session_state.get('ts'))}")
    try:
        store=get_store();st.dataframe(store.list_runs(),hide_index=True,width="stretch")
        cmp=store.compare_latest()
        if not cmp.empty:st.subheader("Run-to-run regression view");st.dataframe(cmp.head(120),hide_index=True,width="stretch")
    except Exception as ex:st.warning(str(ex))
