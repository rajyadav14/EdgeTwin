from __future__ import annotations
import random
from collections import defaultdict
import numpy as np
import pandas as pd
from .cache import EdgeCache
from .models import Scenario
from .topology import REGIONS

API_PATTERNS={"api_spike","mobile_api","gaming_launch","credential_stuffing"}
ATTACK_PATTERNS={"bot","cache_busting","mixed_attack","slowloris","credential_stuffing"}
LARGE_OBJECT_PATTERNS={"video_launch","software_release","live_event"}

class DigitalTwinSimulator:
    """Request-level CDN/cloud digital twin with detection, convergence, overload and recovery phases."""
    def __init__(self, scenario: Scenario):
        self.s=scenario; self.rng=random.Random(scenario.seed); self.nprng=np.random.default_rng(scenario.seed)
        cap=max(1,scenario.cache_capacity_objects//max(1,scenario.edge_count))
        self.caches=[EdgeCache(cap,scenario.eviction_policy,scenario.seed+i) for i in range(scenario.edge_count)]
        self.rows=[]; self.inflight={}; self.edge_load=defaultdict(int); self.origin_requests=0; self.purged=False
        self.circuit_open_until=0.0; self.circuit_events=0; self.queue_delay_total_ms=0.0

    def _rate(self,t):
        b=self.s.requests_per_second; mid=self.s.duration_s*.30<=t<=self.s.duration_s*.72
        if self.s.traffic_pattern in {"flash_crowd","ecommerce_sale"} and mid:return b*5.2
        if self.s.traffic_pattern in {"video_launch","live_event"} and t>=self.s.duration_s*.22:return b*4.3
        if self.s.traffic_pattern=="software_release" and t>=self.s.duration_s*.18:return b*3.6
        if self.s.traffic_pattern=="gaming_launch" and mid:return b*4.0
        if self.s.traffic_pattern=="regional_surge" and t>=self.s.duration_s*.35:return b*2.8
        if self.s.traffic_pattern in ATTACK_PATTERNS:return b*2.4
        if self.s.traffic_pattern in API_PATTERNS and mid:return b*3.3
        return b

    def _incident_phase(self,t):
        s=self.s; start=s.failure_start_s; end=start+s.failure_duration_s
        if s.failure_type=="none": return "baseline"
        if t<start:return "baseline"
        if t>end+s.recovery_validation_s:return "recovered"
        if t>end:return "recovery"
        age=t-start
        if age<s.health_detection_delay_s:return "undetected"
        if age<s.health_detection_delay_s+s.dns_convergence_s:return "converging"
        return "mitigated"

    def _failure_active(self,t):return self.s.failure_type!="none" and self.s.failure_start_s<=t<=self.s.failure_start_s+self.s.failure_duration_s

    def _choose_region(self):
        if self.s.traffic_pattern=="regional_surge" and self.rng.random()<max(.6,self.s.regional_skew):return "India"
        return self.rng.choice(REGIONS[:max(1,min(len(REGIONS),self.s.edge_count))])

    def _overload_probability(self, load_rps, capacity_rps):
        if capacity_rps<=0:return 1.0
        ratio=load_rps/capacity_rps
        if ratio<=.82:return 0.0
        return min(.92,max(0.0,(ratio-.82)/.55))

    def _queue_delay_ms(self, load_rps: float, capacity_rps: float, base_ms: float) -> float:
        if capacity_rps<=0:return base_ms*6
        ratio=load_rps/capacity_rps
        if ratio<=.72:return 0.0
        surge=max(0.0,(ratio-.72)/max(1e-6,1-ratio if ratio<1 else .15))
        delay=float(min(base_ms*8,base_ms*surge*self.rng.uniform(.55,1.45)))
        self.queue_delay_total_ms += delay
        return delay

    def _route(self,t,affected):
        s=self.s; phase=self._incident_phase(t)
        intended_primary=self.rng.random()<s.cdn_traffic_split or not s.multi_cdn_enabled
        attempted_cdn=s.primary_cdn if intended_primary else s.secondary_cdn
        cdn=attempted_cdn; node="CDNPrimary" if intended_primary else "CDNSecondary"
        failover=False; steering=f"{s.steering_policy} weighted"; failed_node=""
        if affected and s.failure_type=="cdn_provider" and intended_primary:
            failed_node="CDNPrimary"
            # Before detection, traffic still enters the failed provider. During convergence, a decaying share remains pinned by resolver/client cache.
            if phase=="undetected": pass
            elif phase=="converging":
                age=t-(s.failure_start_s+s.health_detection_delay_s)
                pinned=max(0.05,1-age/max(1,s.dns_convergence_s))
                if self.rng.random()>pinned and s.multi_cdn_enabled:
                    cdn=s.secondary_cdn;node="CDNSecondary";failover=True;steering="health failover during DNS convergence"
            elif s.multi_cdn_enabled and self.rng.random()<s.failover_success_rate:
                cdn=s.secondary_cdn;node="CDNSecondary";failover=True;steering="primary CDN health check failed; secondary selected"
        primary_cloud=self.rng.random()<s.cloud_traffic_split or not s.active_active
        cloud=s.primary_cloud if primary_cloud else s.secondary_cloud
        cloud_node="CloudPrimary" if primary_cloud else "CloudSecondary"
        return attempted_cdn,cdn,node,cloud,cloud_node,failover,steering,primary_cloud,failed_node

    def _generate_requests(self):
        rid=0;t=0.0
        while t<self.s.duration_s:
            t+=float(self.nprng.exponential(1/max(1,self._rate(t))))
            if t>=self.s.duration_s:break
            rid+=1;self._handle_request(rid,t)
            if self.s.traffic_pattern=="purge" and not self.purged and t>=self.s.purge_at_s:
                for c in self.caches:c.purge()
                self.purged=True

    def _handle_request(self,rid,t):
        s=self.s; phase=self._incident_phase(t); active=self._failure_active(t); f=s.failure_type
        region=self._choose_region(); edge_idx=abs(hash(region))%s.edge_count; edge=f"Edge-{edge_idx+1}"; self.edge_load[edge_idx]+=1
        load_rps=self._rate(t)
        is_bot=self.rng.random()<s.bot_fraction or s.traffic_pattern=="bot"
        object_id=min(s.object_count-1,self.nprng.zipf(1.25)-1); variants=max(1,s.cache_key_variants)
        if s.traffic_pattern=="cache_busting":variants=max(variants,60)
        key=f"obj-{object_id}:v{self.rng.randrange(variants)}"; cache_status=self.caches[edge_idx].get(key,t)
        severity=s.failure_severity
        # Configuration rollouts ramp up then roll back rather than instantly affecting the whole fleet.
        if f=="configuration" and active:
            progress=min(1,max(0,(t-s.failure_start_s)/max(1,s.failure_duration_s*.45)))
            rollout=min(1,s.canary_fraction+progress*(severity-s.canary_fraction))
            affected=self.rng.random()<rollout
        else: affected=active and self.rng.random()<severity
        attempted_cdn,cdn,cdn_node,cloud,cloud_node,failover,steering,primary_cloud,failed_node=self._route(t,affected)
        path=["Client","DNS"]; state="delivered";status=200;source="edge-cache";event="dns_lookup";drop="";reason="";threat="";waf="not_evaluated";retries=0;stale=False;collapsed=False;lat=0.0;origin_pool="primary" if primary_cloud else "secondary";data_state="consistent";tls_state="valid";capacity_state="normal"

        # DNS incidents are partial and resolver-cache dependent.
        if affected and f=="dns":
            fail_prob=.72 if phase in {"undetected","converging"} else .28
            if self.rng.random()<fail_prob:
                lat=900+self.rng.uniform(250,1300);status=self.rng.choice([502,503,504]);source="dns-failure";state="dropped";drop="DNS";event="dns_resolution_or_steering_timeout";failed_node="DNS"
        if state=="delivered":
            path.append("WAF")
            if is_bot:threat=self.rng.choice(["Credential stuffing","Automated scraper","Rate-limit abuse","SQL injection","Bad reputation IP"])
            block=is_bot and s.waf_enabled and self.rng.random()<s.waf_block_rate
            if block:
                lat=s.edge_latency_ms+self.rng.uniform(4,20);status=403;source="waf-block";state="blocked";drop="WAF";event="security_rule_match";reason=threat;waf="blocked";failed_node="WAF"
            else:
                waf="passed" if s.waf_enabled else "disabled";path.append(cdn_node)

        if state=="delivered":
            if affected and f=="certificate" and s.tls_enabled:
                lat=180+self.rng.uniform(70,400);status=525;source="tls-failure";state="blocked";drop=cdn_node;event="tls_handshake_failed";reason="Certificate expired or invalid";tls_state="invalid";failed_node=cdn_node
            elif affected and f=="cdn_provider" and cdn_node=="CDNPrimary":
                lat=650+self.rng.uniform(250,900);status=self.rng.choice([502,503,504]);source="cdn-provider-failure";state="dropped";drop="CDNPrimary";event="cdn_connection_or_service_unavailable";failed_node="CDNPrimary"
            else:
                path.append(edge)
                if affected and f=="edge" and (region=="India" or self.rng.random()<1/max(1,s.edge_count)):
                    # Anycast/BGP withdrawal takes time; later requests can be rerouted to a neighboring POP.
                    if phase in {"undetected","converging"} or self.rng.random()>.94:
                        lat=700+self.rng.uniform(180,700);status=503;source="edge-failure";state="dropped";drop=edge;event="edge_pop_unreachable";failed_node=edge
                    else:
                        edge=f"Edge-{2 if s.edge_count>1 else 1}";path[-1]=edge;failover=True;steering="anycast withdrawal rerouted to neighboring POP";lat+=45

        # Secondary CDN overload after failover.
        if state=="delivered" and failover and cdn==s.secondary_cdn:
            current=self._rate(t)*max(.01,s.cdn_traffic_split)
            capacity=s.requests_per_second*max(.15,s.secondary_cdn_capacity_ratio)
            op=self._overload_probability(current,capacity)
            if self.rng.random()<op:
                capacity_state="secondary_cdn_overloaded"
                if self.rng.random()<s.overload_429_fraction:
                    status=429;source="secondary-cdn-load-shed";state="blocked";drop=cdn_node;event="secondary_cdn_capacity_throttle";reason="Failover traffic exceeded reserved secondary capacity";failed_node=cdn_node
                else:
                    lat+=350+self.rng.uniform(0,850)

        if state=="delivered" and cache_status=="hit":
            lat+=max(2,self.nprng.normal(s.edge_latency_ms,5));source="edge-cache";event="cache_hit"
        elif state=="delivered":
            path += ["TrafficDirector",cloud_node,"LoadBalancer"]
            if affected and f=="quota":
                if self.rng.random()<s.overload_429_fraction:
                    lat=350+self.rng.uniform(120,600);status=429;source="quota-throttle";state="blocked";drop="TrafficDirector";event="provider_quota_exceeded";reason="Cloud/API quota exhausted";failed_node="TrafficDirector"
                else:lat+=180
            elif affected and f=="configuration":
                lat=420+self.rng.uniform(150,650);status=502;source="config-error";state="dropped";drop="LoadBalancer";event="invalid_upstream_configuration";failed_node="LoadBalancer"
            else:
                collapse_key=(edge_idx,key); primary_failed=affected and f in {"origin","region","cloud_provider","capacity"} and primary_cloud
                if primary_failed and s.origin_failover_enabled:
                    age=t-s.failure_start_s
                    forced_failover=t<self.circuit_open_until
                    can_failover=(phase in {"converging","mitigated"} or forced_failover) and self.rng.random()<s.failover_success_rate
                    if can_failover:
                        cloud=s.secondary_cloud;cloud_node="CloudSecondary";origin_pool="secondary";failover=True;steering="origin health failover" if not forced_failover else "origin circuit breaker failover";path[-2]=cloud_node;primary_failed=False
                        # Secondary cloud capacity is not infinite.
                        op=self._overload_probability(self._rate(t)*s.cloud_traffic_split,s.requests_per_second*max(.15,s.secondary_cloud_capacity_ratio))
                        if self.rng.random()<op:
                            capacity_state="secondary_cloud_overloaded"
                            if self.rng.random()<s.overload_429_fraction:
                                status=429;source="secondary-cloud-load-shed";state="blocked";drop="TrafficDirector";event="secondary_cloud_capacity_throttle";reason="Failover demand exceeded secondary cloud headroom";failed_node="CloudSecondary"
                            else:lat+=500+self.rng.uniform(0,800)
                if state=="delivered":
                    if cache_status=="stale" and primary_failed and s.stale_if_error:
                        lat=max(5,self.nprng.normal(s.edge_latency_ms+15,8));source="stale-cache";stale=True;event="stale_served"
                    elif s.request_collapsing and collapse_key in self.inflight and self.inflight[collapse_key]>t:
                        collapsed=True;lat=max(5,self.inflight[collapse_key]-t+s.edge_latency_ms);source="collapsed";event="request_collapsed"
                    elif primary_failed:
                        path.append("OriginPrimary");lat=900+self.rng.uniform(250,1000);status=503;source="origin-failure";state="dropped";drop="OriginPrimary";event="connection_refused_or_timeout";failed_node="CloudPrimary" if f in {"cloud_provider","region","capacity"} else "OriginPrimary";self.circuit_open_until=max(self.circuit_open_until,t+max(5,s.health_detection_delay_s*.6));self.circuit_events+=1
                    else:
                        origin_node="OriginPrimary" if origin_pool=="primary" else "OriginSecondary";path.append(origin_node);self.origin_requests+=1
                        lat += self._queue_delay_ms(load_rps,max(1,s.requests_per_second*1.1),35)
                        lat += self._queue_delay_ms(load_rps,max(1,s.requests_per_second*1.05),20)
                        transfer=(s.avg_object_size_kb*8)/max(1,s.bandwidth_mbps);mult=1
                        if affected and f in {"congestion","route_leak","interconnect"}:
                            mult+=4*severity;path.insert(-1,"Interconnect");failed_node="Interconnect"
                        lat+=max(10,self.nprng.normal(s.origin_latency_ms,20))*mult+transfer;source="origin";event="origin_fetch"
                        if affected and f in {"congestion","route_leak","interconnect"}:
                            event={"congestion":"network_queueing","route_leak":"suboptimal_route","interconnect":"interconnect_degradation"}[f]
                            if self.rng.random()<severity*.08:
                                status=504;source="network-timeout";state="dropped";drop="Interconnect";event="network_path_timeout"
                        if affected and f=="auth" and s.traffic_pattern in API_PATTERNS:
                            path.append("Identity");lat+=400+self.rng.uniform(100,750);status=self.rng.choice([500,503,504]);source="identity-failure";state="dropped";drop="Identity";event="authentication_dependency_error";failed_node="Identity"
                        elif s.traffic_pattern in API_PATTERNS:
                            path.append("Database")
                            if affected and f=="database":
                                lat+=500+self.rng.uniform(300,1200)
                                if self.rng.random()<.72:
                                    status=504;source="database-timeout";state="dropped";drop="Database";event="query_timeout_or_pool_exhaustion";failed_node="Database"
                                else:event="database_queueing"
                            elif affected and f=="replication_lag" and origin_pool=="secondary":
                                lat+=s.replication_lag_ms;data_state="stale";source="secondary-stale-read";event="replication_lag_read";failed_node="Database"
                        elif s.traffic_pattern in LARGE_OBJECT_PATTERNS or (affected and f=="storage"):
                            path.append("Storage")
                            if affected and f=="storage":
                                lat+=350+self.rng.uniform(170,700)
                                if self.rng.random()<.68:
                                    status=500;source="storage-error";state="dropped";drop="Storage";event="object_read_error";failed_node="Storage"
                                else:event="storage_retry_success"
                        loss=s.packet_loss_rate if active and f in {"packet_loss","interconnect","route_leak"} else 0
                        if loss and self.rng.random()<loss:
                            retries=max(1,min(s.origin_retries,1+int(self.rng.random()*max(1,s.origin_retries))));lat+=retries*(s.origin_latency_ms+80)*s.retry_amplification;event="packet_retransmitted"
                            exhaustion=min(.9,loss*(1+retries*.45))
                            if retries>=s.origin_retries and self.rng.random()<exhaustion:
                                status=504;source="packet-loss";state="dropped";drop="Interconnect";event="retry_budget_exhausted";failed_node="Interconnect"
                        if status<500 and status!=429:
                            self.inflight[collapse_key]=t+lat/1000;self.caches[edge_idx].put(key,t,s.ttl_s)
        if status<400:path.append("Client")
        if is_bot:lat*=1.04
        customer_error=status>=500 or status==429
        self.rows.append({"request_id":rid,"timestamp_s":round(t,3),"region":region,"edge":edge,"object":key,"cache_status":cache_status,"source":source,"latency_ms":round(float(lat),2),"status_code":status,"is_bot":is_bot,"served_stale":stale,"collapsed":collapsed,"failure_active":active,"incident_phase":phase,"packet_state":state,"drop_stage":drop,"failed_node":failed_node,"block_reason":reason,"threat_type":threat,"waf_action":waf,"event":event,"retries":retries,"path":" → ".join(path),"path_nodes":path,"attempted_cdn":attempted_cdn,"cdn_provider":cdn,"cloud_provider":cloud,"origin_pool":origin_pool,"failover":failover,"steering_reason":steering,"data_state":data_state,"tls_state":tls_state,"capacity_state":capacity_state,"customer_error":customer_error})

    def run(self):
        self._generate_requests();df=pd.DataFrame(self.rows)
        if df.empty:return df,{}
        total=len(df);hits=int((df.source=="edge-cache").sum());successful=int((~df.customer_error).sum());origin_bytes=self.origin_requests*self.s.avg_object_size_kb*1024
        incident=df[df.failure_active]; baseline=df[df.incident_phase=="baseline"]
        metrics={"requests":total,"cache_hit_ratio":hits/total,"origin_offload":1-self.origin_requests/total,"avg_latency_ms":float(df.latency_ms.mean()),"p95_latency_ms":float(df.latency_ms.quantile(.95)),"p99_latency_ms":float(df.latency_ms.quantile(.99)),"availability":successful/total,"error_rate":1-successful/total,"incident_error_rate":float(incident.customer_error.mean()) if len(incident) else 0.0,"baseline_error_rate":float(baseline.customer_error.mean()) if len(baseline) else 0.0,"origin_requests":self.origin_requests,"bandwidth_to_origin_gb":origin_bytes/(1024**3),"collapsed_requests":int(df.collapsed.sum()),"stale_served":int(df.served_stale.sum()),"blocked_requests":int((df.packet_state=="blocked").sum()),"dropped_requests":int((df.packet_state=="dropped").sum()),"retransmissions":int(df.retries.sum()),"failover_requests":int(df.failover.sum()),"secondary_cloud_requests":int((df.origin_pool=="secondary").sum()),"stale_data_reads":int((df.data_state=="stale").sum()),"primary_cdn_share":float((df.cdn_provider==self.s.primary_cdn).mean()),"overload_events":int((df.capacity_state!="normal").sum())}
        metrics["queue_delay_ms_avg"]=float(self.queue_delay_total_ms/max(1,total));metrics["circuit_breaker_activations"]=int(self.circuit_events)
        return df,metrics
