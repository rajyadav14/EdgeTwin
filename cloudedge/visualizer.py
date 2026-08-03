from __future__ import annotations
import ast,html,json,re
import pandas as pd
import plotly.graph_objects as go

NODE_POS={
"Client":(4,50),"DNS":(14,22),"WAF":(24,50),"CDNPrimary":(36,30),"CDNSecondary":(36,70),
"Edge-1":(48,14),"Edge-2":(48,34),"Edge-3":(48,55),"Edge-4":(48,76),"Edge-5":(48,6),"Edge-6":(48,91),"Edge-7":(48,24),"Edge-8":(48,66),
"TrafficDirector":(59,50),"Interconnect":(68,18),"CloudPrimary":(70,38),"CloudSecondary":(70,72),
"LoadBalancer":(78,50),"OriginPrimary":(87,36),"OriginSecondary":(87,68),"Database":(96,30),"Storage":(96,54),"Identity":(96,76),"Network":(67,88)}
ICONS={"Client":"👤","DNS":"🌐","WAF":"🛡️","CDNPrimary":"⚡","CDNSecondary":"⚡","TrafficDirector":"🔀","Interconnect":"🔗","CloudPrimary":"☁️","CloudSecondary":"☁️","LoadBalancer":"⚖️","OriginPrimary":"🖥️","OriginSecondary":"🖥️","Database":"🗄️","Storage":"💾","Identity":"🔐","Network":"📡"}

def _repair_text(value)->str:
    if value is None:
        return ""
    text = str(value)
    if any(x in text for x in ("Ã", "Â", "ð", "�")):
        try:
            fixed = text.encode("latin1").decode("utf-8")
            if fixed.count("�") <= text.count("�"):
                text = fixed
        except Exception:
            pass
    return text.replace("\ufffd", "")

def _path(row):
    raw=row.get("path_nodes",[])
    if isinstance(raw,str):
        try:return ast.literal_eval(raw)
        except Exception:return [x.strip() for x in str(row.get("path","")).split("→") if x.strip()]
    return list(raw)

def _safe(n):return re.sub(r'[^a-zA-Z0-9_-]','-',n)
def _kind(n):
    if n.startswith("Edge-"):return "edge"
    return {"Client":"client","DNS":"dns","WAF":"security","CDNPrimary":"cdn","CDNSecondary":"cdn alt","TrafficDirector":"director","Interconnect":"network","CloudPrimary":"cloud","CloudSecondary":"cloud alt","LoadBalancer":"lb","OriginPrimary":"origin","OriginSecondary":"origin alt","Database":"database","Storage":"storage","Identity":"identity","Network":"network"}.get(n,"service")

def _labels(s):
    return {
        "CDNPrimary":_repair_text(s.get("primary_cdn","Primary CDN")),
        "CDNSecondary":_repair_text(s.get("secondary_cdn","Secondary CDN")),
        "CloudPrimary":_repair_text(s.get("primary_cloud","Primary Cloud")),
        "CloudSecondary":_repair_text(s.get("secondary_cloud","Secondary Cloud")),
        "OriginPrimary":"Primary Origin",
        "OriginSecondary":"Failover Origin",
        "TrafficDirector":"Traffic Director",
        "LoadBalancer":"Load Balancer",
    }

def live_network_html(df:pd.DataFrame,scenario:dict,max_events:int=120)->str:
    parts=[]
    if "incident_phase" in df.columns:
        for phase in ["baseline","undetected","converging","mitigated","recovery","recovered"]:
            q=df[df.incident_phase==phase]
            if not q.empty: parts.append(q.sample(min(max(4,max_events//12),len(q)),random_state=11))
    problem=df[(df.packet_state!="delivered") | (df.failover) | (df.retries>0)]
    if not problem.empty: parts.append(problem.tail(max_events//2))
    sample=pd.concat(parts,ignore_index=False).drop_duplicates("request_id").sort_values("timestamp_s").tail(max_events) if parts else df.tail(max_events).copy()
    events=[]
    for _,r in sample.iterrows():
        p=_path(r)
        events.append({"id":int(r.request_id),"path":p,"state":str(r.packet_state),"status":int(r.status_code),"latency":round(float(r.latency_ms)),"event":str(r.event),"stage":str(r.drop_stage or r.source),"region":_repair_text(r.region),"reason":_repair_text(r.block_reason or ""),"retries":int(r.retries),"source":str(r.source),"bot":bool(r.is_bot),"cdn":_repair_text(r.get("cdn_provider","")),"cloud":_repair_text(r.get("cloud_provider","")),"failover":bool(r.get("failover",False)),"steering":_repair_text(r.get("steering_reason","")),"cache":_repair_text(r.get("cache_status","")),"data":_repair_text(r.get("data_state","consistent")),"phase":str(r.get("incident_phase","baseline")),"failed":_repair_text(r.get("failed_node","")),"attempted":_repair_text(r.get("attempted_cdn",r.get("cdn_provider",""))),"capacity":_repair_text(r.get("capacity_state","normal"))})
    ec=int(scenario.get("edge_count",4));labels=_labels(scenario)
    nodes=["Client","DNS","WAF","CDNPrimary"]+(["CDNSecondary"] if scenario.get("multi_cdn_enabled",True) else [])+[f"Edge-{i+1}" for i in range(ec)]+["TrafficDirector","Interconnect","CloudPrimary","CloudSecondary","LoadBalancer","OriginPrimary","OriginSecondary","Database","Storage","Identity"]
    links=[("Client","DNS"),("DNS","WAF"),("WAF","CDNPrimary")]+([("WAF","CDNSecondary")] if scenario.get("multi_cdn_enabled",True) else [])
    for c in ["CDNPrimary"]+(["CDNSecondary"] if scenario.get("multi_cdn_enabled",True) else []):links += [(c,f"Edge-{i+1}") for i in range(ec)]
    links += [(f"Edge-{i+1}","TrafficDirector") for i in range(ec)]+[("TrafficDirector","CloudPrimary"),("TrafficDirector","CloudSecondary"),("TrafficDirector","Interconnect"),("Interconnect","CloudPrimary"),("Interconnect","CloudSecondary"),("CloudPrimary","LoadBalancer"),("CloudSecondary","LoadBalancer"),("LoadBalancer","OriginPrimary"),("LoadBalancer","OriginSecondary"),("OriginPrimary","Database"),("OriginPrimary","Storage"),("OriginPrimary","Identity"),("OriginSecondary","Database"),("OriginSecondary","Storage"),("OriginSecondary","Identity")]
    node_html=''.join(f'<div class="node {_kind(n)}" id="n-{_safe(n)}" style="left:{NODE_POS[n][0]}%;top:{NODE_POS[n][1]}%"><span>{ICONS.get(n,"⚡") if not n.startswith("Edge-") else "📍"}</span><b>{html.escape(_repair_text(labels.get(n,n)))}</b><small id="s-{_safe(n)}">HEALTHY</small></div>' for n in nodes)
    line_html=''.join(f'<line data-a="{_safe(a)}" data-b="{_safe(b)}" />' for a,b in links)
    payload=json.dumps(events).replace('</','<\\/');desc=html.escape(_repair_text(scenario.get('description','')))
    return f'''<div id="lab"><style>
#lab{{font-family:Inter,system-ui;color:#edf7ff;background:radial-gradient(circle at 52% 42%,#122e4c 0,#071521 52%,#03080e 100%);border:1px solid #29465f;border-radius:24px;overflow:hidden;box-shadow:inset 0 0 100px #0008,0 20px 55px #0005}}
#lab .top{{display:flex;justify-content:space-between;align-items:center;padding:12px 16px;background:#07121ee8;border-bottom:1px solid #24415b;gap:10px;flex-wrap:wrap}}#lab .title{{display:flex;gap:10px;align-items:center;font-weight:800}}#lab .dot{{width:10px;height:10px;border-radius:50%;background:#45e397;box-shadow:0 0 18px #45e397;animation:p 1.3s infinite}}#lab .desc{{font-size:10px;color:#8ca9bf;max-width:520px}}
#lab button{{background:#10263b;color:#edf7ff;border:1px solid #345977;border-radius:9px;padding:7px 11px;cursor:pointer}}#lab input{{accent-color:#43d6ff}}#lab .stage{{position:relative;height:650px;overflow:hidden}}#lab svg{{position:absolute;inset:0;width:100%;height:100%}}#lab line{{stroke:#2b526e;stroke-width:.34;stroke-dasharray:1.5 1.2;vector-effect:non-scaling-stroke;opacity:.72}}
#lab .node{{position:absolute;transform:translate(-50%,-50%);width:102px;min-height:65px;padding:8px 6px;border-radius:14px;text-align:center;background:linear-gradient(180deg,#18354d,#0a1b2b);border:1px solid #3b6481;box-shadow:0 10px 28px #0009;transition:.22s;z-index:3}}#lab .node.alt{{border-style:dashed;opacity:.92}}#lab .node span{{font-size:21px;display:block}}#lab .node b{{font-size:11px;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}}#lab .node small{{font-size:8px;color:#61e7a5;letter-spacing:.08em}}#lab .node.active{{border-color:#56dcff;box-shadow:0 0 30px #37ceff88;transform:translate(-50%,-50%) scale(1.09)}}#lab .node.failed{{border-color:#ff5c72;background:#3d111b;animation:shake .35s}}#lab .node.failed small{{color:#ff8191}}#lab .node.blocked{{border-color:#c186ff;background:#2d1542;box-shadow:0 0 28px #a85af788}}#lab .node.failover{{border-color:#ffc65b;background:#392b10;box-shadow:0 0 24px #ffc65b66}}#lab .packet{{position:absolute;width:14px;height:14px;border-radius:50%;background:#55e6ff;box-shadow:0 0 8px #55e6ff,0 0 25px #27b9ff;transform:translate(-50%,-50%);z-index:8;transition:left .42s linear,top .42s linear}}#lab .packet.bot{{background:#ffbd4a;box-shadow:0 0 8px #ffbd4a,0 0 25px #ff8a00}}#lab .packet.fail{{background:#ff546d;animation:boom .55s forwards}}#lab .packet.block{{background:#bd72ff;animation:boom .55s forwards}}
#lab .hud{{position:absolute;left:14px;bottom:14px;width:330px;background:#06111de9;border:1px solid #31516b;border-radius:15px;padding:12px;z-index:9}}#lab .hud h4{{margin:0 0 5px}}#lab .bar{{height:6px;background:#1a3348;border-radius:9px;overflow:hidden;margin:8px 0}}#lab .bar i{{display:block;height:100%;background:#43d6ff;width:0;transition:.25s}}#lab .kv{{display:grid;grid-template-columns:1fr 1fr;gap:4px 9px;font-size:10px;color:#9ab2c4}}#lab .kv b{{color:#f1f8ff;text-align:right}}#lab .console{{position:absolute;right:14px;bottom:14px;width:360px;height:165px;overflow:hidden;background:#06111de9;border:1px solid #31516b;border-radius:15px;padding:10px;z-index:9;font:10px ui-monospace,monospace;color:#91a9bc}}#lab .console div{{padding:3px 0;border-bottom:1px solid #163047}}#lab .err{{color:#ff7c8f}}#lab .warn{{color:#ffd176}}#lab .ok{{color:#66e4a5}}#lab .route{{position:absolute;top:14px;right:14px;background:#06111de9;border:1px solid #31516b;border-radius:13px;padding:9px 11px;z-index:9;font-size:10px;color:#9fb4c4;max-width:280px}}#lab .route b{{color:#eef8ff}}
@keyframes p{{70%{{box-shadow:0 0 0 13px #45e39700}}}}@keyframes shake{{25%{{margin-left:-4px}}75%{{margin-left:4px}}}}@keyframes boom{{to{{transform:translate(-50%,-50%) scale(3.5);opacity:0}}}}@media(max-width:760px){{#lab .stage{{height:760px}}#lab .node{{width:74px;min-height:54px}}#lab .hud,#lab .console{{width:calc(100% - 28px);right:14px}}#lab .hud{{bottom:190px}}#lab .route{{display:none}}}}
</style><div class="top"><div><div class="title"><span class="dot"></span>LIVE MULTI-CLOUD DIGITAL TWIN <span id="state" style="font-size:10px;color:#8aa0b3">RUNNING</span></div><div class="desc">{desc}</div></div><div><button id="play">⏸ Pause</button> <button id="step">Step</button> <label style="font-size:10px"> Speed <input id="speed" type="range" min="1" max="5" value="3"></label></div></div><div class="stage" id="stage"><svg viewBox="0 0 100 100" preserveAspectRatio="none">{line_html}</svg>{node_html}<div class="route" id="route">Waiting for route decision…</div><div class="hud"><h4 id="pkt">Waiting for packet…</h4><div class="bar"><i id="prog"></i></div><div class="kv"><span>Region</span><b id="region">—</b><span>CDN</span><b id="cdn">—</b><span>Cloud</span><b id="cloud">—</b><span>Cache</span><b id="cache">—</b><span>Latency</span><b id="lat">—</b><span>HTTP</span><b id="http">—</b><span>Current hop</span><b id="hop">—</b><span>Decision</span><b id="decision">—</b></div></div><div class="console" id="console"></div></div></div><script>(()=>{{const ev={payload};let ei=0,hi=0,playing=true,timer;const q=x=>document.getElementById(x),stage=q('stage'),packet=document.createElement('div');packet.className='packet';stage.appendChild(packet);function log(t,c='ok'){{const d=document.createElement('div');d.className=c;d.textContent=new Date().toLocaleTimeString()+'  '+t;q('console').prepend(d);while(q('console').children.length>8)q('console').lastChild.remove()}}function clear(){{document.querySelectorAll('#lab .node').forEach(n=>n.classList.remove('active','failed','blocked','failover'))}}function node(n){{return q('n-'+n.replace(/[^a-zA-Z0-9_-]/g,'-'))}}function place(n){{const el=node(n);if(!el)return;packet.style.left=el.style.left;packet.style.top=el.style.top;el.classList.add('active')}}function next(){{if(!ev.length)return;clear();const e=ev[ei],n=e.path[hi];packet.className='packet'+(e.bot?' bot':'');place(n);q('pkt').textContent='Request #'+e.id+' · '+(e.bot?'Suspicious':'Normal')+' traffic';q('region').textContent=e.region;q('cdn').textContent=e.cdn;q('cloud').textContent=e.cloud;q('cache').textContent=e.cache;q('lat').textContent=e.latency+' ms';q('http').textContent=e.status;q('hop').textContent=n;q('decision').textContent=hi===e.path.length-1?e.state.toUpperCase():'IN TRANSIT';q('prog').style.width=((hi+1)/e.path.length*100)+'%';q('route').innerHTML='<b>'+e.cdn+' → '+e.cloud+'</b><br>'+e.steering+(e.failover?' · FAILOVER ACTIVE':'')+(e.data==='stale'?'<br>⚠ stale replicated data':'');if(e.failover){{const cn=node(e.path.includes('CDNSecondary')?'CDNSecondary':'CloudSecondary');if(cn)cn.classList.add('failover')}}if(hi===0)log('#'+e.id+' accepted from '+e.region,e.bot?'warn':'ok');if(hi===e.path.length-1){{const el=node(n);if(e.state==='blocked'){{if(el)el.classList.add('blocked');packet.classList.add('block');log('#'+e.id+' BLOCKED at '+n+' · '+(e.reason||e.event),'err')}}else if(e.state==='dropped'){{if(el)el.classList.add('failed');packet.classList.add('fail');log('#'+e.id+' DROPPED at '+n+' · '+e.event,'err')}}else{{log('#'+e.id+' delivered via '+e.cdn+'/'+e.cloud+' · '+e.latency+'ms','ok')}}setTimeout(()=>{{ei=(ei+1)%ev.length;hi=0;packet.className='packet'}},Math.max(160,590-(+q('speed').value*70)))}}else hi++}}function loop(){{clearInterval(timer);timer=setInterval(()=>{{if(playing)next()}},Math.max(170,780-(+q('speed').value*110)))}}q('play').addEventListener('click',()=>{{playing=!playing;q('play').textContent=playing?'⏸ Pause':'▶ Play';q('state').textContent=playing?'RUNNING':'PAUSED'}});q('step').addEventListener('click',next);q('speed').addEventListener('input',loop);loop();next()}})();</script>'''

def topology_figure(edge_count:int,health:dict|None=None,scenario:dict|None=None)->go.Figure:
    scenario=scenario or {};health=health or {};labels=_labels(scenario);nodes=["Client","DNS","WAF","CDNPrimary"]+(["CDNSecondary"] if scenario.get('multi_cdn_enabled',True) else [])+[f"Edge-{i+1}" for i in range(edge_count)]+["TrafficDirector","CloudPrimary","CloudSecondary","LoadBalancer","OriginPrimary","OriginSecondary","Database","Storage","Identity"]
    links=[("Client","DNS"),("DNS","WAF"),("WAF","CDNPrimary")]+([("WAF","CDNSecondary")] if scenario.get('multi_cdn_enabled',True) else [])
    for c in ["CDNPrimary"]+(["CDNSecondary"] if scenario.get('multi_cdn_enabled',True) else []):links += [(c,f"Edge-{i+1}") for i in range(edge_count)]
    links += [(f"Edge-{i+1}","TrafficDirector") for i in range(edge_count)]+[("TrafficDirector","CloudPrimary"),("TrafficDirector","CloudSecondary"),("CloudPrimary","LoadBalancer"),("CloudSecondary","LoadBalancer"),("LoadBalancer","OriginPrimary"),("LoadBalancer","OriginSecondary"),("OriginPrimary","Database"),("OriginPrimary","Storage"),("OriginPrimary","Identity"),("OriginSecondary","Database"),("OriginSecondary","Storage")]
    fig=go.Figure()
    for a,b in links:fig.add_trace(go.Scatter(x=[NODE_POS[a][0],NODE_POS[b][0]],y=[100-NODE_POS[a][1],100-NODE_POS[b][1]],mode='lines',line=dict(width=2,color='rgba(95,145,180,.25)'),hoverinfo='skip',showlegend=False))
    for n in nodes:
        status=health.get(n,'healthy');color={'healthy':'#43e09d','degraded':'#ffc857','failed':'#ff5c72','blocked':'#bd72ff','failover':'#48d5ff'}.get(status,'#43e09d')
        label = _repair_text(labels.get(n,n))
        fig.add_trace(go.Scatter(x=[NODE_POS[n][0]],y=[100-NODE_POS[n][1]],mode='markers+text',text=[label],textposition='top center',marker=dict(size=27,color=color,line=dict(width=2,color='white')),hovertemplate=f'{label}<br>{status}<extra></extra>',showlegend=False))
    fig.update_layout(height=560,margin=dict(l=4,r=4,t=10,b=4),xaxis=dict(visible=False,range=[0,100]),yaxis=dict(visible=False,range=[0,100]),paper_bgcolor='rgba(0,0,0,0)',plot_bgcolor='rgba(0,0,0,0)');return fig

def packet_replay_figure(row:pd.Series,edge_count:int,scenario:dict|None=None)->go.Figure:
    path=_path(row);base=topology_figure(edge_count,scenario=scenario);frames=[]
    for i,n in enumerate(path):
        xy=[NODE_POS.get(x,NODE_POS['Client']) for x in path[:i+1]];terminal=i==len(path)-1;color='#55e6ff' if not terminal or row.packet_state=='delivered' else ('#bd72ff' if row.packet_state=='blocked' else '#ff5c72')
        frames.append(go.Frame(name=str(i),data=[go.Scatter(x=[p[0] for p in xy],y=[100-p[1] for p in xy],mode='lines',line=dict(width=5,color='#55e6ff'),showlegend=False),go.Scatter(x=[NODE_POS.get(n,NODE_POS['Client'])[0]],y=[100-NODE_POS.get(n,NODE_POS['Client'])[1]],mode='markers+text',text=[f'#{int(row.request_id)}'],textposition='bottom center',marker=dict(size=21,color=color,line=dict(width=2,color='white')),showlegend=False)]))
    base.add_trace(go.Scatter(x=[],y=[],mode='lines',showlegend=False));base.add_trace(go.Scatter(x=[],y=[],mode='markers',showlegend=False));base.frames=frames;base.update_layout(title=f"Request {int(row.request_id)} · {_repair_text(row.cdn_provider)} → {_repair_text(row.cloud_provider)} · {row.packet_state.upper()} · HTTP {int(row.status_code)}",updatemenus=[dict(type='buttons',buttons=[dict(label='▶ Replay',method='animate',args=[None,{'frame':{'duration':600,'redraw':True},'fromcurrent':True}])])],sliders=[dict(steps=[dict(method='animate',args=[[str(i)],{'mode':'immediate','frame':{'duration':450,'redraw':True}}],label=str(i+1)) for i in range(len(frames))],currentvalue={'prefix':'Hop '})]);return base

def incident_health(s:dict)->dict:
    m={'dns':'DNS','edge':'Edge-1','origin':'OriginPrimary','region':'CloudPrimary','load_balancer':'LoadBalancer','database':'Database','storage':'Storage','certificate':'CDNPrimary','route_leak':'Interconnect','congestion':'Interconnect','packet_loss':'Interconnect','cdn_provider':'CDNPrimary','cloud_provider':'CloudPrimary','interconnect':'Interconnect','replication_lag':'Database','auth':'Identity','quota':'TrafficDirector','configuration':'LoadBalancer','capacity':'CloudPrimary'};n=m.get(s.get('failure_type'));return {n:'failed'} if n else {}

def browser_simulator_html(df:pd.DataFrame,scenario:dict,max_sessions:int=80)->str:
        """Render a safe browser-like end-user simulator driven by packet telemetry."""
        if df.empty:
                return '<div style="padding:2rem;color:white;background:#111827;border-radius:16px">Run a simulation first.</div>'

        problem=df[(df.packet_state!='delivered') | (df.status_code>=400) | (df.failover) | (df.latency_ms>df.latency_ms.quantile(.9))]
        success=df[(df.packet_state=='delivered') & (df.status_code<400)]
        parts=[]
        if not problem.empty: parts.append(problem.tail(max_sessions//2))
        if not success.empty: parts.append(success.sample(min(max_sessions//2,len(success)),random_state=19))
        sample=pd.concat(parts).drop_duplicates('request_id').sort_values('timestamp_s').tail(max_sessions) if parts else df.tail(max_sessions)

        sessions=[]
        for _,r in sample.iterrows():
                status=int(r.status_code);lat=float(r.latency_ms);state=str(r.packet_state);event=str(r.event)
                if status==403: page='access_denied'
                elif status==429: page='rate_limited'
                elif status in (502,503,504): page='service_unavailable'
                elif status>=500: page='server_error'
                elif state=='dropped': page='network_error'
                elif lat>2500: page='slow_page'
                elif str(r.get('data_state','consistent'))=='stale': page='stale_page'
                else: page='success'

                resources=[
                        {'name':'document','type':'HTML','status':status if page!='success' else 200,'ms':round(lat*.44), 'size_kb':max(2,round(lat*.014))},
                        {'name':'app.css','type':'CSS','status':200 if status<500 else 0,'ms':round(lat*.12), 'size_kb':max(1,round(lat*.004))},
                        {'name':'app.js','type':'JS','status':200 if status<500 else 0,'ms':round(lat*.18), 'size_kb':max(2,round(lat*.01))},
                        {'name':'hero.webp','type':'IMG','status':200 if page in ('success','slow_page','stale_page') else 0,'ms':round(lat*.2), 'size_kb':max(8,round(lat*.03))},
                        {'name':'/api/session','type':'XHR','status':status,'ms':round(lat*.36), 'size_kb':max(1,round(lat*.006))},
                ]
                sessions.append({
                    'id':int(r.request_id),'t':round(float(r.timestamp_s),1),'region':_repair_text(r.region),'url':f"https://shop.cloudedge.test/{str(r.get('object_id','home'))}",
                        'title':'CloudEdge Store','status':status,'lat':round(lat),'state':state,'event':event,'page':page,'cdn':_repair_text(r.get('cdn_provider','')),
                    'cloud':_repair_text(r.get('cloud_provider','')),'cache':_repair_text(r.get('cache_status','')),'failover':bool(r.get('failover',False)),
                        'phase':str(r.get('incident_phase','baseline')),'reason':str(r.get('block_reason','') or event).replace('_',' '),
                        'path':str(r.get('path','')),'data':str(r.get('data_state','consistent')),'retries':int(r.get('retries',0)),
                        'resources':resources
                })

        payload=json.dumps(sessions).replace('</','<\\/')
        scenario_name=html.escape(_repair_text(scenario.get('name','Selected scenario')))

        doc='''<div id="browserlab"><style>
#browserlab{font-family:Inter,system-ui;color:#eaf4ff;background:#07111b;border:1px solid #29465f;border-radius:22px;overflow:hidden;box-shadow:0 22px 60px #0006}
#browserlab *{box-sizing:border-box}
#browserlab .tabstrip{display:flex;align-items:center;gap:6px;padding:6px 10px;background:#0f1825;border-bottom:1px solid #263d51;overflow:auto}
#browserlab .t{display:flex;align-items:center;gap:8px;max-width:220px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;padding:7px 10px;background:#162434;border:1px solid #304c62;border-radius:10px;color:#9eb4c5;font-size:11px;cursor:pointer}
#browserlab .t.active{background:#1f3145;color:#eaf4ff;border-color:#59c8f3}
#browserlab .t .x{opacity:.7;cursor:pointer}
#browserlab .newtab{border:1px dashed #3e5f78;padding:6px 10px;border-radius:9px;cursor:pointer}
#browserlab .toolbar{display:flex;align-items:center;gap:8px;padding:10px 13px;background:#111b28;border-bottom:1px solid #2b4257}
#browserlab .lights{display:flex;gap:6px}#browserlab .light{width:11px;height:11px;border-radius:50%;background:#526273}#browserlab .light:nth-child(1){background:#ff5f57}#browserlab .light:nth-child(2){background:#febc2e}#browserlab .light:nth-child(3){background:#28c840}
#browserlab button{background:#1a2b3c;color:#eaf4ff;border:1px solid #38546d;border-radius:8px;padding:6px 10px;cursor:pointer}
#browserlab button:disabled{opacity:.5;cursor:not-allowed}
#browserlab .addresswrap{display:flex;align-items:center;gap:8px;flex:1;background:#07111b;border:1px solid #30495f;border-radius:10px;padding:3px 9px}
#browserlab .secure{color:#62df9d}
#browserlab .address{background:transparent;border:0;outline:none;color:#eaf4ff;flex:1;font-size:12px}
#browserlab .bookmark{font-size:12px;opacity:.85}
#browserlab .progress{height:3px;background:#0c1624}#browserlab .progress i{display:block;height:100%;width:0;background:linear-gradient(90deg,#4fd9ff,#7ce9ff);transition:width .18s linear}
#browserlab .shell{display:grid;grid-template-columns:minmax(0,1fr) 410px;min-height:650px}
#browserlab .viewport{position:relative;background:#f7fafc;color:#17212b;min-height:650px;overflow:hidden}
#browserlab .page{padding:42px;min-height:650px;background:linear-gradient(180deg,#f8fbff,#eef4f8)}
#browserlab .sitebar{display:flex;justify-content:space-between;align-items:center;padding-bottom:22px;border-bottom:1px solid #d9e3ea}
#browserlab .logo{font-weight:800;color:#0b6fa4}
#browserlab .hero{padding:70px 20px;text-align:center}
#browserlab .hero h1{font-size:38px;margin:0 0 10px}
#browserlab .hero p{color:#5d7180}
#browserlab .cta{display:inline-block;margin-top:18px;padding:11px 18px;background:#0b82bd;color:white;border-radius:10px}
#browserlab .grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-top:24px}
#browserlab .card{background:#fff;border:1px solid #d5e1ea;border-radius:11px;padding:12px;text-align:left}
#browserlab .skeleton{height:16px;border-radius:8px;background:linear-gradient(90deg,#dfe8ee,#f4f7f9,#dfe8ee);background-size:200% 100%;animation:shimmer 1.1s infinite;margin:11px auto;max-width:520px}
#browserlab .errorpage{display:flex;min-height:570px;align-items:center;justify-content:center;text-align:center;padding:35px}
#browserlab .errorbox{max-width:560px}
#browserlab .erroricon{font-size:64px}
#browserlab .errorbox h1{font-size:30px;margin:12px 0}
#browserlab .code{font-family:ui-monospace,monospace;color:#657785;background:#e7edf1;padding:9px 13px;border-radius:8px;display:inline-block}
#browserlab .stale{position:absolute;top:16px;right:16px;background:#fff3cd;color:#6b5200;border:1px solid #e5c44e;padding:8px 12px;border-radius:9px;font-size:12px}
#browserlab .devtools{background:#0b121b;border-left:1px solid #2c4357;min-width:0}
#browserlab .dtabs{display:flex;border-bottom:1px solid #2c4357}
#browserlab .dtab{padding:10px 12px;font-size:11px;color:#91a8ba;cursor:pointer}
#browserlab .dtab.active{color:#67d7ff;border-bottom:2px solid #67d7ff}
#browserlab .panel{padding:12px}
#browserlab .summary{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px}
#browserlab .metric{background:#111e2b;border:1px solid #294257;border-radius:10px;padding:9px}
#browserlab .metric small{display:block;color:#8ea6b8;font-size:9px}
#browserlab .metric b{font-size:15px}
#browserlab .view{display:none}#browserlab .view.active{display:block}
#browserlab table{width:100%;border-collapse:collapse;font:10px ui-monospace,monospace}
#browserlab th,#browserlab td{padding:6px;border-bottom:1px solid #1c3041;text-align:left}
#browserlab th{color:#8da5b7}
#browserlab .bad{color:#ff7588}#browserlab .warn{color:#ffd166}#browserlab .ok{color:#66e4a5}
#browserlab .console{margin-top:12px;background:#060c12;border:1px solid #24394b;border-radius:10px;padding:10px;height:138px;overflow:auto;font:10px ui-monospace,monospace;color:#9eb0bd}
#browserlab .history{margin-top:10px;background:#0b1723;border:1px solid #253b4e;border-radius:10px;padding:8px;max-height:120px;overflow:auto;font:10px ui-monospace,monospace}
#browserlab .phase{padding:4px 8px;border-radius:20px;background:#16344a;color:#66d9ff;font-size:10px}
#browserlab .footer{display:flex;justify-content:space-between;align-items:center;padding:9px 13px;background:#0c1722;border-top:1px solid #2c4357;font-size:11px;color:#8fa5b6}
#browserlab input[type="range"]{accent-color:#4bd7ff}
@keyframes shimmer{to{background-position:-200% 0}}
@media(max-width:980px){#browserlab .shell{grid-template-columns:1fr}#browserlab .devtools{border-left:0;border-top:1px solid #2c4357}#browserlab .grid{grid-template-columns:1fr}}
</style>
<div class="tabstrip" id="tabstrip"></div>
<div class="toolbar">
    <div class="lights"><i class="light"></i><i class="light"></i><i class="light"></i></div>
    <button id="back">←</button><button id="forward">→</button><button id="reload">↻</button><button id="home">⌂</button>
    <div class="addresswrap"><span class="secure">🔒</span><input id="url" class="address" value="https://shop.cloudedge.test/"/><span class="bookmark">☆</span></div>
    <button id="play">⏸ Live</button>
    <label style="font-size:10px">Speed <input id="speed" type="range" min="1" max="5" value="3"></label>
</div>
<div class="progress"><i id="prog"></i></div>
<div class="shell">
    <div class="viewport" id="viewport"></div>
    <aside class="devtools">
        <div class="dtabs"><div class="dtab active" data-view="network">Network</div><div class="dtab" data-view="console">Console</div><div class="dtab" data-view="timing">Timing</div></div>
        <div class="panel">
            <div class="summary"><div class="metric"><small>Request</small><b id="rid">—</b></div><div class="metric"><small>Page load</small><b id="lat">—</b></div><div class="metric"><small>HTTP</small><b id="http">—</b></div><div class="metric"><small>Incident phase</small><b id="phase">—</b></div></div>
            <div class="view active" id="view-network"><table><thead><tr><th>Name</th><th>Type</th><th>Status</th><th>Time</th><th>Size</th></tr></thead><tbody id="waterfall"></tbody></table></div>
            <div class="view" id="view-console"><div class="console" id="console"></div></div>
            <div class="view" id="view-timing"><table><tbody id="timing"></tbody></table><div class="history" id="history"></div></div>
        </div>
    </aside>
</div>
<div class="footer"><span>__SCENARIO__</span><span id="route">Waiting for browser session…</span></div>
</div>
<script>(()=>{
const sessions=__PAYLOAD__;
let live=true,timer,globalIndex=0,tabSeed=2;
const tabs=[{id:1,title:'CloudEdge Store',history:[0],idx:0}];
let activeTab=0;
const q=x=>document.getElementById(x);

function page(s){
    if(s.page==='success'||s.page==='stale_page')return `<div class="page">${s.page==='stale_page'?'<div class="stale">⚠ Showing cached data that may be outdated</div>':''}<div class="sitebar"><div class="logo">CloudEdge Store</div><div>Products &nbsp; Orders &nbsp; Account</div></div><div class="hero"><h1>Fast delivery, globally.</h1><p>Your page was delivered through ${s.cdn} and ${s.cloud}.</p><span class="cta">Explore products</span><div class="grid"><div class="card"><b>Edge delivery</b><div>${s.cache}</div></div><div class="card"><b>Cloud route</b><div>${s.cloud}</div></div><div class="card"><b>Region</b><div>${s.region}</div></div></div></div></div>`;
    if(s.page==='slow_page')return `<div class="page"><div class="sitebar"><div class="logo">CloudEdge Store</div><div>Loading…</div></div><div class="hero"><h1>Loading your experience…</h1><div class="skeleton"></div><div class="skeleton" style="width:70%"></div><div class="skeleton" style="width:46%"></div><p>The browser is waiting on a slow network or backend response.</p></div></div>`;
    const m={access_denied:['🛡️','Access denied','The security policy blocked this request.'],rate_limited:['⏱️','Too many requests','Please wait a moment and try again.'],service_unavailable:['☁️','Service temporarily unavailable','The CDN or upstream service could not complete the request.'],server_error:['⚠️','Something went wrong','The server returned an unexpected error.'],network_error:['📡','This site can’t be reached','The connection was interrupted before the page loaded.'],dns_error:['🌐','DNS address not found','The requested hostname could not be resolved.'],not_found:['📄','Page not found','The requested page does not exist in this simulation.']};
    const x=m[s.page]||['⚠️','Page unavailable','The request could not be completed.'];
    return `<div class="errorpage"><div class="errorbox"><div class="erroricon">${x[0]}</div><h1>${x[1]}</h1><p>${x[2]}</p><div class="code">HTTP ${s.status} · ${s.reason}</div></div></div>`;
}

function active(){return tabs[activeTab]}
function currentSession(){const t=active();return sessions[t.history[t.idx]]}
function setProgress(ms){q('prog').style.width='6%';setTimeout(()=>q('prog').style.width='52%',40);setTimeout(()=>q('prog').style.width='84%',Math.max(120,ms*.35));setTimeout(()=>q('prog').style.width='100%',Math.max(220,ms*.72));setTimeout(()=>q('prog').style.width='0%',Math.max(380,ms*.92));}

function redrawTabStrip(){
    const strip=q('tabstrip');
    strip.innerHTML=tabs.map((t,idx)=>`<div class="t ${idx===activeTab?'active':''}" data-tab="${idx}"><span>🌐</span><span>${t.title}</span><span class="x" data-close="${idx}">×</span></div>`).join('')+`<div class="newtab" id="newtab">＋</div>`;
    strip.querySelectorAll('[data-tab]').forEach(el=>el.addEventListener('click',()=>{activeTab=+el.dataset.tab;render(false)}));
    strip.querySelectorAll('[data-close]').forEach(el=>el.addEventListener('click',(e)=>{e.stopPropagation();closeTab(+el.dataset.close)}));
    q('newtab').addEventListener('click',newTab);
}

function render(stepLive=true){
    if(!sessions.length)return;
    const t=active();
    const s=currentSession();
    t.title=(s.title||'CloudEdge Store')+(s.status>=400?` (${s.status})`:'');
    redrawTabStrip();
    q('url').value=s.url;
    q('rid').textContent='#'+s.id;
    q('lat').textContent=s.lat+' ms';
    q('http').textContent=s.status;
    q('phase').textContent=s.phase;
    q('viewport').innerHTML=page(s);
    q('waterfall').innerHTML=s.resources.map(r=>`<tr><td>${r.name}</td><td>${r.type}</td><td class="${r.status>=400||r.status===0?'bad':'ok'}">${r.status||'(failed)'}</td><td>${r.ms} ms</td><td>${r.size_kb} KB</td></tr>`).join('');
    q('console').innerHTML=`<div class="${s.status>=400?'bad':'ok'}">[T+${s.t}s] Navigation #${s.id} → ${s.url}</div><div>Route: ${s.path}</div><div>CDN: ${s.cdn} · Cloud: ${s.cloud} · Cache: ${s.cache}</div><div>${s.failover?'WARN: traffic failed over to alternate provider':'Provider route accepted'}</div><div>${s.retries?'Retry attempts: '+s.retries:'No browser retry required'}</div><div>${s.data==='stale'?'WARN: stale data rendered':'Data state: '+s.data}</div>`;
    q('timing').innerHTML=`<tr><td>DNS lookup</td><td>${Math.max(8,Math.round(s.lat*0.08))} ms</td></tr><tr><td>TCP connect</td><td>${Math.max(10,Math.round(s.lat*0.12))} ms</td></tr><tr><td>TLS handshake</td><td>${Math.max(12,Math.round(s.lat*0.15))} ms</td></tr><tr><td>TTFB</td><td>${Math.max(20,Math.round(s.lat*0.32))} ms</td></tr><tr><td>Content download</td><td>${Math.max(18,Math.round(s.lat*0.33))} ms</td></tr>`;
    q('history').innerHTML=t.history.map((h,ii)=>`<div class="${ii===t.idx?'ok':''}">${ii===t.idx?'●':'○'} ${sessions[h].url}</div>`).join('');
    q('route').innerHTML=`<span class="phase">${s.phase}</span> &nbsp; ${s.cdn} → ${s.cloud} · ${s.state}`;
    q('back').disabled=t.idx<=0;
    q('forward').disabled=t.idx>=t.history.length-1;
    setProgress(s.lat);
    if(stepLive){
        globalIndex=(globalIndex+1)%sessions.length;
        t.history.push(globalIndex);
        if(t.history.length>80)t.history.shift();
        t.idx=t.history.length-1;
    }
}

function newTab(seedIndex){
    const index=typeof seedIndex==='number'?seedIndex:globalIndex;
    tabs.push({id:tabSeed++,title:'New Tab',history:[index],idx:0});
    activeTab=tabs.length-1;
    render(false);
}

function closeTab(idx){
    if(tabs.length===1)return;
    tabs.splice(idx,1);
    if(activeTab>=tabs.length)activeTab=tabs.length-1;
    render(false);
}

function navigateTo(url){
    const t=active();
    const want=(url||'').trim();
    let idx=sessions.findIndex(x=>x.url===want);
    if(idx<0)idx=sessions.findIndex(x=>x.url.includes(want.replace('https://shop.cloudedge.test/','')));
    if(idx<0){
        sessions.push({id:999000+sessions.length,t:0,region:'client',url:want||'https://shop.cloudedge.test/',title:'CloudEdge Store',status:404,lat:120,state:'dropped',event:'not_found',page:want.includes('://')?'not_found':'dns_error',cdn:'—',cloud:'—',cache:'miss',failover:false,phase:'manual',reason:'navigation failed',path:'Client → DNS',data:'consistent',retries:0,resources:[{name:'document',type:'HTML',status:404,ms:55,size_kb:2}]});
        idx=sessions.length-1;
    }
    t.history=t.history.slice(0,t.idx+1);
    t.history.push(idx);
    t.idx=t.history.length-1;
    render(false);
}

function stepBack(){const t=active();if(t.idx>0){t.idx--;render(false)}}
function stepForward(){const t=active();if(t.idx<t.history.length-1){t.idx++;render(false)}}
function reload(){render(false)}
function home(){navigateTo('https://shop.cloudedge.test/home')}
function loop(){clearInterval(timer);timer=setInterval(()=>{if(live)render(true)},Math.max(900,3400-(+q('speed').value*430)))}

q('back').addEventListener('click',stepBack);
q('forward').addEventListener('click',stepForward);
q('reload').addEventListener('click',reload);
q('home').addEventListener('click',home);
q('play').addEventListener('click',()=>{live=!live;q('play').textContent=live?'⏸ Live':'▶ Live'});
q('speed').addEventListener('input',loop);
q('url').addEventListener('keydown',(e)=>{if(e.key==='Enter')navigateTo(q('url').value)});

document.querySelectorAll('.dtab').forEach(t=>t.addEventListener('click',()=>{
    document.querySelectorAll('.dtab').forEach(x=>x.classList.remove('active'));
    t.classList.add('active');
    const v=t.getAttribute('data-view');
    document.querySelectorAll('.view').forEach(x=>x.classList.remove('active'));
    q('view-'+v).classList.add('active');
}));

document.addEventListener('keydown',(e)=>{
    const k=e.key.toLowerCase();
    if((e.metaKey||e.ctrlKey) && k==='l'){e.preventDefault();q('url').focus();q('url').select()}
    if((e.metaKey||e.ctrlKey) && k==='r'){e.preventDefault();reload()}
    if((e.metaKey||e.ctrlKey) && k==='t'){e.preventDefault();newTab(globalIndex)}
    if(e.altKey && e.key==='ArrowLeft'){e.preventDefault();stepBack()}
    if(e.altKey && e.key==='ArrowRight'){e.preventDefault();stepForward()}
});

redrawTabStrip();
render(false);
loop();
})();</script>'''

        return doc.replace('__PAYLOAD__',payload).replace('__SCENARIO__',scenario_name)
