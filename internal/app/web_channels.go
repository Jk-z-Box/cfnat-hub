package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func (w *webServer) registerChannelRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/channels", w.requireAuth(w.handleAPIChannels))
	mux.HandleFunc("/api/channel/config", w.requireAuth(w.handleAPIChannelConfig))
	mux.HandleFunc("/api/channel/action", w.requireAuth(w.handleAPIChannelAction))
	mux.HandleFunc("/api/channel/runtime", w.requireAuth(w.handleAPIChannelRuntime))
	mux.HandleFunc("/api/channel/test-speed-url", w.requireAuth(w.handleAPIChannelTestSpeedURL))
}

func writeWebJSON(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func (w *webServer) handleAPIChannels(rw http.ResponseWriter, r *http.Request) {
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":       true,
		"channels": w.app.channelsSummarySlice(),
	})
}

func (w *webServer) handleAPIChannelRuntime(rw http.ResponseWriter, r *http.Request) {
	ch := hubproto.NormalizeProvider(r.URL.Query().Get("channel"))
	target := w.app.channel(ch)
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":      true,
		"channel": ch,
		"data":    target.buildRuntimeSnapshot(r.Context(), false),
	})
}

func (w *webServer) handleAPIChannelConfig(rw http.ResponseWriter, r *http.Request) {
	ch := hubproto.NormalizeProvider(r.URL.Query().Get("channel"))
	if r.Method == http.MethodPost {
		var body struct {
			Channel string            `json:"channel"`
			Patch   RemoteConfigPatch `json:"patch"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 JSON 请求"})
			return
		}
		if body.Channel != "" {
			ch = hubproto.NormalizeProvider(body.Channel)
		}
		target := w.app.channel(ch)
		if err := target.applyRemoteConfigPatch(r.Context(), body.Patch); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		target.mu.Lock()
		cfg := target.cfg
		st := target.state.DNS
		target.mu.Unlock()
		root := w.app.rootApp()
		root.mu.Lock()
		en := root.cfg.ChannelEnabled(ch)
		root.mu.Unlock()
		view := buildRemoteConfigView(cfg)
		view.Enabled = en
		view.DNSSynced = st.Synced
		view.DNSSyncedIPs = append([]string(nil), st.SyncedIPs...)
		view.DNSLastError = st.LastError
		writeWebJSON(rw, http.StatusOK, map[string]any{
			"ok":       true,
			"message":  hubproto.ProviderDisplayName(ch) + " 通道配置已保存并热生效",
			"config":   view,
			"channels": w.app.channelsSummarySlice(),
		})
		return
	}

	target := w.app.channel(ch)
	target.mu.Lock()
	cfg := target.cfg
	st := target.state.DNS
	target.mu.Unlock()
	root := w.app.rootApp()
	root.mu.Lock()
	en := root.cfg.ChannelEnabled(ch)
	root.mu.Unlock()
	view := buildRemoteConfigView(cfg)
	view.Enabled = en
	view.DNSSynced = st.Synced
	view.DNSSyncedIPs = append([]string(nil), st.SyncedIPs...)
	view.DNSLastError = st.LastError
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":       true,
		"channel":  ch,
		"config":   view,
		"channels": w.app.channelsSummarySlice(),
	})
}

func (w *webServer) handleAPIChannelAction(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "请使用 POST"})
		return
	}
	var body struct {
		Channel string `json:"channel"`
		Action  string `json:"action"`
		Enabled *bool  `json:"enabled"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 JSON 请求"})
		return
	}
	ch := hubproto.NormalizeProvider(body.Channel)
	if ch == "" {
		ch = hubproto.NormalizeProvider(r.URL.Query().Get("channel"))
	}
	target := w.app.channel(ch)
	label := hubproto.ProviderDisplayName(ch)

	switch strings.TrimSpace(body.Action) {
	case "toggle_enabled":
		root := w.app.rootApp()
		root.mu.Lock()
		next := !root.cfg.ChannelEnabled(ch)
		root.mu.Unlock()
		if body.Enabled != nil {
			next = *body.Enabled
		}
		if err := root.applyChannelEnabled(ch, next); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		msg := "已停用 " + label + " 通道"
		if next {
			msg = "已启用 " + label + " 通道并启动转发"
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": msg, "enabled": next, "channels": w.app.channelsSummarySlice()})
	case "scan":
		go func() {
			sctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
			defer cancel()
			if err := target.rescan(sctx, "web"); err != nil && !errors.Is(err, errScanInProgress) && !errors.Is(err, errScanPaused) {
				if target.logger != nil {
					target.logger.Warn("Web 触发通道扫描失败", "channel", ch, "error", err)
				}
			}
		}()
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "已触发 " + label + " 重新扫描", "channels": w.app.channelsSummarySlice()})
	case "toggle_pause":
		paused := target.ToggleScanPause()
		target.broadcastState()
		msg := "已恢复 " + label + " 扫描"
		if paused {
			msg = "已暂停 " + label + " 扫描"
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": msg, "scan_paused": paused, "channels": w.app.channelsSummarySlice()})
	case "toggle_proxy":
		if target.proxy == nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "转发服务未初始化"})
			return
		}
		en := target.proxy.Toggle()
		target.broadcastState()
		msg := "已暂停 " + label + " TCP 转发"
		if en {
			msg = "已恢复 " + label + " TCP 转发"
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": msg, "proxy_enabled": en, "channels": w.app.channelsSummarySlice()})
	case "sync_dns":
		if err := target.syncDNSNow(r.Context()); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "channels": w.app.channelsSummarySlice()})
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": label + " Cloudflare DNS 同步已完成", "dns": target.state.DNS, "channels": w.app.channelsSummarySlice()})
	case "reset_defaults":
		def := config.DefaultChannelConfig(ch)
		if def == nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "仅支持重置 cloudfront / gcore 通道默认源"})
			return
		}
		patch := RemoteConfigPatch{
			IPSources:    &def.IPSources,
			CheckURL:     &def.CheckURL,
			ExcludeColos: &def.ExcludeColos,
		}
		if err := target.applyRemoteConfigPatch(r.Context(), patch); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "已恢复 " + label + " 官方默认 IP 源与探针", "channels": w.app.channelsSummarySlice()})
	default:
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "不支持的操作: " + body.Action})
	}
}

func (w *webServer) handleAPIChannelTestSpeedURL(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "请使用 POST"})
		return
	}
	var body struct {
		Channel string `json:"channel"`
		URL     string `json:"url"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)
	ch := hubproto.NormalizeProvider(body.Channel)
	if body.Channel == "" {
		ch = hubproto.NormalizeProvider(r.URL.Query().Get("channel"))
	}
	target := w.app.channel(ch)
	res := target.testChannelSpeedURL(r.Context(), body.URL)
	writeWebJSON(rw, http.StatusOK, map[string]any{"ok": res.OK, "result": res})
}

const multiCDNSectionHTML = `
<section id="multicdn-panel">
  <div class="section-title">
    <div>
      <h2>多 CDN 通道管理</h2>
      <span class="hint">Cloudflare (:1234) · AWS CloudFront (:1235) · Gcore CDN (:1236) 独立转发池、测速校验与独立子域名 DNS 同步</span>
    </div>
    <button type="button" class="secondary" onclick="mcRefreshAll()">刷新状态</button>
  </div>
  <div id="mc-tabs" style="display:flex;gap:10px;flex-wrap:wrap;margin:12px 0"></div>
  <div id="mc-msg" class="msg" style="display:none"></div>
  <div id="mc-body" style="border:1px solid #e1e8f0;border-radius:16px;padding:14px;background:#fbfcfe">
    <div class="section-title" style="margin-bottom:10px;flex-wrap:wrap">
      <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
        <strong id="mc-title" style="font-size:18px">Cloudflare</strong>
        <span class="pill" id="mc-status-pill">-</span>
        <span class="pill" id="mc-primary-pill">最优: -</span>
      </div>
      <div class="title-actions">
        <button type="button" class="secondary" id="mc-btn-enable" onclick="mcAction('toggle_enabled')">启用通道</button>
        <button type="button" class="secondary" id="mc-btn-proxy" onclick="mcAction('toggle_proxy')">暂停转发</button>
        <button type="button" class="secondary" id="mc-btn-pause" onclick="mcAction('toggle_pause')">暂停扫描</button>
        <button type="button" onclick="mcAction('scan')">立即扫描</button>
      </div>
    </div>
    <div class="grid">
      <div><label>监听地址:端口</label><input id="mc-listen" placeholder="0.0.0.0:1235"></div>
      <div><label>目标端口（CDN 回源）</label><input id="mc-target-port" type="number" min="1" max="65535" value="443"></div>
      <div><label>最大优选延迟 ms</label><input id="mc-max-latency" type="number" min="1" value="800"></div>
      <div><label>健康探测 URL（推荐官方公共地址，不耗免费额度）</label><input id="mc-check-url"></div>
      <div><label>允许 PoP / 机房码（逗号分隔，留空不限）</label><input id="mc-colos" placeholder="如 NRT,SIN,HKG 或 SG1,HK2,TY2"></div>
      <div><label>排除 PoP / 机房码（逗号分隔，AWS 默认排中国区）</label><input id="mc-exclude-colos" placeholder="如 BJS,PEK,SHA,PVG,SZX,CAN,ZHY"></div>
    </div>
    <label>IP 源列表（每行一个 URL / 本地文件 / CIDR，自动识别 AWS / Gcore 官方 JSON）</label>
    <textarea id="mc-ip-sources" style="min-height:68px"></textarea>
    <details class="sub-config" open style="margin-top:12px">
      <summary>测速与省流设置（含一键校验测速地址）</summary>
      <div class="grid">
        <div><label><input style="width:auto" type="checkbox" id="mc-speed-en"> 启用预筛下载测速</label></div>
        <div><label><input style="width:auto" type="checkbox" id="mc-post-en"> 启用入池后逐个测速</label></div>
        <div><label>最低速度门槛 MB/s（预筛）</label><input id="mc-speed-min" type="number" step="0.5" value="5"></div>
        <div><label>入池后最低速度 MB/s</label><input id="mc-post-min" type="number" step="0.5" value="3"></div>
        <div><label>单次测速流量上限 Bytes（0=不限，20971520=20MB）</label><input id="mc-speed-maxbytes" type="number" min="0" value="0"></div>
        <div><label><input style="width:auto" type="checkbox" id="mc-speed-early"> 启用双向早停省流</label></div>
      </div>
      <label>测速地址 URL（AWS 默认官方 awscli.amazonaws.com 免费缓存；Gcore 可填自建缓存文件 URL）</label>
      <div class="source-row">
        <input id="mc-speed-url" placeholder="https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip">
        <button type="button" class="secondary" onclick="mcTestSpeedURL()">校验测速地址</button>
      </div>
      <div id="mc-speed-check-out" class="hint"></div>
    </details>
    <details class="sub-config" open style="margin-top:12px">
      <summary>独立 Cloudflare DNS 同步（同步到此通道专属子域名）</summary>
      <div class="grid">
        <div><label><input style="width:auto" type="checkbox" id="mc-dns-en"> 启用本通道 Cloudflare DNS 同步</label></div>
        <div><label>当前状态：<span id="mc-dns-state" class="hint">-</span></label><button type="button" class="secondary" onclick="mcAction('sync_dns')">立即同步本通道 DNS</button></div>
        <div><label>Cloudflare Zone ID</label><input id="mc-dns-zone" placeholder="32 位十六进制 Zone ID"></div>
        <div><label>专属解析子域名（不同通道不能重复）</label><input id="mc-dns-name" placeholder="如 aws-yx.example.com / gcore-yx.example.com"></div>
        <div><label>同步 IP 数量</label><input id="mc-dns-count" type="number" min="1" value="1"></div>
        <div><label>TTL（1=自动，或 ≥60）</label><input id="mc-dns-ttl" type="number" min="1" value="1"></div>
        <div><label>API Token 环境变量名</label><input id="mc-dns-token-env" placeholder="CF_API_TOKEN"></div>
        <div><label>记录托管标记（Marker，每通道独立防误删）</label><input id="mc-dns-marker" placeholder="managed-by:cfnat-linux:cloudfront"></div>
      </div>
      <div class="hint" id="mc-dns-ips"></div>
    </details>
    <div class="actions">
      <button type="button" onclick="mcSaveConfig()">保存当前通道配置</button>
      <button type="button" class="secondary" id="mc-btn-reset" onclick="mcAction('reset_defaults')" style="display:none">恢复官方默认源</button>
    </div>
    <details style="margin-top:12px">
      <summary>查看当前通道实时节点池（<span id="mc-pool-count">0</span>）</summary>
      <pre id="mc-pool-json" style="max-height:220px">-</pre>
    </details>
  </div>
</section>
<script>
let _mcCur='cloudflare', _mcChannels=[], _mcEnabled=true;
function mcMsg(txt,isErr){const el=document.getElementById('mc-msg');if(!el)return;el.textContent=txt||'';el.style.display=txt?'block':'none';el.style.background=isErr?'#fdecea':'#edf7ed';el.style.borderColor=isErr?'#f5c2c0':'#b9dfbc';}
function mcRenderTabs(list){
  _mcChannels=list||[];
  const box=document.getElementById('mc-tabs');if(!box)return;
  box.innerHTML=_mcChannels.map(c=>{
    const active=c.channel===_mcCur;
    const badge=c.enabled?(c.primary_ip?c.primary_ip+(c.primary_colo?' '+c.primary_colo:'')+' '+(c.primary_latency_ms||0)+'ms':'运行中'):'未启用';
    const cls=active?'':'secondary';
    const border=active?'outline:2px solid #1769e0;':'';
    return '<button type="button" class="'+cls+'" style="'+border+'gap:8px" onclick="mcSelect(\''+c.channel+'\')"><span>'+c.display_name+'</span><span style="font-size:11px;opacity:.88">['+c.listen+'] '+badge+'</span></button>';
  }).join('');
}
function mcSelect(ch){_mcCur=ch;mcRenderTabs(_mcChannels);mcLoadChannel(ch);}
async function mcRefreshAll(){
  try{const r=await fetch('/api/channels');const d=await r.json();if(d&&d.channels){mcRenderTabs(d.channels);}}catch(e){}
  await mcLoadChannel(_mcCur);
}
async function mcLoadChannel(ch){
  try{
    const [cr,rr]=await Promise.all([
      fetch('/api/channel/config?channel='+encodeURIComponent(ch)).then(r=>r.json()),
      fetch('/api/channel/runtime?channel='+encodeURIComponent(ch)).then(r=>r.json())
    ]);
    if(cr&&cr.ok&&cr.config){
      const c=cr.config;_mcEnabled=!!c.enabled;
      if(cr.channels)mcRenderTabs(cr.channels);
      document.getElementById('mc-title').textContent=(ch==='cloudfront'?'AWS CloudFront':ch==='gcore'?'Gcore CDN':'Cloudflare')+'（'+c.listen+'）';
      document.getElementById('mc-btn-enable').textContent=c.enabled?'停用通道':'启用通道';
      document.getElementById('mc-btn-reset').style.display=(ch==='cloudflare')?'none':'inline-flex';
      document.getElementById('mc-listen').value=c.listen||'';
      document.getElementById('mc-target-port').value=c.target_port||443;
      document.getElementById('mc-max-latency').value=c.max_latency_ms||800;
      document.getElementById('mc-check-url').value=c.check_url||'';
      document.getElementById('mc-colos').value=(c.colos||[]).join(',');
      document.getElementById('mc-exclude-colos').value=(c.exclude_colos||[]).join(',');
      document.getElementById('mc-ip-sources').value=(c.ip_sources||[]).join('\n');
      document.getElementById('mc-speed-en').checked=!!c.speed_test_enabled;
      document.getElementById('mc-post-en').checked=!!c.post_pool_enabled;
      document.getElementById('mc-speed-min').value=c.speed_min_mbps||0;
      document.getElementById('mc-post-min').value=c.post_pool_min_mbps||0;
      document.getElementById('mc-speed-maxbytes').value=c.speed_max_bytes||0;
      document.getElementById('mc-speed-early').checked=!!c.speed_early_stop;
      document.getElementById('mc-speed-url').value=c.speed_url||'';
      document.getElementById('mc-dns-en').checked=!!c.dns_enabled;
      document.getElementById('mc-dns-zone').value=c.dns_zone_id||'';
      document.getElementById('mc-dns-name').value=c.dns_record_name||'';
      document.getElementById('mc-dns-count').value=c.dns_sync_count||1;
      document.getElementById('mc-dns-ttl').value=c.dns_ttl||1;
      document.getElementById('mc-dns-token-env').value=c.dns_token_env||'CF_API_TOKEN';
      document.getElementById('mc-dns-marker').value=c.dns_marker||'';
      document.getElementById('mc-dns-state').textContent=c.dns_enabled?(c.dns_synced?'已同步':'未同步'+(c.dns_last_error?' · '+c.dns_last_error:'')):'未启用';
      document.getElementById('mc-dns-ips').textContent=(c.dns_synced_ips&&c.dns_synced_ips.length)?('已同步 IP: '+c.dns_synced_ips.join(', ')):'';
    }
    if(rr&&rr.ok&&rr.data){
      const d=rr.data;
      document.getElementById('mc-status-pill').textContent=d.status||'-';
      document.getElementById('mc-primary-pill').textContent='最优: '+(d.primary_ip||'暂无');
      document.getElementById('mc-btn-proxy').textContent=d.proxy_enabled?'暂停转发':'恢复转发';
      document.getElementById('mc-btn-pause').textContent=d.scan_paused?'恢复扫描':'暂停扫描';
      const targets=d.targets||[];
      document.getElementById('mc-pool-count').textContent=targets.length;
      document.getElementById('mc-pool-json').textContent=targets.length?targets.map(t=>t.ip+'  '+t.latency_ms+'ms'+(t.handshake_ms?' hs='+t.handshake_ms+'ms':'')+(t.colo?' ['+t.colo+']':'')+(t.speed_mbps?' '+t.speed_mbps.toFixed(1)+'MB/s':'')+'  '+t.status).join('\n'):'暂无节点';
    }
  }catch(e){}
}
async function mcSaveConfig(){
  const splitCSV=id=>document.getElementById(id).value.split(/[,\s]+/).map(s=>s.trim().toUpperCase()).filter(Boolean);
  const patch={
    listen:document.getElementById('mc-listen').value.trim(),
    target_port:parseInt(document.getElementById('mc-target-port').value,10)||443,
    max_latency_ms:parseInt(document.getElementById('mc-max-latency').value,10)||800,
    check_url:document.getElementById('mc-check-url').value.trim(),
    colos:splitCSV('mc-colos'),
    exclude_colos:splitCSV('mc-exclude-colos'),
    ip_sources:document.getElementById('mc-ip-sources').value.split('\n').map(s=>s.trim()).filter(Boolean),
    speed_test_enabled:document.getElementById('mc-speed-en').checked,
    post_pool_enabled:document.getElementById('mc-post-en').checked,
    speed_min_mbps:parseFloat(document.getElementById('mc-speed-min').value)||0,
    post_pool_min_mbps:parseFloat(document.getElementById('mc-post-min').value)||0,
    speed_max_bytes:parseInt(document.getElementById('mc-speed-maxbytes').value,10)||0,
    speed_early_stop:document.getElementById('mc-speed-early').checked,
    speed_url:document.getElementById('mc-speed-url').value.trim(),
    dns_enabled:document.getElementById('mc-dns-en').checked,
    dns_zone_id:document.getElementById('mc-dns-zone').value.trim(),
    dns_record_name:document.getElementById('mc-dns-name').value.trim(),
    dns_sync_count:parseInt(document.getElementById('mc-dns-count').value,10)||1,
    dns_ttl:parseInt(document.getElementById('mc-dns-ttl').value,10)||1,
    dns_token_env:document.getElementById('mc-dns-token-env').value.trim()||'CF_API_TOKEN',
    dns_marker:document.getElementById('mc-dns-marker').value.trim()
  };
  try{
    const r=await fetch('/api/channel/config?channel='+encodeURIComponent(_mcCur),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:_mcCur,patch})});
    const d=await r.json();
    if(!d.ok){mcMsg('保存失败：'+(d.error||'未知错误'),true);return;}
    mcMsg(d.message||'已保存',false);
    if(d.channels)mcRenderTabs(d.channels);
    await mcLoadChannel(_mcCur);
  }catch(e){mcMsg('保存请求失败：'+e.message,true);}
}
async function mcAction(act){
  const body={channel:_mcCur,action:act};
  if(act==='toggle_enabled')body.enabled=!_mcEnabled;
  try{
    const r=await fetch('/api/channel/action?channel='+encodeURIComponent(_mcCur),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d=await r.json();
    if(!d.ok){mcMsg('操作失败：'+(d.error||'未知错误'),true);return;}
    mcMsg(d.message||'操作成功',false);
    if(d.channels)mcRenderTabs(d.channels);
    setTimeout(()=>mcLoadChannel(_mcCur),350);
  }catch(e){mcMsg('请求失败：'+e.message,true);}
}
async function mcTestSpeedURL(){
  const out=document.getElementById('mc-speed-check-out');
  const url=document.getElementById('mc-speed-url').value.trim();
  out.textContent='正在通过边缘节点试拉 64KB 校验测速地址...';
  try{
    const r=await fetch('/api/channel/test-speed-url?channel='+encodeURIComponent(_mcCur),{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({channel:_mcCur,url})});
    const d=await r.json();const res=d&&d.result||{};
    if(res.ok){
      out.style.color='var(--green)';
      out.textContent='✅ 校验通过 | IP: '+res.tested_ip+' | HTTP '+res.status_code+' | PoP: '+(res.pop||'-')+' | 缓存: '+(res.cache_header||'-')+' | 大小: '+Math.round((res.content_length||0)/1024/1024*10)/10+' MB | 样本速率: '+(res.sample_mbps||0)+' MB/s';
    }else{
      out.style.color='var(--red)';
      out.textContent='❌ 校验失败 | IP: '+(res.tested_ip||'-')+' | HTTP '+(res.status_code||'-')+' | '+(res.error||'未知原因');
    }
  }catch(e){out.style.color='var(--red)';out.textContent='❌ 请求失败：'+e.message;}
}
mcRefreshAll();
</script>
`
