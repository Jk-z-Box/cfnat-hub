package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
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
	mux.HandleFunc("/api/web-settings", w.requireAuth(w.handleAPIWebSettings))
	mux.HandleFunc("/cfnat/hub/regenerate-id", w.requireAuth(w.handleHubRegenerateID))
}

func (w *webServer) handleAPIWebSettings(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "请使用 POST"})
		return
	}
	var body struct {
		WebEnabled  *bool  `json:"web_enabled"`
		WebListen   string `json:"web_listen"`
		WebUsername string `json:"web_username"`
		WebPassword string `json:"web_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "无效的 JSON 请求"})
		return
	}
	root := w.app.rootApp()
	root.configFileMu.Lock()
	root.mu.Lock()
	cfg := root.cfg
	cfgPath := root.configPath
	root.mu.Unlock()
	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			cfg = diskCfg
		}
	}
	if body.WebEnabled != nil {
		cfg.Web.Enabled = *body.WebEnabled
	}
	if strings.TrimSpace(body.WebListen) != "" {
		cfg.Web.Listen = strings.TrimSpace(body.WebListen)
	}
	if strings.TrimSpace(body.WebUsername) != "" {
		cfg.Web.Username = strings.TrimSpace(body.WebUsername)
	}
	if body.WebPassword != "" {
		sum := sha256.Sum256([]byte(body.WebPassword))
		cfg.Web.PasswordSHA256 = hex.EncodeToString(sum[:])
	}
	if err := cfg.Validate(); err != nil {
		root.configFileMu.Unlock()
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if cfgPath != "" {
		if err := config.Save(cfgPath, cfg); err != nil {
			root.configFileMu.Unlock()
			writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}
	root.mu.Lock()
	root.cfg = cfg
	root.mu.Unlock()
	root.configFileMu.Unlock()
	writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "Web 面板设置已保存；修改监听地址或开关后需重启 cfnat 进程生效。"})
}

func writeWebJSON(rw http.ResponseWriter, code int, v any) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(v)
}

func (w *webServer) channelDetailSnapshot(ch string) map[string]any {
	p := hubproto.NormalizeProvider(ch)
	root := w.app.rootApp()
	target := root.channel(p)

	root.mu.Lock()
	enabled := root.cfg.ChannelEnabled(p)
	root.mu.Unlock()

	target.mu.Lock()
	cfg := target.cfg
	state := target.state
	targets := append([]TargetState(nil), state.Targets...)
	recovery := append([]TargetState(nil), state.Recovery...)
	paused := target.scanPaused
	proxyOn := target.proxy != nil && target.proxy.Enabled()
	target.mu.Unlock()

	var statusBuf bytes.Buffer
	PrintStatus(&statusBuf, cfg)
	if len(targets) > 0 {
		statusBuf.WriteString("\n当前健康目标池:\n")
		for _, t := range targets {
			spd := ""
			if t.SpeedMBps > 0 {
				spd = fmt.Sprintf(" %.2f MB/s", t.SpeedMBps)
			}
			colo := ""
			if t.Colo != "" {
				colo = " [" + t.Colo + "]"
			}
			fmt.Fprintf(&statusBuf, "  %s  %dms%s%s  %s\n", t.IP, t.LatencyMS, colo, spd, t.Status)
		}
	}

	primaryColo := ""
	var primaryMS int64
	for _, t := range targets {
		if t.IP.String() == state.PrimaryIP {
			primaryColo = t.Colo
			primaryMS = t.LatencyMS
			break
		}
	}

	speedMain, speedSub := "未启用", "未开启入池后测速"
	if cfg.PostPoolSpeedTest.Enabled {
		sp := state.PostPoolSpeed
		if sp.InProgress {
			if sp.Total > 0 {
				speedMain = fmt.Sprintf("测速中 %d/%d", sp.Checked, sp.Total)
			} else {
				speedMain = "测速中"
			}
			speedSub = fmt.Sprintf("跳过 %d · 剔除 %d", sp.Skipped, sp.Removed)
		} else if sp.LastError != "" && !sp.Completed {
			speedMain = "已中断"
			speedSub = sp.LastError
		} else if sp.Completed {
			speedMain = "已完成"
			speedSub = fmt.Sprintf("跳过 %d · 剔除 %d", sp.Skipped, sp.Removed)
		} else {
			speedMain = "等待"
			speedSub = fmt.Sprintf("门槛 %.1f MB/s", cfg.PostPoolSpeedTest.MinMBps)
		}
	}

	pinnedMain, pinnedSub := "未启用", "未开启免测固定池"
	if state.PinnedPool.Enabled {
		if state.PinnedPool.Total == 0 {
			pinnedMain = "0 个"
			pinnedSub = "暂无固定免测 IP"
		} else {
			pinnedMain = fmt.Sprintf("%d 个", state.PinnedPool.Total)
			if state.PinnedPool.ActiveLimit > 0 || state.PinnedPool.Standby > 0 {
				pinnedSub = fmt.Sprintf("在池 %d · 热备 %d · 冷却 %d", state.PinnedPool.Active, state.PinnedPool.Standby, state.PinnedPool.Cooling)
			} else {
				pinnedSub = fmt.Sprintf("健康 %d · 冷却 %d", state.PinnedPool.Active, state.PinnedPool.Cooling)
			}
		}
	}

	dnsMain, dnsSub := "未启用", "点击下方配置独立子域名"
	if cfg.DNS.Enabled {
		if state.DNS.Synced {
			dnsMain = "已同步"
		} else {
			dnsMain = "未同步"
		}
		dnsSub = valueOr(cfg.DNS.RecordName, "未填写域名")
		if state.DNS.LastError != "" && !state.DNS.Synced {
			dnsSub = state.DNS.LastError
		}
	}

	scanMain := scanSummary(state.Scan)
	scanSub := fmt.Sprintf("健康 %d · 冷却 %d", len(targets), len(recovery))

	stMain := statusText(state.Status)
	if !enabled {
		stMain = "已停用"
	}
	stSub := proxyStatusText(proxyOn) + " · " + func() string {
		if paused {
			return "扫描暂停"
		}
		return "扫描正常"
	}()

	return map[string]any{
		"channel":          p,
		"display_name":     hubproto.ProviderDisplayName(p),
		"enabled":          enabled,
		"listen":           cfg.Listen,
		"status_raw":       state.Status,
		"status":           stMain,
		"status_sub":       stSub,
		"scan":             scanMain,
		"scan_sub":         scanSub,
		"speed":            speedMain,
		"speed_sub":        speedSub,
		"pinned":           pinnedMain,
		"pinned_sub":       pinnedSub,
		"primary_ip":       valueOr(state.PrimaryIP, "暂无"),
		"primary_colo":     primaryColo,
		"primary_ms":       primaryMS,
		"dns":              dnsMain,
		"dns_sub":          dnsSub,
		"dns_enabled":      cfg.DNS.Enabled,
		"dns_record_name":  cfg.DNS.RecordName,
		"dns_synced":       state.DNS.Synced,
		"proxy_on":         proxyOn,
		"scan_paused":      paused,
		"targets_count":    len(targets),
		"recovery_count":   len(recovery),
		"blacklist_count":  len(cfg.IPBlacklist),
		"force_test_count": len(cfg.PostPoolSpeedTest.ForceTestList),
		"exempt_count":     len(cfg.PostPoolSpeedTest.ExemptList),
		"text":             statusBuf.String(),
		"targets":          targets,
		"recovery":         recovery,
		"post_pool_speed":  state.PostPoolSpeed,
		"scan_state":       state.Scan,
	}
}

func (w *webServer) allChannelsDetailMap() map[string]map[string]any {
	out := make(map[string]map[string]any, len(hubproto.AllProviders))
	for _, ch := range hubproto.AllProviders {
		out[ch] = w.channelDetailSnapshot(ch)
	}
	return out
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
	snap := target.buildRuntimeSnapshot(r.Context(), false)
	detail := w.channelDetailSnapshot(ch)
	for k, v := range detail {
		if _, exists := snap[k]; !exists {
			snap[k] = v
		}
	}
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":       true,
		"channel":  ch,
		"data":     snap,
		"channels": w.app.channelsSummarySlice(),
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
		if err := target.applyChannelConfigPatch(r.Context(), body.Patch, true); err != nil {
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
		view := buildRemoteConfigViewOpts(cfg, true)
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
	view := buildRemoteConfigViewOpts(cfg, true)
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
	if body.Channel == "" {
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
					target.logger.Warn("Web 触发通道扫描失败", "error", err)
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
		target.mu.Lock()
		px := target.proxy
		target.mu.Unlock()
		if px == nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "转发服务未初始化"})
			return
		}
		en := px.Toggle()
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
		target.mu.Lock()
		dnsSt := target.state.DNS
		target.mu.Unlock()
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": label + " Cloudflare DNS 同步已完成", "dns": dnsSt, "channels": w.app.channelsSummarySlice()})
	case "clear_lists":
		if err := target.clearManagedIPLists(r.Context()); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if w.app.hubClient != nil {
			w.app.hubClient.ClearChannelSyncBaseline(ch)
		}
		target.broadcastState()
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "message": "已清空 " + label + " 本池三个名单（如开启管理端协同，下次同步将拉回共享名单）", "channels": w.app.channelsSummarySlice()})
	case "reset_defaults":
		def := config.DefaultChannelConfig(ch)
		if def == nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "仅支持重置 cloudfront / cloudfront_v6 / gcore 通道默认源"})
			return
		}
		patch := RemoteConfigPatch{
			IPSources:    &def.IPSources,
			CheckURL:     &def.CheckURL,
			ExcludeColos: &def.ExcludeColos,
		}
		if err := target.applyChannelConfigPatch(r.Context(), patch, true); err != nil {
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

const poolConfigScriptHTML = `<script>
const POOL_LIST = [
  { id: 'cloudflare', label: 'Cloudflare' },
  { id: 'cloudfront', label: 'AWS CloudFront' },
  { id: 'cloudfront_v6', label: 'AWS CloudFront v6' },
  { id: 'gcore', label: 'Gcore CDN' },
];
let _curOvPool = 'cloudflare';
let _curLogMode = 'channel';
let _logES = null;
let _latestHubStatus = null;
let _latestStatusPayload = null;
const _poolConfigs = {};
const _poolListsLoaded = {};
const _poolProfDirty = {};
const _poolProfDraft = {};

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function toastMsg(text, isErr) {
  const el = document.getElementById('global-toast');
  if (!el) return;
  el.textContent = text || '';
  el.style.display = text ? 'block' : 'none';
  el.className = 'msg ' + (isErr ? 'msg-err' : '');
  clearTimeout(window._toastTimer);
  if (text && !isErr) window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, 5000);
}
function poolDisplay(ch) {
  const p = POOL_LIST.find(x => x.id === ch);
  return p ? p.label : ch;
}
function splitLinesVal(val) {
  return String(val || '').split('\n').map(s => s.trim()).filter(Boolean);
}
function splitCSVVal(val) {
  return String(val || '').split(/[,\s]+/).map(s => s.trim().toUpperCase()).filter(Boolean);
}

// ===== Section 1: Overview 3-Pool Switcher & Independent Status/Logs =====
function renderOverviewSwitcher(detailsMap, summaryList) {
  const box = document.getElementById('ov-pool-tabs');
  if (!box) return;
  box.innerHTML = POOL_LIST.map(p => {
    const d = (detailsMap && detailsMap[p.id]) || {};
    const s = (summaryList || []).find(x => x.channel === p.id) || {};
    const enabled = d.enabled !== undefined ? !!d.enabled : !!s.enabled;
    const listen = d.listen || s.listen || '';
    const primary = (d.primary_ip && d.primary_ip !== '暂无') ? d.primary_ip : (s.primary_ip || '');
    const colo = d.primary_colo || s.primary_colo || '';
    const ms = d.primary_ms || s.primary_latency_ms || 0;
    const statusRaw = d.status_raw || s.status || '';
    const active = p.id === _curOvPool;
    const dotCls = !enabled ? 'dot-off' : (statusRaw === 'running' ? 'dot-on' : 'dot-warn');
    const meta = !enabled ? '未启用' : (primary ? (primary + (colo ? ' ' + colo : '') + (ms ? ' ' + ms + 'ms' : '')) : (d.status || '启动中'));
    return '<button type="button" class="pool-tab' + (active ? ' active' : '') + '" onclick="selectOverviewPool(\'' + p.id + '\')">' +
      '<span class="dot ' + dotCls + '"></span>' +
      '<span class="pool-tab-name">' + esc(p.label) + '</span>' +
      (listen ? '<span class="pool-tab-port">' + esc(listen) + '</span>' : '') +
      '<span class="pool-tab-meta">' + esc(meta) + '</span>' +
    '</button>';
  }).join('');
}

function renderOverviewDetail(d) {
  if (!d) return;
  const setCard = (id, main, sub, clsName) => {
    const m = document.getElementById(id);
    const s = document.getElementById(id + '-sub');
    if (m) {
      m.textContent = main || '-';
      m.classList.remove('ok', 'warn', 'bad');
      if (clsName) m.classList.add(clsName);
    }
    if (s) s.textContent = sub || '';
  };
  const stCls = !d.enabled ? '' : (d.status_raw === 'running' ? 'ok' : (d.status_raw === 'error' ? 'bad' : 'warn'));
  setCard('sum-cfnat', d.status || '-', d.status_sub || '', stCls);
  setCard('sum-scan', d.scan || '-', d.scan_sub || '', d.scan === '已完成' ? 'ok' : (d.scan === '失败' ? 'bad' : 'warn'));
  setCard('sum-speed', d.speed || '-', d.speed_sub || '', d.speed === '已完成' ? 'ok' : (d.speed === '已中断' ? 'bad' : 'warn'));
  setCard('sum-pinned', d.pinned || '-', d.pinned_sub || '', d.pinned && d.pinned.includes('个') ? 'ok' : '');
  const pSub = (d.primary_ip && d.primary_ip !== '暂无') ? ((d.primary_colo ? d.primary_colo + ' · ' : '') + (d.primary_ms ? d.primary_ms + ' ms' : '等待延迟')) : '暂无可用 IP';
  setCard('sum-primary', d.primary_ip || '暂无', pSub, '');
  setCard('sum-dns', d.dns || '-', d.dns_sub || '', d.dns === '已同步' ? 'ok' : (d.dns === '未同步' ? 'warn' : ''));

  const enBtn = document.getElementById('ov-btn-enable');
  if (enBtn) enBtn.textContent = d.enabled ? '停用本通道' : '启用本通道';
  const pxBtn = document.getElementById('ov-btn-proxy');
  if (pxBtn) pxBtn.textContent = d.proxy_on ? '暂停转发' : '恢复转发';
  const spBtn = document.getElementById('ov-btn-pause');
  if (spBtn) spBtn.textContent = d.scan_paused ? '恢复扫描' : '暂停扫描';
  const rstBtn = document.getElementById('ov-btn-reset');
  if (rstBtn) rstBtn.style.display = _curOvPool === 'cloudflare' ? 'none' : '';
  const dnsBtn = document.getElementById('ov-btn-dns');
  if (dnsBtn) dnsBtn.disabled = !d.dns_enabled;

  const stPre = document.getElementById('cfnat-status');
  if (stPre) stPre.textContent = d.text || '暂无状态明细';
  const stTitle = document.getElementById('ov-status-summary');
  if (stTitle) stTitle.textContent = '查看 ' + poolDisplay(_curOvPool) + ' 完整运行状态明细（健康 ' + (d.targets_count || 0) + ' / 冷却 ' + (d.recovery_count || 0) + '）';
  const lgTitle = document.getElementById('ov-log-summary');
  if (lgTitle) lgTitle.textContent = '查看 ' + (_curLogMode === 'system' ? '系统公共日志' : (poolDisplay(_curOvPool) + ' 实时日志'));

  const copyBtn = document.getElementById('ov-copy-ip');
  if (copyBtn) {
    const hasIP = d.primary_ip && d.primary_ip !== '暂无';
    copyBtn.style.display = hasIP ? 'inline-flex' : 'none';
    copyBtn.dataset.ip = hasIP ? d.primary_ip : '';
  }
}

function selectOverviewPool(ch) {
  if (_curOvPool === ch) return;
  _curOvPool = ch;
  if (_latestStatusPayload) {
    renderOverviewSwitcher(_latestStatusPayload.channels_detail, _latestStatusPayload.channels);
    renderOverviewDetail((_latestStatusPayload.channels_detail || {})[_curOvPool]);
  }
  reconnectLogs();
}

function setLogMode(mode) {
  _curLogMode = mode === 'system' ? 'system' : 'channel';
  document.querySelectorAll('[data-log-mode]').forEach(b => b.classList.toggle('active', b.dataset.logMode === _curLogMode));
  const lgTitle = document.getElementById('ov-log-summary');
  if (lgTitle) lgTitle.textContent = '查看 ' + (_curLogMode === 'system' ? '系统公共日志' : (poolDisplay(_curOvPool) + ' 实时日志'));
  reconnectLogs();
}

function reconnectLogs() {
  const pre = document.getElementById('realtime-log');
  if (!pre) return;
  if (_logES) { try { _logES.close(); } catch (e) {} _logES = null; }
  const target = _curLogMode === 'system' ? 'system' : _curOvPool;
  pre.textContent = '正在连接 ' + (target === 'system' ? '系统公共日志' : poolDisplay(target) + ' 实时日志') + '...\n';
  pre.dataset.ready = '';
  const es = new EventSource('/logs/events?channel=' + encodeURIComponent(target));
  _logES = es;
  es.addEventListener('reset', ev => {
    try {
      const data = JSON.parse(ev.data);
      const lines = data.lines || [];
      pre.textContent = lines.length ? (lines.join('\n') + '\n') : '暂无本通道日志\n';
      pre.dataset.ready = '1';
      pre.scrollTop = pre.scrollHeight;
    } catch (e) {}
  });
  es.addEventListener('log', ev => {
    try {
      const line = JSON.parse(ev.data).line || '';
      if (!pre.dataset.ready) { pre.textContent = ''; pre.dataset.ready = '1'; }
      pre.textContent = (pre.textContent + line + '\n').slice(-40000);
      pre.scrollTop = pre.scrollHeight;
    } catch (e) {}
  });
  es.onerror = () => {
    if (_logES === es) {
      if (!pre.dataset.ready) pre.textContent = '';
      pre.dataset.ready = '1';
      pre.textContent = (pre.textContent + '日志连接中断，正在重连...\n').slice(-40000);
    }
  };
}

async function copyTextToClipboard(text) {
  if (!text) return false;
  if (navigator.clipboard && window.isSecureContext) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (e) {}
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.top = '-9999px';
    ta.style.left = '-9999px';
    const host = document.querySelector('dialog[open]') || document.body;
    host.appendChild(ta);
    ta.focus();
    ta.select();
    ta.setSelectionRange(0, text.length);
    const ok = document.execCommand('copy');
    ta.remove();
    if (ok) return true;
  } catch (e) {}
  window.prompt('请手动复制', text);
  return false;
}

async function copyPrimaryIP() {
  const btn = document.getElementById('ov-copy-ip');
  const ip = btn && btn.dataset.ip;
  if (!ip) return;
  const ok = await copyTextToClipboard(ip);
  if (ok) {
    btn.textContent = '已复制';
    setTimeout(() => { btn.textContent = '复制'; }, 1200);
  }
}

async function copyWorkerScript(btn) {
  const box = document.getElementById('worker-script-box');
  const txt = box ? box.textContent : '';
  if (!txt) return;
  const ok = await copyTextToClipboard(txt);
  if (ok && btn) {
    btn.textContent = '已复制';
    setTimeout(() => { btn.textContent = '复制 Worker 脚本'; }, 1400);
  }
}

async function ovAction(action) {
  const ch = _curOvPool;
  const body = { channel: ch, action };
  if (action === 'toggle_enabled') {
    const d = (_latestStatusPayload && _latestStatusPayload.channels_detail && _latestStatusPayload.channels_detail[ch]) || {};
    body.enabled = !d.enabled;
  }
  if (action === 'reset_defaults' && !confirm('确认恢复 ' + poolDisplay(ch) + ' 官方默认 IP 源、探测地址与排除地区？')) return;
  try {
    const r = await fetch('/api/channel/action?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
    });
    const d = await r.json();
    if (!d.ok) { toastMsg(poolDisplay(ch) + ' 操作失败：' + (d.error || '未知错误'), true); return; }
    toastMsg(d.message || '操作已执行', false);
    if (action === 'toggle_enabled' || action === 'reset_defaults') loadPoolConfig(ch);
  } catch (e) {
    toastMsg('请求失败：' + e.message, true);
  }
}

function jumpToPoolConfig() {
  const det = document.getElementById('pool-cfg-det-' + _curOvPool);
  if (det) {
    det.open = true;
    det.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }
}

// ===== Section 2: Option A — 3 Peer Collapsible Pool Config Panels =====
function buildPoolPanelHTML(ch, label) {
  const p = 'pc-' + ch + '-';
  const isCF = ch === 'cloudflare';
  const workerBlock = isCF ? (
    '<details class="sub-config"><summary>0 落地机流量 Cloudflare Worker 测速脚本（一键复制）</summary>' +
    '<p class="hint">部署到自己域名下的 Cloudflare Worker，在 Variables and Secrets 添加 <code>SPEED_TOKEN</code> Secret 后，即可填入 <code>https://域名/speed</code> 或 <code>wss://域名/ws</code>。</p>' +
    '<pre id="worker-script-box" style="max-height:200px"></pre>' +
    '<div class="actions"><button type="button" class="secondary" onclick="copyWorkerScript(this)">复制 Worker 脚本</button></div></details>'
  ) : '';
  const hostV6Warn = ch === 'cloudfront_v6' ? (
    '<div id="pc-cloudfront_v6-hostv6-warn" class="msg warn" style="display:none;margin-bottom:10px;align-items:center;justify-content:space-between;gap:10px">' +
      '<span>检测到本机暂无公网 IPv6 地址，AWS CloudFront v6 池将无法连接。</span>' +
      '<button type="button" class="secondary" onclick="jumpToHostIPv6()">前往配置主机 IPv6</button>' +
    '</div>'
  ) : '';
  return (
    '<details class="pool-config-panel" id="pool-cfg-det-' + ch + '" data-pool-cfg="' + ch + '" ontoggle="if(this.open&&!_poolConfigs[\'' + ch + '\'])loadPoolConfig(\'' + ch + '\')">' +
      '<summary class="hub-summary">' +
        '<span class="hub-summary-left">' +
          '<strong style="font-size:16px">' + esc(label) + ' 池</strong>' +
          '<span class="pill" id="' + p + 'sum-port">-</span>' +
          '<span class="pill" id="' + p + 'sum-state">加载中</span>' +
          '<span class="hint" id="' + p + 'sum-dns" style="font-weight:400"></span>' +
          '<span class="hint" id="' + p + 'sum-lists" style="font-weight:400"></span>' +
        '</span>' +
        '<span class="hub-summary-right"><span class="hint" style="font-weight:400">展开独立配置 ▾</span></span>' +
      '</summary>' +
      '<div class="pool-cfg-body">' +
        hostV6Warn +
        '<div id="' + p + 'msg" class="msg" style="display:none"></div>' +

        '<details class="config-group" open><summary>1. 基础与监听端口</summary>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'enabled"> 启用 ' + esc(label) + ' 通道</label>' +
          '<div class="grid">' +
            '<div><label>监听地址:端口</label><input id="' + p + 'listen" placeholder="0.0.0.0:1234"></div>' +
            '<div><label>目标端口（CDN 回源）</label><input id="' + p + 'target-port" type="number" min="1" max="65535" value="443"></div>' +
          '</div>' +
        '</details>' +

        '<details class="config-group" open><summary>2. IP 源设置（含管理端共享 IP 源）</summary>' +
          '<label>自定义 IP 源（每行一个 URL / 本地文件 / CIDR，自动识别 AWS / Gcore 官方 JSON）</label>' +
          '<textarea id="' + p + 'ip-sources" placeholder="' + (isCF ? 'https://www.cloudflare.com/ips-v4' : (ch === 'cloudfront' ? 'https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips' : (ch === 'cloudfront_v6' ? '2600:9000:2000::/36（默认 15s 全扫；也可填 https://ip-ranges.amazonaws.com/ip-ranges.json）' : 'https://api.gcore.com/cdn/public-ip-list'))) + '"></textarea>' +
          '<div class="sub-box">' +
            '<label style="margin-top:0">从管理端获取本池共享 IP 源（仅匹配 ' + esc(label) + '）</label>' +
            '<div id="' + p + 'hub-profiles" class="hint">连接管理端后自动加载本池可用的共享 IP 源...</div>' +
          '</div>' +
        '</details>' +

        '<details class="config-group"><summary>3. 优选与健康（含 PoP 允许 / 排除）</summary>' +
          '<div class="grid">' +
            '<div><label>最大优选延迟 ms</label><input id="' + p + 'max-latency" type="number" min="20"></div>' +
            '<div><label>健康延迟宽出倍率 (1.0–3.0)</label><input id="' + p + 'health-lat-mult" type="number" step="0.1" min="1" max="3"></div>' +
            '<div><label>允许 PoP / 机房码（逗号分隔，留空不限）</label><input id="' + p + 'colos" placeholder="' + (isCF ? '如 HKG,SIN,NRT' : (ch === 'cloudfront' ? '如 NRT,SIN,HKG' : (ch === 'cloudfront_v6' ? '如 NRT,KIX,SIN' : '如 DMK,SG1,TY2'))) + '"></div>' +
            '<div><label>排除 PoP / 机房码（逗号分隔）</label><input id="' + p + 'exclude-colos" placeholder="' + ((ch === 'cloudfront' || ch === 'cloudfront_v6') ? 'BJS,PEK,SHA,PVG,SZX,CAN,ZHY' : '留空不排除') + '"></div>' +
          '</div>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'avail-en"> 启用独立 HTTP/TLS 可用性验证</label>' +
          '<div class="grid">' +
            '<div><label>可用性验证 URL / 业务 SNI</label><input id="' + p + 'check-url"></div>' +
            '<div><label>预期 HTTP 状态码</label><input id="' + p + 'expected-status" type="number" min="100" max="599" value="200"></div>' +
            '<div><label>扫描复筛检测方式</label><select id="' + p + 'scan-probe"><option value="http">HTTP/TLS</option><option value="tcp">TCPing</option><option value="icmp">ICMP</option></select></div>' +
            '<div><label>健康/延迟监控方式</label><select id="' + p + 'health-probe"><option value="http">HTTP/TLS</option><option value="tcp">TCPing</option><option value="icmp">ICMP</option></select></div>' +
            '<div><label>冷却恢复检测方式</label><select id="' + p + 'rec-probe"><option value="http">HTTP/TLS</option><option value="tcp">TCPing</option><option value="icmp">ICMP</option></select></div>' +
            '<div><label>扫描复筛并发</label><input id="' + p + 'scan-conc" type="number" min="1"></div>' +
            '<div><label class="inline-check"><input type="checkbox" id="' + p + 'health-conc-en"> 启用健康检查并发</label><input id="' + p + 'health-conc" type="number" min="1"></div>' +
            '<div><label class="inline-check"><input type="checkbox" id="' + p + 'rec-conc-en"> 启用冷却恢复并发</label><input id="' + p + 'rec-conc" type="number" min="1"></div>' +
            '<div><label>最小健康 IP 数</label><input id="' + p + 'min-healthy" type="number" min="1"></div>' +
            '<div><label>延迟监控间隔 秒</label><input id="' + p + 'lat-interval" type="number" min="1"></div>' +
            '<div><label>TCP 初筛最大值</label><input id="' + p + 'max-cand" type="number" min="1"></div>' +
            '<div><label>池目标数量 (pool_size)</label><input id="' + p + 'pool-size" type="number" min="1"></div>' +
            '<div><label>有效 IP 目标数</label><input id="' + p + 'valid-cnt" type="number" min="1"></div>' +
            '<div><label>TCP 总并发数</label><input id="' + p + 'concurrency" type="number" min="1"></div>' +
            '<div><label>拨号超时 ms</label><input id="' + p + 'dial-timeout" type="number" min="200"></div>' +
            '<div><label class="inline-check"><input type="checkbox" id="' + p + 'scan-en"> 启用定期重扫</label><input id="' + p + 'scan-interval" placeholder="6h"></div>' +
            '<div><label>健康检查间隔（如 60s）</label><input id="' + p + 'health-interval" placeholder="60s"></div>' +
            '<div><label>连续失败进冷却次数</label><input id="' + p + 'health-failures" type="number" min="1" max="20"></div>' +
            '<div><label>冷却时长（如 5m）</label><input id="' + p + 'rec-cooldown" placeholder="5m"></div>' +
            '<div><label>恢复连续成功次数</label><input id="' + p + 'rec-successes" type="number" min="1" max="10"></div>' +
          '</div>' +
          '<h4>网段采样与扫描策略</h4>' +
          '<div class="grid">' +
            '<div><label>网段采样模式</label><select id="' + p + 'sample-mode" onchange="syncPoolSampleUI(\'' + ch + '\')"><option value="per_subnet">按子网分层采样（推荐 AWS/CF）</option><option value="all">完整展开全部 IP（Gcore/小列表）</option><option value="prefix_balanced">按原 CIDR 均分</option></select></div>' +
            '<div><label>子网拆分粒度（' + (ch === 'cloudfront_v6' ? 'IPv6 /32–/64' : 'IPv4 /16–/32') + '）</label><input id="' + p + 'subnet-bits" type="number" min="' + (ch === 'cloudfront_v6' ? '32' : '16') + '" max="' + (ch === 'cloudfront_v6' ? '64' : '32') + '" value="' + (ch === 'cloudfront_v6' ? '48' : '24') + '"></div>' +
            '<div><label>每子网抽样 IP 数（1–16）</label><input id="' + p + 'subnet-cnt" type="number" min="1" max="16" value="1"></div>' +
            '<div><label>TCP 初筛超时 ms（0=跟随拨号超时）</label><input id="' + p + 'tcp-timeout" type="number" min="0" max="10000" value="0"></div>' +
            '<div><label>' + (ch === 'cloudfront_v6' ? '单 /48 最多入池数（0=不限）' : '单 /24 最多入池数（0=不限）') + '</label><input id="' + p + 'max-per-sub" type="number" min="0" max="16" value="0"></div>' +
            '<div><label class="inline-check" style="margin-top:16px"><input type="checkbox" id="' + p + 'unlim-cand" onchange="syncPoolSampleUI(\'' + ch + '\')"> 不限候选上限（扫描完整列表，忽略 TCP 初筛最大值）</label>' +
            '<label class="inline-check" style="margin-top:4px"><input type="checkbox" id="' + p + 'full-probe"> 完整复筛（关闭早停，扫完所有低延迟段）</label></div>' +
          '</div>' +
          '<p class="hint">AWS 官方 Global 共 16,360 个 /24：推荐选「按子网分层采样」+ /24 + 不限候选上限 + 初筛超时 1200ms + 并发 200–250，约 40 秒即可无遗漏扫遍全部网段。</p>' +
        '</details>' +

        '<details class="config-group"><summary>4. 测速筛选（预筛 / 入池后 / 免测 / 黑名单重测）</summary>' +
          '<h4>TCP 初筛后测速</h4>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'sp-en"> 启用下载测速筛选</label>' +
          '<div class="grid">' +
            '<div><label>测速模式</label><select id="' + p + 'sp-mode"><option value="http">HTTP 流式下载</option><option value="ws">WebSocket 吞吐</option></select></div>' +
            '<div><label>并发流数 (1–4)</label><input id="' + p + 'sp-streams" type="number" min="1" max="4"></div>' +
            '<div><label>单 IP 测速时长 秒</label><input id="' + p + 'sp-timeout" type="number" min="1" max="60"></div>' +
            '<div><label>跳过慢启动预热 秒</label><input id="' + p + 'sp-warmup" type="number" step="0.5" min="0" max="10"></div>' +
            '<div><label>每批最大候选数</label><input id="' + p + 'sp-maxcand" type="number" min="1"></div>' +
            '<div><label>下载测速最低 MB/s</label><input id="' + p + 'sp-min" type="number" step="0.1" min="0"></div>' +
            '<div><label>下载测速并发</label><input id="' + p + 'sp-conc" type="number" min="1"></div>' +
            '<div><label>单次流量上限 Bytes（0=不限）</label><input id="' + p + 'sp-maxbytes" type="number" min="0"></div>' +
          '</div>' +
          '<label>测速地址 URL</label>' +
          '<div class="source-row"><input id="' + p + 'sp-url" placeholder="https://..."><button type="button" class="secondary" onclick="testPoolSpeedURL(\'' + ch + '\')">校验测速地址</button></div>' +
          '<div id="' + p + 'sp-check-out" class="hint"></div>' +
          '<div class="grid">' +
            '<div><label>SPEED_TOKEN（留空保留）</label><input id="' + p + 'sp-token" type="password" placeholder="留空不修改"></div>' +
            '<div><label class="inline-check" style="margin-top:32px"><input type="checkbox" id="' + p + 'sp-token-clear"> 清空已保存 Token</label></div>' +
          '</div>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'sp-early"> 启用双向早停省流</label>' +
          workerBlock +
          '<h4>入池后逐个测速</h4>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'pp-en"> 启用入池后逐个测速筛选</label>' +
          '<div class="grid">' +
            '<div><label>入池后最低速度 MB/s</label><input id="' + p + 'pp-min" type="number" step="0.1" min="0"></div>' +
            '<div><label>单 IP 测速时长 秒</label><input id="' + p + 'pp-timeout" type="number" min="1" max="60"></div>' +
            '<div><label class="inline-check" style="margin-top:32px"><input type="checkbox" id="' + p + 'auto-bl"> 低速 IP 自动加入黑名单</label></div>' +
            '<div><label>连续低速拉黑次数 (1–5)</label><input id="' + p + 'fail-thr" type="number" min="1" max="5"></div>' +
            '<div><label>低速计数窗口 小时 (0=不清空)</label><input id="' + p + 'fail-win" type="number" min="0" max="720"></div>' +
          '</div>' +
          '<h4>免测固定池高级策略</h4>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'ex-en"> 启用 IP 入池免测速</label>' +
          '<div class="grid">' +
            '<div><label class="inline-check"><input type="checkbox" id="' + p + 'ex-direct"> 精确 IP 直接入池</label></div>' +
            '<div><label class="inline-check"><input type="checkbox" id="' + p + 'ex-lat-en"> 入池前先做延迟筛选</label></div>' +
            '<div><label>免测入池最大延迟 ms</label><input id="' + p + 'ex-lat" type="number" min="20"></div>' +
            '<div><label>免测延迟检测方式</label><select id="' + p + 'ex-probe"><option value="tcp">TCPing</option><option value="http">HTTP/TLS</option><option value="icmp">ICMP</option></select></div>' +
            '<div><label>免测延迟并发</label><input id="' + p + 'ex-conc" type="number" min="1"></div>' +
            '<div><label class="inline-check" style="margin-top:32px"><input type="checkbox" id="' + p + 'ex-evict"> 长期冷却自动移出免测</label></div>' +
            '<div><label>冷却统计窗口 小时</label><input id="' + p + 'ex-win" type="number" min="1" max="720"></div>' +
            '<div><label>冷却占比门槛 (0–1)</label><input id="' + p + 'ex-ratio" type="number" step="0.05" min="0" max="1"></div>' +
            '<div><label>最小观察样本</label><input id="' + p + 'ex-samples" type="number" min="1"></div>' +
            '<div><label>免测在池上限（0=不限，与池目标数量叠加）</label><input id="' + p + 'ex-max-pool" type="number" min="0" max="1000"></div>' +
            '<div><label>免测热备轮巡间隔（如 15m，0s=关闭）</label><input id="' + p + 'ex-standby-iv" placeholder="15m"></div>' +
          '</div>' +
          '<h4>黑名单 IP 定时重测</h4>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'blr-en"> 启用黑名单 IP 定时测速</label>' +
          '<div class="grid">' +
            '<div><label>测速周期 小时</label><input id="' + p + 'blr-h" type="number" min="1" max="720"></div>' +
            '<div><label>并发数量</label><input id="' + p + 'blr-conc" type="number" min="1"></div>' +
            '<div><label>单 IP 时长 秒</label><input id="' + p + 'blr-timeout" type="number" min="1" max="60"></div>' +
          '</div>' +
        '</details>' +

        '<details class="config-group"><summary>5. TCP 转发与防抖评分</summary>' +
          '<label class="inline-check"><input type="checkbox" id="' + p + 'hedge-en"> 启用并发抢跑建连（Happy Eyeballs）</label>' +
          '<div class="grid">' +
            '<div><label>抢跑触发延迟 ms（0=自适应）</label><input id="' + p + 'hedge-delay" type="number" min="0" max="1000"></div>' +
            '<div><label>最大抢跑并发路数 (2–4)</label><input id="' + p + 'hedge-width" type="number" min="2" max="4"></div>' +
            '<div><label>抖动评分惩罚权重 (0.0–3.0)</label><input id="' + p + 'jitter-weight" type="number" step="0.1" min="0" max="3"></div>' +
          '</div>' +
        '</details>' +

        '<details class="config-group"><summary>6. 独立 Cloudflare DNS 同步</summary>' +
          '<div class="grid">' +
            '<div><label class="inline-check" style="margin-top:16px"><input type="checkbox" id="' + p + 'dns-en"> 启用本池 Cloudflare DNS 同步</label></div>' +
            '<div style="display:flex;align-items:center;gap:10px;justify-content:flex-end"><span class="hint" id="' + p + 'dns-state">-</span><button type="button" class="secondary" onclick="syncPoolDNS(\'' + ch + '\')">立即同步本池 DNS</button></div>' +
            '<div><label>Cloudflare Zone ID</label><input id="' + p + 'dns-zone" placeholder="32 位十六进制"></div>' +
            '<div><label>专属解析子域名（各池不得重复）</label><input id="' + p + 'dns-name" placeholder="如 ' + (isCF ? 'cfnat.example.com' : (ch === 'cloudfront' ? 'aws-yx.example.com' : (ch === 'cloudfront_v6' ? 'aws6-yx.example.com' : 'gcore-yx.example.com'))) + '"></div>' +
            '<div><label>同步 IP 数量</label><input id="' + p + 'dns-count" type="number" min="1" value="1"></div>' +
            '<div><label>TTL（1=自动，或 ≥60）</label><input id="' + p + 'dns-ttl" type="number" min="1" value="1"></div>' +
            '<div><label>API Token 环境变量名</label><input id="' + p + 'dns-token-env" placeholder="CF_API_TOKEN"></div>' +
            '<div><label>记录托管标记 (Marker)</label><input id="' + p + 'dns-marker"></div>' +
          '</div>' +
          '<div class="hint" id="' + p + 'dns-ips"></div>' +
        '</details>' +

        '<details class="config-group"><summary>7. 本池三表名单（黑名单 / 免测 / 不免测）</summary>' +
          '<div class="grid-3">' +
            '<div><label>IP 黑名单（每行一个）</label><textarea id="' + p + 'list-bl" style="min-height:110px;font-family:monospace;font-size:12px"></textarea></div>' +
            '<div><label>入池免测速名单（每行一个）</label><textarea id="' + p + 'list-ex" style="min-height:110px;font-family:monospace;font-size:12px"></textarea></div>' +
            '<div><label>入池不免测速名单（每行一个）</label><textarea id="' + p + 'list-ft" style="min-height:110px;font-family:monospace;font-size:12px"></textarea></div>' +
          '</div>' +
          '<div class="actions"><button type="button" class="danger" onclick="clearPoolLists(\'' + ch + '\')">一键清空本池三个名单</button></div>' +
        '</details>' +

        '<div class="actions">' +
          '<button type="button" onclick="savePoolConfig(\'' + ch + '\')">保存 ' + esc(label) + ' 配置</button>' +
          (isCF ? '' : '<button type="button" class="secondary" onclick="resetPoolDefaults(\'' + ch + '\')">恢复官方默认源</button>') +
          '<button type="button" class="secondary" onclick="loadPoolConfig(\'' + ch + '\')">重新读取</button>' +
        '</div>' +
      '</div>' +
    '</details>'
  );
}

function syncPoolSampleUI(ch) {
  const p = 'pc-' + ch + '-';
  const mode = (document.getElementById(p + 'sample-mode') || {}).value || 'prefix_balanced';
  const unlim = !!(document.getElementById(p + 'unlim-cand') && document.getElementById(p + 'unlim-cand').checked);
  const bitsEl = document.getElementById(p + 'subnet-bits');
  const cntEl = document.getElementById(p + 'subnet-cnt');
  const maxEl = document.getElementById(p + 'max-cand');
  if (bitsEl) bitsEl.disabled = (mode !== 'per_subnet');
  if (cntEl) cntEl.disabled = (mode !== 'per_subnet');
  if (maxEl) maxEl.disabled = unlim;
}

function renderPoolConfigSummaries(details) {
  if (!details) return;
  POOL_LIST.forEach(item => {
    const ch = item.id;
    const d = details[ch];
    if (!d) return;
    const p = 'pc-' + ch + '-';
    const sumPort = document.getElementById(p + 'sum-port');
    if (sumPort) sumPort.textContent = d.listen || '-';
    const sumState = document.getElementById(p + 'sum-state');
    if (sumState) {
      sumState.textContent = d.enabled ? '已启用' : '未启用';
      sumState.className = 'pill ' + (d.enabled ? 'pill-ok' : '');
    }
    const sumDNS = document.getElementById(p + 'sum-dns');
    if (sumDNS) sumDNS.textContent = d.dns_enabled ? ('DNS: ' + (d.dns_record_name || '-')) : 'DNS: 未启用';
    const sumLists = document.getElementById(p + 'sum-lists');
    if (sumLists) sumLists.textContent = '· 黑 ' + (d.blacklist_count || 0) + ' / 观察 ' + (d.force_test_count || 0) + ' / 免 ' + (d.exempt_count || 0);
  });
}

function initPoolPanels() {
  const wrap = document.getElementById('pool-config-panels');
  if (!wrap) return;
  wrap.innerHTML = POOL_LIST.map(p => buildPoolPanelHTML(p.id, p.label)).join('');
  const wb = document.getElementById('worker-script-box');
  if (wb && window._cfWorkerScript) wb.textContent = window._cfWorkerScript;
  POOL_LIST.forEach(p => loadPoolConfig(p.id));
}

function poolMsg(ch, txt, isErr) {
  const el = document.getElementById('pc-' + ch + '-msg');
  if (!el) return;
  el.textContent = txt || '';
  el.style.display = txt ? 'block' : 'none';
  el.className = 'msg ' + (isErr ? 'msg-err' : '');
}

function renderPoolHubProfiles(ch) {
  const box = document.getElementById('pc-' + ch + '-hub-profiles');
  if (!box) return;
  const h = _latestHubStatus || {};
  const availAll = h.available_profiles || [];
  const matching = availAll.filter(x => {
    const pv = (x.provider || 'cloudflare').toLowerCase();
    return pv === ch;
  });
  const cfg = _poolConfigs[ch] || {};
  let sel;
  if (_poolProfDirty[ch] && _poolProfDraft[ch]) {
    sel = new Set(_poolProfDraft[ch]);
  } else {
    const existing = box.querySelectorAll('.pc-' + ch + '-prof-cb');
    if (_poolProfDirty[ch] && existing.length) {
      sel = new Set(Array.from(existing).filter(cb => cb.checked).map(cb => cb.value));
    } else {
      sel = new Set(cfg.selected_profiles || []);
    }
  }
  const cached = h.cached_profiles || {};
  if (!matching.length) {
    box.innerHTML = '<span class="hint">管理端暂无匹配 ' + esc(poolDisplay(ch)) + ' 的共享 IP 源' + (ch === 'cloudflare' ? '（请确认已连接管理端并开启配置共享）。' : '，可直接使用上方官方 JSON URL。') + '</span>';
    return;
  }
  box.innerHTML = matching.map(item => {
    const checked = sel.has(item.name) ? ' checked' : '';
    const cCnt = cached[item.name];
    const meta = '远端 ' + (item.unique_ips_written || 0) + ' IP' + (cCnt !== undefined ? ' · 本地缓存 ' + cCnt + ' IP' : '') + (item.last_success_at ? ' · ' + item.last_success_at : '');
    return '<label class="inline-check" style="margin:4px 0"><input type="checkbox" class="pc-' + ch + '-prof-cb" value="' + esc(item.name) + '"' + checked + '> <span>' + esc(item.name) + ' <span class="hint">(' + esc(meta) + ')</span></span></label>';
  }).join('');
  box.querySelectorAll('.pc-' + ch + '-prof-cb').forEach(cb => {
    cb.addEventListener('change', () => {
      _poolProfDirty[ch] = true;
      _poolProfDraft[ch] = Array.from(box.querySelectorAll('.pc-' + ch + '-prof-cb:checked')).map(x => x.value);
    });
  });
}

async function loadPoolConfig(ch) {
  const p = 'pc-' + ch + '-';
  try {
    const r = await fetch('/api/channel/config?channel=' + encodeURIComponent(ch));
    const d = await r.json();
    if (!d || !d.ok || !d.config) return;
    const c = d.config;
    _poolConfigs[ch] = c;

    const sumPort = document.getElementById(p + 'sum-port');
    if (sumPort) sumPort.textContent = c.listen || '-';
    const sumState = document.getElementById(p + 'sum-state');
    if (sumState) {
      sumState.textContent = c.enabled ? '已启用' : '未启用';
      sumState.className = 'pill ' + (c.enabled ? 'pill-ok' : '');
    }
    const sumDNS = document.getElementById(p + 'sum-dns');
    if (sumDNS) sumDNS.textContent = c.dns_enabled ? ('DNS: ' + (c.dns_record_name || '-')) : 'DNS: 未启用';
    const sumLists = document.getElementById(p + 'sum-lists');
    if (sumLists) sumLists.textContent = '· 黑 ' + (c.ip_blacklist || []).length + ' / 观察 ' + (c.force_test_list || []).length + ' / 免 ' + (c.exempt_list || []).length;

    const setV = (k, v) => { const el = document.getElementById(p + k); if (el) el.value = v == null ? '' : v; };
    const setC = (k, v) => { const el = document.getElementById(p + k); if (el) el.checked = !!v; };

    setC('enabled', c.enabled);
    setV('listen', c.listen);
    setV('target-port', c.target_port || 443);
    setV('ip-sources', (c.ip_sources || []).join('\n'));
    _poolProfDirty[ch] = false;
    _poolProfDraft[ch] = null;
    renderPoolHubProfiles(ch);

    setV('max-latency', c.max_latency_ms || 800);
    setV('health-lat-mult', c.health_latency_multiplier || 1.5);
    setV('colos', (c.colos || []).join(','));
    setV('exclude-colos', (c.exclude_colos || []).join(','));
    setC('avail-en', c.availability_check_enabled !== false);
    setV('check-url', c.check_url || '');
    setV('expected-status', c.expected_status || 200);
    setV('scan-probe', c.scan_probe_mode || c.probe_mode || 'http');
    setV('health-probe', c.health_probe_mode || c.probe_mode || 'http');
    setV('rec-probe', c.recovery_probe_mode || c.probe_mode || 'http');
    setV('scan-conc', c.scan_probe_concurrency || 20);
    setC('health-conc-en', c.health_concurrency_enabled);
    setV('health-conc', c.health_concurrency || 20);
    setC('rec-conc-en', c.recovery_concurrency_enabled);
    setV('rec-conc', c.recovery_concurrency || 10);
    setV('min-healthy', c.min_healthy_count || 1);
    setV('lat-interval', c.latency_monitor_interval_secs || 2);
    setV('max-cand', c.max_candidates || 2000);
    setV('pool-size', c.pool_size || 10);
    setV('valid-cnt', c.valid_ip_count || 20);
    setV('concurrency', c.concurrency || 100);
    setV('dial-timeout', c.dial_timeout_ms || 3000);
    setC('scan-en', c.scan_interval_enabled);
    setV('scan-interval', c.scan_interval || '6h');
    setV('health-interval', c.health_interval || '60s');
    setV('health-failures', c.health_failures || 3);
    setV('rec-cooldown', c.recovery_cooldown || '5m');
    setV('rec-successes', c.recovery_successes || 2);
    setV('sample-mode', c.ip_sample_mode || ((ch === 'cloudfront' || ch === 'cloudfront_v6') ? 'per_subnet' : 'prefix_balanced'));
    setV('subnet-bits', c.sample_subnet_bits || (ch === 'cloudfront_v6' ? 48 : 24));
    setV('subnet-cnt', c.subnet_sample_count || 1);
    setC('unlim-cand', c.scan_unlimited_candidates);
    setV('tcp-timeout', c.scan_tcp_timeout_ms != null ? c.scan_tcp_timeout_ms : 0);
    setC('full-probe', c.scan_full_probe);
    setV('max-per-sub', c.max_ips_per_subnet != null ? c.max_ips_per_subnet : 0);
    syncPoolSampleUI(ch);

    setC('sp-en', c.speed_test_enabled);
    setV('sp-mode', c.speed_mode || 'http');
    setV('sp-streams', c.speed_streams || 1);
    setV('sp-timeout', c.speed_timeout_secs || 8);
    setV('sp-warmup', c.speed_warmup_secs || 0);
    setV('sp-maxcand', c.speed_max_candidates || 20);
    setV('sp-min', c.speed_min_mbps || 0);
    setV('sp-conc', c.speed_concurrency || 2);
    setV('sp-maxbytes', c.speed_max_bytes || 0);
    setV('sp-url', c.speed_url || '');
    const tokEl = document.getElementById(p + 'sp-token');
    if (tokEl) { tokEl.value = ''; tokEl.placeholder = c.speed_token_set ? '已设置（留空保留）' : '未设置'; }
    setC('sp-token-clear', false);
    setC('sp-early', c.speed_early_stop);

    setC('pp-en', c.post_pool_enabled);
    setV('pp-min', c.post_pool_min_mbps || 0);
    setV('pp-timeout', c.post_pool_timeout_secs || 5);
    setC('auto-bl', c.auto_blacklist);
    setV('fail-thr', c.blacklist_fail_threshold || 2);
    setV('fail-win', c.blacklist_fail_window_hours || 0);

    setC('ex-en', c.exempt_enabled);
    setC('ex-direct', c.exempt_direct_pool_enabled);
    setC('ex-lat-en', c.exempt_latency_filter_enabled);
    setV('ex-lat', c.exempt_max_latency_ms || 800);
    setV('ex-probe', c.exempt_probe_mode || 'tcp');
    setV('ex-conc', c.exempt_latency_concurrency || 20);
    setC('ex-evict', c.exempt_recovery_evict_enabled);
    setV('ex-win', c.exempt_recovery_window_hours || 24);
    setV('ex-ratio', c.exempt_recovery_max_ratio || 0.6);
    setV('ex-samples', c.exempt_recovery_min_samples || 20);
    setV('ex-max-pool', c.exempt_max_pool_size != null ? c.exempt_max_pool_size : 0);
    setV('ex-standby-iv', c.exempt_standby_refresh_interval || '15m');

    setC('blr-en', c.blacklist_retest_enabled);
    setV('blr-h', c.blacklist_retest_interval_hours || 24);
    setV('blr-conc', c.blacklist_retest_concurrency || 2);
    setV('blr-timeout', c.blacklist_retest_timeout_secs || 5);

    setC('hedge-en', c.proxy_hedge_enabled !== false);
    setV('hedge-delay', c.proxy_hedge_delay_ms || 0);
    setV('hedge-width', c.proxy_hedge_width || 3);
    setV('jitter-weight', c.proxy_jitter_penalty_weight != null ? c.proxy_jitter_penalty_weight : 1.5);

    setC('dns-en', c.dns_enabled);
    setV('dns-zone', c.dns_zone_id || '');
    setV('dns-name', c.dns_record_name || '');
    setV('dns-count', c.dns_sync_count || 1);
    setV('dns-ttl', c.dns_ttl || 1);
    setV('dns-token-env', c.dns_token_env || 'CF_API_TOKEN');
    setV('dns-marker', c.dns_marker || '');
    const ds = document.getElementById(p + 'dns-state');
    if (ds) ds.textContent = c.dns_enabled ? (c.dns_synced ? '已同步' : ('未同步' + (c.dns_last_error ? ' · ' + c.dns_last_error : ''))) : '未启用';
    const di = document.getElementById(p + 'dns-ips');
    if (di) di.textContent = (c.dns_synced_ips && c.dns_synced_ips.length) ? ('已同步 IP: ' + c.dns_synced_ips.join(', ')) : '';

    const blText = (c.ip_blacklist || []).join('\n');
    const exText = (c.exempt_list || []).join('\n');
    const ftText = (c.force_test_list || []).join('\n');
    setV('list-bl', blText);
    setV('list-ex', exText);
    setV('list-ft', ftText);
    _poolListsLoaded[ch] = { bl: blText, ex: exText, ft: ftText };
  } catch (e) {}
}

async function savePoolConfig(ch) {
  const p = 'pc-' + ch + '-';
  const getV = k => { const el = document.getElementById(p + k); return el ? el.value : ''; };
  const getC = k => { const el = document.getElementById(p + k); return !!(el && el.checked); };
  const profCBs = document.querySelectorAll('.pc-' + ch + '-prof-cb');
  const jitterRaw = parseFloat(getV('jitter-weight'));
  const patch = {
    enabled: getC('enabled'),
    listen: getV('listen').trim(),
    target_port: parseInt(getV('target-port'), 10) || 443,
    ip_sources: splitLinesVal(getV('ip-sources')),
    max_latency_ms: parseInt(getV('max-latency'), 10) || 800,
    health_latency_multiplier: parseFloat(getV('health-lat-mult')) || 1.5,
    colos: splitCSVVal(getV('colos')),
    exclude_colos: splitCSVVal(getV('exclude-colos')),
    availability_check_enabled: getC('avail-en'),
    check_url: getV('check-url').trim(),
    expected_status: parseInt(getV('expected-status'), 10) || 200,
    scan_probe_mode: getV('scan-probe'),
    health_probe_mode: getV('health-probe'),
    recovery_probe_mode: getV('rec-probe'),
    scan_probe_concurrency: parseInt(getV('scan-conc'), 10) || 20,
    health_concurrency_enabled: getC('health-conc-en'),
    health_concurrency: parseInt(getV('health-conc'), 10) || 20,
    recovery_concurrency_enabled: getC('rec-conc-en'),
    recovery_concurrency: parseInt(getV('rec-conc'), 10) || 10,
    min_healthy_count: parseInt(getV('min-healthy'), 10) || 1,
    latency_monitor_interval_secs: parseInt(getV('lat-interval'), 10) || 2,
    max_candidates: parseInt(getV('max-cand'), 10) || 2000,
    pool_size: parseInt(getV('pool-size'), 10) || 10,
    valid_ip_count: parseInt(getV('valid-cnt'), 10) || 20,
    concurrency: parseInt(getV('concurrency'), 10) || 100,
    dial_timeout_ms: parseInt(getV('dial-timeout'), 10) || 3000,
    scan_interval_enabled: getC('scan-en'),
    scan_interval: getV('scan-interval').trim() || '6h',
    health_interval: getV('health-interval').trim() || '60s',
    health_failures: parseInt(getV('health-failures'), 10) || 3,
    recovery_cooldown: getV('rec-cooldown').trim() || '5m',
    recovery_successes: parseInt(getV('rec-successes'), 10) || 2,
    ip_sample_mode: getV('sample-mode'),
    sample_subnet_bits: parseInt(getV('subnet-bits'), 10) || 24,
    subnet_sample_count: parseInt(getV('subnet-cnt'), 10) || 1,
    scan_unlimited_candidates: getC('unlim-cand'),
    scan_tcp_timeout_ms: Number.isNaN(parseInt(getV('tcp-timeout'), 10)) ? 0 : parseInt(getV('tcp-timeout'), 10),
    scan_full_probe: getC('full-probe'),
    max_ips_per_subnet: Number.isNaN(parseInt(getV('max-per-sub'), 10)) ? 0 : parseInt(getV('max-per-sub'), 10),
    speed_test_enabled: getC('sp-en'),
    speed_mode: getV('sp-mode'),
    speed_streams: parseInt(getV('sp-streams'), 10) || 1,
    speed_timeout_secs: parseInt(getV('sp-timeout'), 10) || 8,
    speed_timeout_ms: (parseInt(getV('sp-timeout'), 10) || 8) * 1000,
    speed_warmup_secs: parseFloat(getV('sp-warmup')) || 0,
    speed_warmup_ms: Math.round((parseFloat(getV('sp-warmup')) || 0) * 1000),
    speed_max_candidates: parseInt(getV('sp-maxcand'), 10) || 20,
    speed_min_mbps: parseFloat(getV('sp-min')) || 0,
    speed_concurrency: parseInt(getV('sp-conc'), 10) || 2,
    speed_max_bytes: parseInt(getV('sp-maxbytes'), 10) || 0,
    speed_url: getV('sp-url').trim(),
    speed_early_stop: getC('sp-early'),
    post_pool_enabled: getC('pp-en'),
    post_pool_min_mbps: parseFloat(getV('pp-min')) || 0,
    post_pool_timeout_secs: parseInt(getV('pp-timeout'), 10) || 5,
    auto_blacklist: getC('auto-bl'),
    blacklist_fail_threshold: parseInt(getV('fail-thr'), 10) || 2,
    blacklist_fail_window_hours: parseInt(getV('fail-win'), 10) || 0,
    exempt_enabled: getC('ex-en'),
    exempt_direct_pool_enabled: getC('ex-direct'),
    exempt_latency_filter_enabled: getC('ex-lat-en'),
    exempt_max_latency_ms: parseInt(getV('ex-lat'), 10) || 800,
    exempt_probe_mode: getV('ex-probe'),
    exempt_latency_concurrency: parseInt(getV('ex-conc'), 10) || 20,
    exempt_recovery_evict_enabled: getC('ex-evict'),
    exempt_recovery_window_hours: parseInt(getV('ex-win'), 10) || 24,
    exempt_recovery_max_ratio: parseFloat(getV('ex-ratio')) || 0.6,
    exempt_recovery_min_samples: parseInt(getV('ex-samples'), 10) || 20,
    exempt_max_pool_size: Number.isNaN(parseInt(getV('ex-max-pool'), 10)) ? 0 : parseInt(getV('ex-max-pool'), 10),
    exempt_standby_refresh_interval: getV('ex-standby-iv').trim() || '0s',
    blacklist_retest_enabled: getC('blr-en'),
    blacklist_retest_interval_hours: parseInt(getV('blr-h'), 10) || 24,
    blacklist_retest_concurrency: parseInt(getV('blr-conc'), 10) || 2,
    blacklist_retest_timeout_secs: parseInt(getV('blr-timeout'), 10) || 5,
    proxy_hedge_enabled: getC('hedge-en'),
    proxy_hedge_delay_ms: parseInt(getV('hedge-delay'), 10) || 0,
    proxy_hedge_width: parseInt(getV('hedge-width'), 10) || 3,
    proxy_jitter_penalty_weight: Number.isFinite(jitterRaw) ? jitterRaw : 0,
    dns_enabled: getC('dns-en'),
    dns_zone_id: getV('dns-zone').trim(),
    dns_record_name: getV('dns-name').trim(),
    dns_sync_count: parseInt(getV('dns-count'), 10) || 1,
    dns_ttl: parseInt(getV('dns-ttl'), 10) || 1,
    dns_token_env: getV('dns-token-env').trim() || 'CF_API_TOKEN',
    dns_marker: getV('dns-marker').trim(),
  };
  // Only send selected_profiles if checkboxes are actually rendered (never wipe when Hub is disconnected).
  if (profCBs.length > 0) {
    patch.selected_profiles = Array.from(profCBs).filter(cb => cb.checked).map(cb => cb.value);
  }
  // Only send 3-lists when user explicitly changed the loaded textarea snapshot.
  const loadedLists = _poolListsLoaded[ch];
  if (loadedLists) {
    const curBL = getV('list-bl');
    const curEX = getV('list-ex');
    const curFT = getV('list-ft');
    if (curBL !== loadedLists.bl) patch.ip_blacklist = splitLinesVal(curBL);
    if (curEX !== loadedLists.ex) patch.exempt_list = splitLinesVal(curEX);
    if (curFT !== loadedLists.ft) patch.force_test_list = splitLinesVal(curFT);
  }
  if (getC('sp-token-clear')) patch.clear_speed_token = true;
  else {
    const tok = getV('sp-token').trim();
    if (tok) patch.speed_token = tok;
  }
  try {
    const r = await fetch('/api/channel/config?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channel: ch, patch })
    });
    const d = await r.json();
    if (!d.ok) { poolMsg(ch, '保存失败：' + (d.error || '未知错误'), true); return; }
    poolMsg(ch, d.message || '已保存并生效', false);
    toastMsg(d.message || (poolDisplay(ch) + ' 配置已保存'), false);
    await loadPoolConfig(ch);
  } catch (e) {
    poolMsg(ch, '保存请求失败：' + e.message, true);
  }
}

async function syncPoolDNS(ch) {
  try {
    const r = await fetch('/api/channel/action?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channel: ch, action: 'sync_dns' })
    });
    const d = await r.json();
    if (!d.ok) { poolMsg(ch, 'DNS 同步失败：' + (d.error || '未知错误'), true); return; }
    poolMsg(ch, d.message || 'DNS 同步完成', false);
    await loadPoolConfig(ch);
  } catch (e) { poolMsg(ch, 'DNS 同步请求失败：' + e.message, true); }
}

async function clearPoolLists(ch) {
  if (!confirm('确认清空 ' + poolDisplay(ch) + ' 本池三个名单？如开启管理端协同，下次同步将拉回共享名单。')) return;
  try {
    const r = await fetch('/api/channel/action?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channel: ch, action: 'clear_lists' })
    });
    const d = await r.json();
    if (!d.ok) { poolMsg(ch, '清空失败：' + (d.error || '未知错误'), true); return; }
    poolMsg(ch, d.message || '已清空', false);
    await loadPoolConfig(ch);
  } catch (e) { poolMsg(ch, '清空请求失败：' + e.message, true); }
}

async function resetPoolDefaults(ch) {
  if (!confirm('确认恢复 ' + poolDisplay(ch) + ' 官方默认 IP 源、探测地址与排除地区？')) return;
  try {
    const r = await fetch('/api/channel/action?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channel: ch, action: 'reset_defaults' })
    });
    const d = await r.json();
    if (!d.ok) { poolMsg(ch, '恢复失败：' + (d.error || '未知错误'), true); return; }
    poolMsg(ch, d.message || '已恢复默认源', false);
    await loadPoolConfig(ch);
  } catch (e) { poolMsg(ch, '请求失败：' + e.message, true); }
}

async function testPoolSpeedURL(ch) {
  const out = document.getElementById('pc-' + ch + '-sp-check-out');
  const url = (document.getElementById('pc-' + ch + '-sp-url') || {}).value || '';
  if (out) { out.style.color = 'var(--muted)'; out.textContent = '正在通过边缘节点试拉 64KB 校验测速地址...'; }
  try {
    const r = await fetch('/api/channel/test-speed-url?channel=' + encodeURIComponent(ch), {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ channel: ch, url: url.trim() })
    });
    const d = await r.json();
    const res = (d && d.result) || {};
    if (out) {
      if (res.ok) {
        out.style.color = 'var(--green)';
        out.textContent = '✅ 校验通过 | IP: ' + (res.tested_ip || '-') + ' | HTTP ' + res.status_code + ' | PoP: ' + (res.pop || '-') + ' | 缓存: ' + (res.cache_header || '-') + ' | 速率: ' + (res.sample_mbps || 0) + ' MB/s';
      } else {
        out.style.color = 'var(--red)';
        out.textContent = '❌ 校验失败 | IP: ' + (res.tested_ip || '-') + ' | HTTP ' + (res.status_code || '-') + ' | ' + (res.error || '未知原因');
      }
    }
  } catch (e) {
    if (out) { out.style.color = 'var(--red)'; out.textContent = '❌ 请求失败：' + e.message; }
  }
}

async function regenerateNodeID() {
  const hasToken = !!(document.getElementById('hub-node-id-btn') && document.getElementById('hub-node-id-btn').dataset.paired === '1');
  const msg = hasToken
    ? '当前节点已对接管理端。重新生成 ID 将断开连接、清除本地对接凭证与同步基线，并需输入口令重新配对（旧记录需在管理端手动移除）。确认继续？'
    : '确认重新生成节点 ID？';
  if (!confirm(msg)) return;
  try {
    const r = await fetch('/cfnat/hub/regenerate-id', { method: 'POST', headers: { 'Accept': 'application/json' } });
    const d = await r.json();
    if (!d.ok) { toastMsg('重新生成失败：' + (d.error || '未知错误'), true); return; }
    const inp = document.getElementById('hub-node-id-input');
    if (inp) inp.value = d.node_id || '';
    const btn = document.getElementById('hub-node-id-btn');
    if (btn) btn.dataset.paired = '0';
    toastMsg(d.message || '已重新生成节点 ID', false);
  } catch (e) { toastMsg('请求失败：' + e.message, true); }
}

async function saveWebSettings() {
  const body = {
    web_enabled: !!(document.getElementById('sys-web-en') && document.getElementById('sys-web-en').checked),
    web_listen: (document.getElementById('sys-web-listen') || {}).value || '',
    web_username: (document.getElementById('sys-web-user') || {}).value || '',
    web_password: (document.getElementById('sys-web-pass') || {}).value || '',
  };
  try {
    const r = await fetch('/api/web-settings', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    const d = await r.json();
    if (!d.ok) { toastMsg('保存失败：' + (d.error || '未知错误'), true); return; }
    const pw = document.getElementById('sys-web-pass'); if (pw) pw.value = '';
    toastMsg(d.message || 'Web 设置已保存', false);
  } catch (e) { toastMsg('请求失败：' + e.message, true); }
}
</script>`
