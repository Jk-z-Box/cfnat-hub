package app

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hostnet"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

var hostNetActionMu sync.Mutex

func (w *webServer) registerHostNetRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/host-ipv6/status", w.requireAuth(w.handleHostIPv6Status))
	mux.HandleFunc("/api/host-ipv6/test", w.requireAuth(w.handleHostIPv6Test))
	mux.HandleFunc("/api/host-ipv6/action", w.requireAuth(w.handleHostIPv6Action))
}

func (w *webServer) handleHostIPv6Status(rw http.ResponseWriter, r *http.Request) {
	iface := strings.TrimSpace(r.URL.Query().Get("iface"))
	st := hostnet.Probe(hostnet.DefaultDeps(), iface)
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":     true,
		"status": st,
	})
}

func (w *webServer) handleHostIPv6Test(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "仅支持 POST"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res := hostnet.TestConnectivity(ctx)
	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":   res.OK,
		"test": res,
	})
}

func (w *webServer) handleHostIPv6Action(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "仅支持 POST"})
		return
	}
	if !hostNetActionMu.TryLock() {
		writeWebJSON(rw, http.StatusConflict, map[string]any{"ok": false, "error": "已有主机网络操作正在执行，请稍候"})
		return
	}
	defer hostNetActionMu.Unlock()

	var req hostnet.ActionRequest
	if err := json.NewDecoder(http.MaxBytesReader(rw, r.Body, 4096)).Decode(&req); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求参数无效: " + err.Error()})
		return
	}
	if err := hostnet.ValidateAction(req.Action); err != nil {
		writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	if req.Action != hostnet.ActionRollbackIPv6 && strings.TrimSpace(req.Iface) != "" {
		if err := hostnet.ValidateIfaceName(req.Iface); err != nil {
			writeWebJSON(rw, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
			return
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res, err := hostnet.SubmitRequest(ctx, req)
	if err != nil {
		st := hostnet.Probe(hostnet.DefaultDeps(), req.Iface)
		res.Status = &st
		if res.Error == "" {
			res.Error = err.Error()
		}
		writeWebJSON(rw, http.StatusOK, map[string]any{
			"ok":     false,
			"result": res,
			"error":  res.Error,
		})
		return
	}

	// Notify management server & refresh node UI state immediately.
	w.app.broadcastState()
	if w.app.rootApp().hubClient != nil {
		w.app.rootApp().hubClient.NotifyProfileUpdate()
	}

	// If IPv6 became ready and CloudFront v6 channel is enabled with 0 healthy IPs, rescan ONLY v6 pool.
	if res.OK && res.Status != nil && res.Status.IPv6Ready && (req.Action == hostnet.ActionEnableIPv6 || req.Action == hostnet.ActionRenewIPv6) {
		root := w.app.rootApp()
		root.mu.Lock()
		v6Enabled := root.cfg.ChannelEnabled(hubproto.ProviderCloudFrontV6)
		root.mu.Unlock()
		if v6Enabled {
			v6App := root.channel(hubproto.ProviderCloudFrontV6)
			if v6App != root {
				v6App.mu.Lock()
				st, _ := ReadState(v6App.cfg.StateFile)
				v6App.mu.Unlock()
				if len(st.Targets) == 0 {
					go func() {
						scanCtx, scanCancel := context.WithTimeout(context.Background(), 5*time.Minute)
						defer scanCancel()
						_ = v6App.rescan(scanCtx, "host-ipv6")
					}()
				}
			}
		}
	}

	writeWebJSON(rw, http.StatusOK, map[string]any{
		"ok":     res.OK,
		"result": res,
		"error":  res.Error,
	})
}

const hostIPv6CardHTML = `
      <details class="config-group" id="host-ipv6-card" style="margin-top:12px" ontoggle="if(this.open)loadHostIPv6Status()">
        <summary>主机 IPv6 网络（Debian / Ubuntu 快捷工具） <span class="pill" id="h6-sum-pill">点击展开体检</span></summary>
        <div id="h6-msg" class="msg" style="display:none;margin-top:10px"></div>
        <div class="sub-box" style="margin-top:10px">
          <div class="grid">
            <div><label>系统 / 运行环境</label><div id="h6-env" class="hint" style="font-weight:600;color:var(--text)">-</div></div>
            <div><label>网络管理栈</label><div id="h6-stack" class="hint" style="font-weight:600;color:var(--text)">-</div></div>
            <div><label>目标物理网卡</label><select id="h6-iface" onchange="loadHostIPv6Status(this.value)"></select></div>
            <div><label>公网 IPv6 与默认路由</label><div id="h6-addr" class="hint" style="font-weight:600;color:var(--text)">-</div></div>
            <div><label>DNS 状态（/etc/resolv.conf）</label><div id="h6-dns" class="hint" style="font-weight:600;color:var(--text)">-</div></div>
            <div><label>直连 CloudFront IPv6 连通性</label><div id="h6-test-res" class="hint">尚未测试</div></div>
          </div>
          <div id="h6-ula" class="hint" style="display:none;margin-top:6px"></div>
          <div id="h6-hint" class="hint" style="display:none;margin-top:6px;color:#b45309"></div>
          <div id="h6-conflict" class="hint" style="display:none;margin-top:6px;color:#b91c1c"></div>
        </div>

        <div id="h6-opts" style="margin-top:10px;display:none;flex-direction:column;gap:6px">
          <label class="inline-check"><input type="checkbox" id="h6-opt-dns" checked> 保留原有 IPv4 DNS（不覆写 /etc/resolv.conf，避免挤掉备用 DNS）</label>
          <label class="inline-check"><input type="checkbox" id="h6-opt-watch" checked> 运营商重拨换前缀自动秒切（DHCPv6 钩子，零 Python 依赖）</label>
          <label class="inline-check" id="h6-opt-takeover-wrap" style="display:none"><input type="checkbox" id="h6-opt-takeover"> 接管并备份现有手工 IPv6 配置段</label>
        </div>

        <div class="actions" style="flex-wrap:wrap">
          <button type="button" class="secondary" onclick="loadHostIPv6Status()">刷新体检</button>
          <button type="button" class="secondary" onclick="testHostIPv6()">测试 IPv6 连通性</button>
          <button type="button" id="h6-btn-enable" style="display:none" onclick="runHostIPv6Action('enable_ipv6')">一键开启 / 修复 IPv6</button>
          <button type="button" id="h6-btn-renew" class="secondary" style="display:none" onclick="runHostIPv6Action('renew_ipv6')">立即续约 IPv6</button>
          <button type="button" id="h6-btn-rollback" class="danger" style="display:none" onclick="if(confirm('确认还原主机 IPv6 配置改动？'))runHostIPv6Action('rollback_ipv6')">一键还原配置</button>
        </div>

        <div id="h6-manual-box" class="sub-box" style="display:none;margin-top:10px">
          <div class="hint" id="h6-manual-title" style="font-weight:600;color:var(--text);margin-bottom:6px">手动命令行（可一键复制执行）</div>
          <div id="h6-cmd-helper-wrap" style="display:none;margin-bottom:8px">
            <div class="hint">1. 安装网页一键助手（老节点仅需执行一次）：</div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:4px"><input id="h6-cmd-helper" readonly style="font-family:monospace;font-size:12px"><button type="button" class="secondary" onclick="copyTextEl('h6-cmd-helper', this)">复制</button></div>
          </div>
          <div id="h6-cmd-enable-wrap" style="display:none;margin-bottom:8px">
            <div class="hint" id="h6-cmd-enable-label">开启 / 修复 IPv6 命令：</div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:4px"><input id="h6-cmd-enable" readonly style="font-family:monospace;font-size:12px"><button type="button" class="secondary" onclick="copyTextEl('h6-cmd-enable', this)">复制</button></div>
          </div>
          <div id="h6-cmd-renew-wrap" style="display:none;margin-bottom:8px">
            <div class="hint">立即续约命令：</div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:4px"><input id="h6-cmd-renew" readonly style="font-family:monospace;font-size:12px"><button type="button" class="secondary" onclick="copyTextEl('h6-cmd-renew', this)">复制</button></div>
          </div>
          <div id="h6-cmd-rollback-wrap" style="display:none">
            <div class="hint">一键还原命令：</div>
            <div style="display:flex;gap:8px;align-items:center;margin-top:4px"><input id="h6-cmd-rollback" readonly style="font-family:monospace;font-size:12px"><button type="button" class="secondary" onclick="copyTextEl('h6-cmd-rollback', this)">复制</button></div>
          </div>
        </div>
      </details>
`

const hostIPv6ScriptJS = `
let _h6Loaded = false;
function copyTextEl(id, btn) {
  const el = document.getElementById(id);
  if (!el) return;
  const txt = el.value || el.textContent || '';
  const done = () => { if (!btn) return; const o = btn.textContent; btn.textContent = '已复制'; setTimeout(() => { btn.textContent = o; }, 1200); };
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(txt).then(done).catch(() => { el.select(); try { document.execCommand('copy'); } catch {} done(); });
  } else { el.select(); try { document.execCommand('copy'); } catch {} done(); }
}
function showH6Msg(kind, text) {
  const el = document.getElementById('h6-msg');
  if (!el) return;
  if (!text) { el.style.display = 'none'; el.textContent = ''; return; }
  el.style.display = '';
  el.className = 'msg ' + (kind === 'err' ? 'err' : (kind === 'warn' ? 'warn' : 'ok'));
  el.textContent = text;
}
function jumpToHostIPv6() {
  const sysDet = document.getElementById('system-panel-details');
  if (sysDet) sysDet.open = true;
  const card = document.getElementById('host-ipv6-card');
  if (card) {
    card.open = true;
    card.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }
  loadHostIPv6Status();
}
function renderHostIPv6Status(st) {
  if (!st) return;
  _h6Loaded = true;
  const pill = document.getElementById('h6-sum-pill');
  if (pill) {
    if (st.ipv6_ready) { pill.textContent = 'IPv6 就绪'; pill.className = 'pill ok'; }
    else if (st.has_global_ipv6) { pill.textContent = '缺默认路由'; pill.className = 'pill warn'; }
    else { pill.textContent = '无公网 IPv6'; pill.className = 'pill warn'; }
  }
  setText('h6-env', (st.os_name || '-') + ' · ' + (st.environment || '-'));
  setText('h6-stack', (st.stack_detail || st.stack || '-') + (st.helper_ready ? ' · 助手已就绪' : (st.supported ? ' · 未装助手（命令行模式）' : '')));
  const sel = document.getElementById('h6-iface');
  if (sel) {
    const prev = st.default_iface || sel.value;
    sel.innerHTML = '';
    (st.interfaces || []).forEach(i => {
      const o = document.createElement('option');
      o.value = i.name;
      o.textContent = i.name + (i.is_default ? ' (默认出口)' : '') + (i.up ? '' : ' [DOWN]');
      if (i.name === prev) o.selected = true;
      sel.appendChild(o);
    });
  }
  const addrText = (st.global_addrs && st.global_addrs.length ? st.global_addrs.join(', ') : '无公网 IPv6') +
    (st.has_default_v6_route ? ' · 默认路由正常' : ' · 无默认 ::/0 路由');
  setText('h6-addr', addrText);
  const ns = (st.resolv_nameservers || []).join(', ') || '未读取';
  setText('h6-dns', (st.ipv6_dns_injected ? '⚠ 含 IPv6 DNS: ' : '正常 (仅 IPv4): ') + ns);

  const ulaEl = document.getElementById('h6-ula');
  if (ulaEl) {
    if (st.ula_addrs && st.ula_addrs.length) {
      ulaEl.style.display = '';
      ulaEl.textContent = '注：检测到内网 ULA 地址（已与公网 IPv6 区分，不计为公网就绪）：' + st.ula_addrs.join(', ');
    } else { ulaEl.style.display = 'none'; }
  }
  const hintEl = document.getElementById('h6-hint');
  if (hintEl) {
    if (st.hint) { hintEl.style.display = ''; hintEl.textContent = st.hint; }
    else { hintEl.style.display = 'none'; }
  }
  const confEl = document.getElementById('h6-conflict');
  const toWrap = document.getElementById('h6-opt-takeover-wrap');
  if (confEl) {
    if (st.unmanaged_ipv6_conflict) {
      confEl.style.display = '';
      if (st.ipv6_ready) {
        confEl.style.color = '#b45309';
        confEl.textContent = '提示：检测到已有手工 IPv6 配置（' + (st.conflict_detail || '未受管配置段') + '），当前 IPv6 运行正常；如需交由本面板统一接管并支持一键还原，请勾选下方选项后再点「一键开启 / 修复 IPv6」。';
      } else {
        confEl.style.color = '#b91c1c';
        confEl.textContent = '检测到已有手工 IPv6 配置且当前未就绪（' + (st.conflict_detail || '未受管配置段') + '），请勾选下方选项进行修复。';
      }
      if (toWrap) toWrap.style.display = '';
    } else {
      confEl.style.display = 'none';
      if (toWrap) toWrap.style.display = 'none';
    }
  }

  const optsEl = document.getElementById('h6-opts');
  const bEn = document.getElementById('h6-btn-enable');
  const bRn = document.getElementById('h6-btn-renew');
  const bRb = document.getElementById('h6-btn-rollback');
  if (optsEl) optsEl.style.display = st.can_auto_apply ? 'flex' : 'none';
  if (bEn) bEn.style.display = st.can_auto_apply ? '' : 'none';
  if (bRn) bRn.style.display = st.can_auto_apply ? '' : 'none';
  if (bRb) bRb.style.display = (st.can_auto_apply && (st.has_backup || st.managed_configured)) ? '' : 'none';

  const mb = document.getElementById('h6-manual-box');
  const showManual = !st.can_auto_apply && (st.install_helper_cmd || st.manual_enable_cmd);
  if (mb) mb.style.display = showManual ? '' : 'none';
  const hw = document.getElementById('h6-cmd-helper-wrap');
  const hi = document.getElementById('h6-cmd-helper');
  if (hw && hi) { hw.style.display = st.install_helper_cmd ? '' : 'none'; hi.value = st.install_helper_cmd || ''; }
  const ew = document.getElementById('h6-cmd-enable-wrap');
  const ei = document.getElementById('h6-cmd-enable');
  if (ew && ei) { ew.style.display = st.manual_enable_cmd ? '' : 'none'; ei.value = st.manual_enable_cmd || ''; }
  const rw = document.getElementById('h6-cmd-renew-wrap');
  const ri = document.getElementById('h6-cmd-renew');
  if (rw && ri) { rw.style.display = st.manual_renew_cmd ? '' : 'none'; ri.value = st.manual_renew_cmd || ''; }
  const rbw = document.getElementById('h6-cmd-rollback-wrap');
  const rbi = document.getElementById('h6-cmd-rollback');
  if (rbw && rbi) { rbw.style.display = st.manual_rollback_cmd ? '' : 'none'; rbi.value = st.manual_rollback_cmd || ''; }

  const warnBanner = document.getElementById('pc-cloudfront_v6-hostv6-warn');
  if (warnBanner) warnBanner.style.display = st.ipv6_ready ? 'none' : '';
}
async function loadHostIPv6Status(iface) {
  try {
    const q = iface ? ('?iface=' + encodeURIComponent(iface)) : '';
    const r = await fetch('/api/host-ipv6/status' + q);
    const d = await r.json();
    if (d && d.status) renderHostIPv6Status(d.status);
  } catch (e) {
    showH6Msg('err', '读取主机 IPv6 状态失败: ' + e);
  }
}
async function testHostIPv6() {
  setText('h6-test-res', '正在直连 AWS CloudFront IPv6 :443 ...');
  try {
    const r = await fetch('/api/host-ipv6/test', { method: 'POST' });
    const d = await r.json();
    const t = d.test || {};
    if (t.ok) {
      setText('h6-test-res', '✓ 连通正常 HTTP ' + t.http_status + ' · ' + t.latency_ms + 'ms' + (t.cf_pop ? (' · ' + t.cf_pop) : '') + (t.remote_ip ? (' (' + t.remote_ip + ')') : ''));
    } else {
      setText('h6-test-res', '✗ 不可达：' + (t.error || d.error || '超时'));
    }
  } catch (e) {
    setText('h6-test-res', '✗ 请求失败：' + e);
  }
}
async function runHostIPv6Action(action) {
  showH6Msg('ok', '正在执行 ' + action + '，请稍候...');
  const sel = document.getElementById('h6-iface');
  const payload = {
    action: action,
    iface: sel ? sel.value : '',
    keep_ipv4_dns: !!(document.getElementById('h6-opt-dns') || {}).checked,
    prefix_watch: !!(document.getElementById('h6-opt-watch') || {}).checked,
    take_over_existing: !!(document.getElementById('h6-opt-takeover') || {}).checked
  };
  try {
    const r = await fetch('/api/host-ipv6/action', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const d = await r.json();
    const res = d.result || {};
    if (res.status) renderHostIPv6Status(res.status);
    if (d.ok) showH6Msg('ok', res.message || '操作已完成');
    else showH6Msg('err', res.error || d.error || '操作失败');
  } catch (e) {
    showH6Msg('err', '请求失败: ' + e);
  }
}
`
