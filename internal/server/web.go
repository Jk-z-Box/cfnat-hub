package server

import (
	"fmt"
	"html"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
)

func esc(v any) string {
	return html.EscapeString(fmt.Sprint(v))
}

func stateLabel(v string) string {
	switch v {
	case "running":
		return "获取中"
	case "error":
		return "错误"
	default:
		return "空闲"
	}
}

func conflictPolicyLabel(p string) string {
	switch hubproto.NormalizeConflictPolicy(p) {
	case hubproto.PolicyLatestWins:
		return "最新操作优先"
	case hubproto.PolicyExemptFirst:
		return "免测名单优先"
	default:
		return "黑名单优先（默认）"
	}
}

func listTypeLabel(t string) string {
	switch t {
	case listTypeForceTest:
		return "不免测名单"
	case listTypeExempt:
		return "免测名单"
	default:
		return "黑名单"
	}
}

func fmtTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func (s *Server) renderLogin(w http.ResponseWriter, msg string, code int) {
	alert := ""
	if msg != "" {
		alert = `<div class="msg err">` + esc(msg) + `</div>`
	}
	page := `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cfnat-hub 管理端 · 登录</title>
<style>
  :root{--bg:#f4f6fb;--card:#fff;--line:#dfe5ee;--primary:#1769e0;--text:#17202a;--muted:#64748b;}
  *{box-sizing:border-box}
  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;background:var(--bg);color:var(--text);min-height:100vh;display:flex;align-items:center;justify-content:center;padding:18px;}
  main{width:min(420px,100%);background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;box-shadow:0 16px 40px rgba(15,23,42,.06);}
  h1{margin:0 0 6px;font-size:24px;}
  .sub{color:var(--muted);font-size:13px;margin-bottom:20px;}
  label{display:block;font-weight:600;font-size:13px;margin:12px 0 6px;}
  input{width:100%;border:1px solid #cbd5e1;border-radius:8px;padding:10px 12px;font-size:14px;}
  button{width:100%;border:0;border-radius:8px;background:var(--primary);color:#fff;padding:11px;font-size:14px;font-weight:600;margin-top:18px;cursor:pointer;}
  .msg{background:#fef2f2;border:1px solid #fecaca;color:#991b1b;padding:10px 12px;border-radius:8px;font-size:13px;margin-bottom:14px;}
  .hint{color:var(--muted);font-size:12px;margin-top:16px;line-height:1.5;}
  code{background:#eef2f6;border-radius:4px;padding:1px 5px;}
</style>
</head>
<body>
<main>
  <h1>cfnat-hub 管理面板</h1>
  <div class="sub">Shodan IP 分发中心 · 节点协同 · 分地区名单聚合</div>
  ` + alert + `
  <form method="post" action="/login">
    <label>用户名</label>
    <input name="username" autocomplete="username" placeholder="输入面板用户名" required>
    <label>密码</label>
    <input name="password" type="password" autocomplete="current-password" placeholder="输入面板密码" required>
    <button type="submit">进入管理面板</button>
  </form>
  <p class="hint">配置目录：<code>` + esc(s.dataDir) + `</code><br>WebSocket 路径：<code>` + esc(hubproto.DefaultWSPath) + `</code></p>
</main>
</body>
</html>`
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write([]byte(page))
}

func (s *Server) renderDashboard(w http.ResponseWriter, flash, activeTab, search, openRegion string) {
	if activeTab == "" {
		activeTab = "overview"
	}
	cfg := s.cfgStore.get()
	status := s.getStatus()
	auth := s.hub.store.getAuth()
	nodes := s.hub.store.listNodes()
	onlineMap := s.hub.onlineIDs()
	onlineCount := len(onlineMap)
	regionGroups, blTotal, ftTotal, exTotal := s.hub.store.regionStats()
	regionViews := s.hub.store.listRegionViews(search)

	profileNames := sortedKeys(cfg.Profiles)
	ipSum := 0
	sharedCount := 0
	for _, p := range cfg.Profiles {
		ipSum += p.UniqueIPsWritten
		if p.NodeShareEnabled {
			sharedCount++
		}
	}

	var b strings.Builder
	b.WriteString(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>cfnat-hub 管理面板</title>
<style>
  :root{--bg:#f4f6fb;--panel:#fff;--line:#dfe5ee;--muted:#64748b;--text:#17202a;--primary:#1769e0;--primary-soft:#eef4ff;--ok:#15803d;--ok-bg:#edf7ed;--warn:#b45309;--warn-bg:#fffbeb;--danger:#c7362f;--danger-bg:#fef2f2;}
  *{box-sizing:border-box}
  body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;margin:0;background:var(--bg);color:var(--text);}
  main{max-width:1240px;margin:0 auto;padding:22px 16px 48px;}
  .topbar{display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;margin-bottom:14px;}
  .topbar h1{margin:0;font-size:24px;display:flex;align-items:center;gap:10px;}
  .ver{font-size:12px;font-weight:600;background:#e2e8f0;color:#334155;border-radius:99px;padding:2px 9px;}
  .tabs{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:16px;background:#e9eef6;padding:5px;border-radius:10px;}
  .tabs a{padding:8px 14px;border-radius:8px;text-decoration:none;color:#334155;font-size:14px;font-weight:600;}
  .tabs a.active{background:#fff;color:var(--primary);box-shadow:0 2px 8px rgba(15,23,42,.08);}
  section,dialog section{background:var(--panel);border:1px solid var(--line);border-radius:12px;padding:18px;margin:14px 0;box-shadow:0 6px 20px rgba(15,23,42,.03);}
  h2{font-size:17px;margin:0 0 12px;}
  h3{font-size:15px;margin:14px 0 8px;}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;}
  .card{background:#f8fafc;border:1px solid #e5ebf3;border-radius:10px;padding:14px;}
  .card .k{color:var(--muted);font-size:12px;margin-bottom:6px;}
  .card .v{font-size:22px;font-weight:700;}
  .card .s{color:var(--muted);font-size:12px;margin-top:4px;}
  .msg{background:var(--ok-bg);border:1px solid #b9dfbc;color:#14532d;padding:11px 14px;border-radius:8px;margin-bottom:14px;font-size:14px;}
  .badge{display:inline-flex;align-items:center;gap:4px;font-size:12px;font-weight:600;padding:2px 8px;border-radius:99px;background:#e2e8f0;color:#334155;}
  .badge.on{background:var(--ok-bg);color:var(--ok);}
  .badge.off{background:var(--danger-bg);color:var(--danger);}
  .badge.warn{background:var(--warn-bg);color:var(--warn);}
  .badge.blue{background:var(--primary-soft);color:var(--primary);}
  .profile-row{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:14px;align-items:start;background:#f8fafc;border:1px solid #e5ebf3;border-radius:10px;padding:14px;margin-top:10px;}
  .row-actions{display:flex;flex-wrap:wrap;gap:6px;justify-content:flex-end;align-items:center;}
  .row-actions form,.inline-form{display:inline-block;margin:0;}
  pre,code{background:#eef2f6;border-radius:6px;padding:2px 6px;font-size:12px;}
  pre{padding:10px;overflow:auto;white-space:pre-wrap;margin:8px 0;max-height:140px;}
  input,textarea,select{width:100%;border:1px solid #cbd5e1;border-radius:8px;padding:9px 10px;font-size:14px;background:#fff;}
  input[type="checkbox"]{width:auto;}
  textarea{min-height:70px;}
  label{display:block;font-weight:600;font-size:13px;margin:10px 0 5px;}
  .checkline{display:flex;align-items:center;gap:8px;font-weight:600;margin:8px 0;}
  .hint{color:var(--muted);font-size:12px;line-height:1.5;margin-top:4px;}
  .actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px;align-items:center;}
  button,.btn{border:0;border-radius:8px;background:var(--primary);color:#fff;padding:8px 13px;font-size:13px;font-weight:600;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;gap:4px;}
  button.sm,.btn.sm{padding:5px 9px;font-size:12px;border-radius:6px;}
  button.sec,.btn.sec{background:#526071;}
  button.danger{background:var(--danger);}
  button.ok{background:var(--ok);}
  button.ghost,.btn.ghost{background:#eef2f6;color:#233044;}
  button:disabled{opacity:.45;cursor:not-allowed;}
  .table-wrap{overflow:auto;}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:8px;}
  th,td{border-bottom:1px solid #e8edf3;padding:9px 8px;text-align:left;vertical-align:top;}
  th{color:var(--muted);font-weight:600;background:#f8fafc;white-space:nowrap;}
  .small{font-size:12px;color:var(--muted);}
  details.group{border:1px solid var(--line);border-radius:10px;background:#fbfcfe;margin:10px 0;padding:12px;}
  details.group>summary{cursor:pointer;font-weight:700;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;list-style:none;}
  details.group>summary::-webkit-details-marker{display:none;}
  details.group>summary .group-caret::before{content:"▸ ";color:var(--muted);}
  details.group[open]>summary .group-caret::before{content:"▾ ";}
  .two-col{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-top:12px;}
  .three-col{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:12px;}
  @media (max-width:1100px){.three-col{grid-template-columns:1fr;}}
  .ip-list{max-height:300px;overflow:auto;border:1px solid #e5ebf3;border-radius:8px;background:#fff;}
  .ip-item{display:flex;justify-content:space-between;align-items:center;gap:8px;padding:7px 10px;border-bottom:1px solid #f1f5f9;font-size:13px;}
  .ip-item:last-child{border-bottom:0;}
  .qr-box{display:flex;flex-wrap:wrap;gap:16px;align-items:center;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px;padding:14px;margin-top:10px;}
  .modal{width:min(860px,calc(100vw - 24px));border:0;padding:0;background:transparent;}
  .modal::backdrop{background:rgba(15,23,42,.45);}
  .modal section{margin:0;max-height:88vh;overflow:auto;}
  .modal-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;}
  @media (max-width:900px){.profile-row,.two-col{grid-template-columns:1fr;}.row-actions{justify-content:flex-start;}}
</style>
</head>
<body>
<main>
  <div class="topbar">
    <h1>cfnat-hub 管理面板 <span class="ver">` + esc(s.version) + `</span>` + condStr(func() bool { h, _ := s.ota.HasServerUpdate(); return h }(), func() string { _, l := s.ota.HasServerUpdate(); return ` <a class="badge warn" href="/?tab=settings" style="text-decoration:none;">发现新版本 ` + esc(l) + `</a>` }(), "") + `</h1>
    <div style="display:flex;gap:8px;align-items:center;">
      <span class="small">WS 接口：<code>` + esc(hubproto.DefaultWSPath) + `</code></span>
      <a class="btn ghost sm" href="/logout">退出登录</a>
    </div>
  </div>
  <nav class="tabs">
    <a href="/?tab=overview" class="` + tabClass(activeTab, "overview") + `">总览</a>
    <a href="/?tab=profiles" class="` + tabClass(activeTab, "profiles") + `">Shodan 配置 (` + esc(len(profileNames)) + `)</a>
    <a href="/?tab=nodes" class="` + tabClass(activeTab, "nodes") + `">节点管理 (` + esc(onlineCount) + `/` + esc(len(nodes)) + `)</a>
    <a href="/?tab=lists" class="` + tabClass(activeTab, "lists") + `">三表名单 (` + esc(blTotal+ftTotal+exTotal) + `)</a>
    <a href="/?tab=auth" class="` + tabClass(activeTab, "auth") + `">对接口令</a>
    <a href="/?tab=backup" class="` + tabClass(activeTab, "backup") + `">备份恢复</a>
    <a href="/?tab=settings" class="` + tabClass(activeTab, "settings") + `">面板设置</a>
  </nav>`)

	if flash != "" {
		b.WriteString(`<div class="msg">` + esc(flash) + `</div>`)
	}

	switch activeTab {
	case "profiles":
		s.writeProfilesTab(&b, cfg, profileNames)
	case "nodes":
		s.writeNodesTab(&b, nodes, onlineMap)
	case "lists":
		s.writeListsTab(&b, auth, regionViews, search, openRegion)
	case "auth":
		s.writeAuthTab(&b, cfg, auth)
	case "backup":
		s.writeBackupTab(&b)
	case "settings":
		s.writeSettingsTab(&b, cfg)
	default:
		s.writeOverviewTab(&b, status, len(profileNames), sharedCount, ipSum, onlineCount, len(nodes), regionGroups, blTotal, ftTotal, exTotal, auth)
	}

	b.WriteString(`</main>
<script>
document.querySelectorAll('[data-copy]').forEach(btn => {
  btn.addEventListener('click', async () => {
    let val = btn.dataset.copy;
    if (btn.dataset.abs === '1') val = new URL(val, window.location.origin).href;
    try {
      await navigator.clipboard.writeText(val);
      const old = btn.textContent;
      btn.textContent = '已复制';
      setTimeout(() => btn.textContent = old, 1200);
    } catch {
      window.prompt('请手动复制', val);
    }
  });
});
</script>
</body>
</html>`)

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func tabClass(cur, target string) string {
	if cur == target {
		return "active"
	}
	return ""
}

func (s *Server) writeOverviewTab(b *strings.Builder, st Status, profCount, sharedCount, ipSum, onlineCount, totalNodes, regionGroups, blTotal, ftTotal, exTotal int, auth HubAuthConfig) {
	b.WriteString(`<section>
  <h2>系统运行总览</h2>
  <div class="grid">
    <div class="card"><div class="k">Shodan 抓取状态</div><div class="v">` + esc(stateLabel(st.State)) + `</div><div class="s">最近成功：` + esc(orDash(st.LastSuccessAt)) + `</div></div>
    <div class="card"><div class="k">Shodan 配置 / 共享</div><div class="v">` + esc(profCount) + ` / ` + esc(sharedCount) + `</div><div class="s">总 IP 数：` + esc(ipSum) + `</div></div>
    <div class="card"><div class="k">在线节点 / 已对接</div><div class="v">` + esc(onlineCount) + ` / ` + esc(totalNodes) + `</div><div class="s">WebSocket 实时长连接</div></div>
    <div class="card"><div class="k">已聚合地区</div><div class="v">` + esc(regionGroups) + `</div><div class="s">黑 ` + esc(blTotal) + ` · 不免测 ` + esc(ftTotal) + ` · 免测 ` + esc(exTotal) + `</div></div>
  </div>`)
	if st.LastError != "" {
		b.WriteString(`<h3>最近 Shodan 错误</h3><pre>` + esc(st.LastError) + `</pre>`)
	}
	authSummary := []string{}
	if auth.FixedEnabled && auth.FixedPasscode != "" {
		authSummary = append(authSummary, "固定口令")
	}
	if auth.TOTPEnabled && auth.TOTPVerified {
		authSummary = append(authSummary, "Google Authenticator 轮动口令")
	}
	activeOTP := 0
	now := time.Now()
	for _, c := range auth.OneTimeCodes {
		if !c.Used && now.Before(c.ExpiresAt) {
			activeOTP++
		}
	}
	if activeOTP > 0 {
		authSummary = append(authSummary, fmt.Sprintf("一次性口令 (%d 个有效)", activeOTP))
	}
	authText := "未启用任何对接口令（请前往“对接口令”页签配置）"
	if len(authSummary) > 0 {
		authText = strings.Join(authSummary, " · ")
	}
	b.WriteString(`</section>
<section>
  <h2>节点协同与 CDN 接入提示</h2>
  <p class="small"><strong>当前已启用口令：</strong>` + esc(authText) + `</p>
  <p class="small"><strong>同地区名单冲突策略：</strong>` + esc(conflictPolicyLabel(auth.ConflictPolicy)) + `（<a href="/?tab=lists">前往切换</a>）</p>
  <p class="small"><strong>端口直连模式：</strong>节点填写管理端 <code>IP/域名</code> + API 端口（当前 <code>` + esc(s.opts.Port) + `</code>）+ 口令。</p>
  <p class="small"><strong>CDN 回源模式：</strong>节点只需填写管理端域名（不含 https）+ 口令；若使用 Cloudflare CDN，请确保开启 WebSocket 支持，并通过 Origin Rules 或 Nginx 反代将 443 流量回源至本机端口。</p>
  <p class="small"><strong>未设置地区节点策略：</strong>不收集该节点的黑名单/免测名单，也不向其下发地区名单，但仍允许获取已开启共享的 Shodan IP 源。</p>
</section>`)
}

func (s *Server) writeProfilesTab(b *strings.Builder, cfg Config, names []string) {
	liveV := s.verifier.LiveStatus()
	b.WriteString(`<section>
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:10px;">
    <h2 style="margin:0;">Shodan 配置管理</h2>
    <button type="button" class="sec sm" onclick="document.getElementById('adhoc-verify-modal').showModal()">临时批量检测 CDN 能力</button>
  </div>`)
	if liveV.Running {
		qText := ""
		if len(liveV.Queued) > 0 {
			qText = " · 排队：" + strings.Join(liveV.Queued, ", ")
		}
		b.WriteString(`<div style="margin-bottom:12px;padding:10px 12px;background:#eef4ff;border:1px solid #bfdbfe;border-radius:8px;font-size:13px;color:#1e3a8a;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
    <span><strong>CDN 预清洗进行中：</strong>` + esc(liveV.Profile) + `（` + esc(liveV.Checked) + `/` + esc(liveV.Total) + `，合格 ` + esc(liveV.Passed) + `）` + esc(qText) + `</span>
    <a class="btn ghost sm" href="/?tab=profiles">刷新进度</a>
  </div>`)
	}
	b.WriteString(`<form method="post" action="/new_profile" style="display:flex;gap:8px;flex-wrap:wrap;align-items:flex-end;">
    <div style="flex:1;min-width:220px;"><label style="margin-top:0;">新增配置名</label><input name="profile_name" placeholder="例如: sg-aws-cloudflare" required></div>
    <button type="submit">新增配置</button>
  </form>`)

	var dialogs strings.Builder
	for _, name := range names {
		p := cfg.Profiles[name]
		slug := ProfileSlug(name)
		q := BuildQuery(p)
		dlBtn := `<button type="button" class="ghost sm" disabled>未开启下载</button>`
		dlState := "未开启"
		if p.DownloadEnabled {
			_, hasVerified := os.Stat(s.profileDownloadPath(name))
			_, hasRaw := os.Stat(s.profileRawPath(name))
			var btns []string
			if hasVerified == nil {
				dlURL := "/download/" + url.PathEscape(slug) + ".txt"
				btns = append(btns, `<button type="button" class="sec sm" data-abs="1" data-copy="`+esc(dlURL)+`">复制下载链接</button>`)
			}
			if hasRaw == nil || hasVerified == nil {
				rawURL := "/download_raw/" + url.PathEscape(slug) + ".txt"
				btns = append(btns, `<button type="button" class="ghost sm" data-abs="1" data-copy="`+esc(rawURL)+`">复制原始链接</button>`)
			}
			if len(btns) > 0 {
				dlBtn = strings.Join(btns, "")
				dlState = "已开启"
			} else {
				dlBtn = `<button type="button" class="ghost sm" disabled>未生成文件</button>`
				dlState = "已开启（未生成）"
			}
		}
		shareBadge := `<span class="badge">节点共享：未开启</span>`
		shareBtnLabel := "开启共享"
		shareBtnClass := "ghost sm"
		if p.NodeShareEnabled {
			shareBadge = `<span class="badge on">节点共享：已开启</span>`
			shareBtnLabel = "关闭共享"
			shareBtnClass = "ok sm"
		}
		effPort := EffectiveVerifyPort(p)
		verifyBadge := ""
		if p.VerifyEnabled {
			verifyBadge = `<span class="badge blue">CDN预清洗:` + esc(effPort) + `</span>`
		}
		delDisabled := ""
		if len(names) <= 1 {
			delDisabled = " disabled"
		}
		reported := 0
		if p.ReportedTotal != nil {
			reported = *p.ReportedTotal
		}
		verifyLine := ""
		if p.LastVerifyAt != "" {
			pct := 0
			if p.LastVerifyRaw > 0 {
				pct = p.LastVerifyPassed * 100 / p.LastVerifyRaw
			}
			coloPart := ""
			if p.LastVerifyTopColos != "" {
				coloPart = " · " + p.LastVerifyTopColos
			}
			verifyLine = `<div class="small" style="margin-top:3px;"><strong>最近验证：</strong>原始 ` + esc(p.LastVerifyRaw) + ` → 合格 ` + esc(p.LastVerifyPassed) + ` (` + esc(pct) + `%) · 反代 ` + esc(p.LastVerifyProxyCount) + ` / 官方 ` + esc(p.LastVerifyOfficialCount) + esc(coloPart) + ` · ` + esc(p.LastVerifyAt) + `</div>`
		}
		if p.LastVerifyWarning != "" {
			verifyLine += `<div class="small" style="color:var(--danger);margin-top:2px;">⚠ ` + esc(p.LastVerifyWarning) + `</div>`
		}
		verifyPortVal := ""
		if p.VerifyPort > 0 {
			verifyPortVal = strconv.Itoa(p.VerifyPort)
		}
		b.WriteString(`<div class="profile-row">
  <div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;"><strong>` + esc(name) + `</strong>` + shareBadge + verifyBadge + `</div>
    <div class="small" style="margin-top:4px;">最新：` + esc(orDash(p.LastSuccessAt)) + ` · IP：` + esc(p.UniqueIPsWritten) + ` · Shodan：` + esc(reported) + ` · 下载：` + esc(dlState) + `</div>
    ` + verifyLine + `
    <pre>` + esc(orText(q, "未设置查询语法")) + `</pre>
    <div class="small">定时：` + esc(scheduleSummary(p)) + `</div>
  </div>
  <div class="row-actions">
    <button type="button" class="sm" onclick="document.getElementById('edit-` + esc(slug) + `').showModal()">编辑</button>
    <form method="post" action="/toggle_node_share"><input type="hidden" name="profile_name" value="` + esc(name) + `"><button class="` + shareBtnClass + `" type="submit">` + shareBtnLabel + `</button></form>
    ` + dlBtn + `
    <form method="post" action="/verify_profile"><input type="hidden" name="profile_name" value="` + esc(name) + `"><button class="sec sm" type="submit">立即验证</button></form>
    <button type="button" class="ghost sm" data-verify-detail="` + esc(name) + `">验证详情</button>
    <form method="post" action="/fetch"><input type="hidden" name="profile_name" value="` + esc(name) + `"><button class="sm" type="submit">获取最新数据</button></form>
    <form method="post" action="/delete_profile" onsubmit="return confirm('确认删除此配置？');"><input type="hidden" name="profile_name" value="` + esc(name) + `"><button class="danger sm" type="submit"` + delDisabled + `>删除</button></form>
  </div>
</div>`)

		dialogs.WriteString(`<dialog id="edit-` + esc(slug) + `" class="modal"><section>
  <div class="modal-head"><h2>编辑配置：` + esc(name) + `</h2><button type="button" class="ghost sm" onclick="document.getElementById('edit-` + esc(slug) + `').close()">关闭</button></div>
  <form method="post" action="/save">
    <input type="hidden" name="profile_name" value="` + esc(name) + `">
    <label>Shodan API Key</label>
    <input name="api_key" value="` + esc(p.APIKey) + `" placeholder="例如: gaEIX...">
    <div class="grid">
      <div><label>Port（端口）</label><input name="ports" value="` + esc(p.Ports) + `" placeholder="443 或 443,8443"></div>
      <div><label>Country（国家代码）</label><input name="countries" value="` + esc(p.Countries) + `" placeholder="SG 或 SG,US,JP"></div>
      <div><label>ASN</label><input name="asns" value="` + esc(p.ASNs) + `" placeholder="AS16509 或 16509,AS13335"></div>
      <div><label>IP 获取数量</label><input name="fetch_count" type="number" min="1" max="10000" value="` + esc(p.FetchCount) + `"></div>
    </div>
    <label>Keyword（关键词，每行一个）</label>
    <textarea name="keywords">` + esc(p.Keywords) + `</textarea>
    <label>Extra filters（额外 Shodan 过滤语法）</label>
    <textarea name="extra_filters">` + esc(p.ExtraFilters) + `</textarea>
    <label>Raw query（覆盖上方全部字段）</label>
    <textarea name="raw_query">` + esc(p.RawQuery) + `</textarea>
    <label class="checkline"><input type="checkbox" name="node_share_enabled" value="1"` + checked(p.NodeShareEnabled) + `> 是否被节点端获取（开启后已对接节点可在 IP 源中多选获取此配置）</label>
    <label class="checkline"><input type="checkbox" name="download_enabled" value="1"` + checked(p.DownloadEnabled) + `> 开启公开 HTTP 下载链接</label>
    <label class="checkline"><input type="checkbox" name="schedule_enabled" value="1"` + checked(p.ScheduleEnabled) + `> 开启定时获取</label>
    <div class="grid">
      <div><label>频率</label><select name="schedule_frequency">` +
			opt("daily", "每日", p.ScheduleFrequency) +
			opt("weekly", "每周", p.ScheduleFrequency) +
			opt("monthly", "每月", p.ScheduleFrequency) + `</select></div>
      <div><label>时间</label><input name="schedule_time" type="time" value="` + esc(p.ScheduleTime) + `"></div>
      <div><label>每周</label><select name="schedule_weekday">` +
			weekdayOpts(p.ScheduleWeekday) + `</select></div>
      <div><label>每月日期</label><input name="schedule_monthday" type="number" min="1" max="31" value="` + esc(p.ScheduleMonthday) + `"></div>
    </div>
    <details class="group" style="margin-top:14px;">
      <summary><span><span class="group-caret"></span>CDN 节点能力预清洗（方式 A：按目标端口对齐）</span><span class="badge ` + condStr(p.VerifyEnabled, "on", "") + `">` + condStr(p.VerifyEnabled, "已启用", "未启用") + `</span></summary>
      <label class="checkline"><input type="checkbox" name="verify_enabled" value="1"` + checked(p.VerifyEnabled) + `> 拉取 Shodan 后自动验证 CDN 能力（仅分发通过验证的 IP）</label>
      <div class="grid">
        <div><label>验证端口（留空自动取 Port 首项，当前默认 ` + esc(effPort) + `）</label><input name="verify_port" type="number" min="1" max="65535" value="` + esc(verifyPortVal) + `" placeholder="` + esc(effPort) + `"></div>
        <div><label>并发数（1-50）</label><input name="verify_concurrency" type="number" min="1" max="50" value="` + esc(p.VerifyConcurrency) + `"></div>
        <div><label>单 IP 超时（秒，1-15）</label><input name="verify_timeout_sec" type="number" min="1" max="15" value="` + esc(p.VerifyTimeoutSec) + `"></div>
        <div><label>身份过滤（L4）</label><select name="verify_identity_filter">` +
			opt("all", "全部保留（官方 + 第三方反代）", p.VerifyIdentityFilter) +
			opt("proxy_only", "仅保留第三方反代（ProxyIP）", p.VerifyIdentityFilter) +
			opt("official_only", "仅保留 Cloudflare 官方 IP", p.VerifyIdentityFilter) + `</select></div>
      </div>
      <label class="checkline"><input type="checkbox" name="verify_l2_sni" value="1"` + checked(p.VerifyL2SNI) + `> 启用 L2 双域名 SNI 透传校验（筛除单站反代）</label>
      <div class="grid">
        <div><label>L2 第二验证域名</label><input name="verify_l2_host" value="` + esc(p.VerifyL2Host) + `" placeholder="speed.cloudflare.com"></div>
        <div><label>L4 Colo 机房白名单（仅作用于第三方反代，逗号分隔）</label><input name="verify_colo_filter" value="` + esc(p.VerifyColoFilter) + `" placeholder="例如: HKG,SIN,NRT"></div>
      </div>
      <p class="hint">注：管理端在海外，官方 Anycast IP 的 Colo 无法代表国内节点落地机房，因此 Colo 过滤仅对第三方反代 IP 生效。</p>
      <div class="grid">
        <div><label>L3 自定义业务域名（可选，不含 https）</label><input name="verify_l3_host" value="` + esc(p.VerifyL3Host) + `" placeholder="例如: ws.example.com"></div>
        <div><label>L3 探测路径</label><input name="verify_l3_path" value="` + esc(p.VerifyL3Path) + `" placeholder="/"></div>
        <div><label>L3 预期状态码（逗号分隔）</label><input name="verify_l3_expect_status" value="` + esc(p.VerifyL3ExpectStatus) + `" placeholder="WS 默认 101，普通 HTTP 默认 200"></div>
      </div>
      <label class="checkline"><input type="checkbox" name="verify_l3_websocket" value="1"` + checked(p.VerifyL3WebSocket) + `> L3 发送 WebSocket 握手请求（Upgrade: websocket）</label>
      <div class="grid">
        <div><label class="checkline" style="margin-top:26px;"><input type="checkbox" name="verify_schedule_enabled" value="1"` + checked(p.VerifyScheduleEnabled) + `> 开启独立定时复验（不消耗 Shodan 额度）</label></div>
        <div><label>复验间隔（小时，1-720）</label><input name="verify_schedule_interval_hours" type="number" min="1" max="720" value="` + esc(p.VerifyScheduleIntervalHours) + `"></div>
      </div>
    </details>
    <div class="actions"><button type="submit">保存配置</button></div>
  </form>
</section></dialog>`)
	}
	b.WriteString(`</section>`)
	b.WriteString(dialogs.String())
	b.WriteString(`<dialog id="verify-detail-modal" class="modal"><section>
  <div class="modal-head"><h2 id="vd-title">验证详情</h2><button type="button" class="ghost sm" onclick="document.getElementById('verify-detail-modal').close()">关闭</button></div>
  <div id="vd-summary" class="small" style="margin-bottom:8px;">加载中...</div>
  <div id="vd-reasons" style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;"></div>
  <div class="actions" style="margin-bottom:10px;">
    <a id="vd-raw-link" class="btn ghost sm" href="#" target="_blank">下载原始 IP</a>
    <button type="button" class="sec sm" id="vd-copy-passed">复制全部合格 IP</button>
  </div>
  <div class="table-wrap" style="max-height:420px;overflow:auto;"><table><thead><tr><th>IP:端口</th><th>结果</th><th>身份</th><th>Colo</th><th>延迟</th><th>L1/L2/L3</th><th>说明</th></tr></thead><tbody id="vd-tbody"></tbody></table></div>
</section></dialog>
<dialog id="adhoc-verify-modal" class="modal"><section>
  <div class="modal-head"><h2>临时批量检测 CDN 能力</h2><button type="button" class="ghost sm" onclick="document.getElementById('adhoc-verify-modal').close()">关闭</button></div>
  <div class="grid">
    <div style="grid-column:1/-1;"><label style="margin-top:0;">待检测 IP 列表（每行或逗号分隔，单次最多 200 个）</label><textarea id="ah-ips" style="min-height:90px;" placeholder="1.2.3.4&#10;5.6.7.8"></textarea></div>
    <div><label>验证端口</label><input id="ah-port" type="number" min="1" max="65535" value="443"></div>
    <div><label>并发数</label><input id="ah-conc" type="number" min="1" max="50" value="15"></div>
    <div><label>超时（秒）</label><input id="ah-timeout" type="number" min="1" max="15" value="4"></div>
    <div><label>身份过滤</label><select id="ah-id-filter"><option value="all">全部</option><option value="proxy_only">仅第三方反代</option><option value="official_only">仅官方 CF</option></select></div>
    <div><label>L2 第二域名</label><input id="ah-l2-host" value="speed.cloudflare.com"></div>
    <div><label>L4 Colo 白名单</label><input id="ah-colo" placeholder="HKG,SIN"></div>
    <div><label>L3 自定义域名（可选）</label><input id="ah-l3-host" placeholder="ws.example.com"></div>
    <div><label>L3 路径</label><input id="ah-l3-path" placeholder="/"></div>
    <div><label>L3 预期状态码</label><input id="ah-l3-status" placeholder="WS 默认 101"></div>
  </div>
  <div style="display:flex;gap:16px;flex-wrap:wrap;margin-top:8px;">
    <label class="checkline"><input type="checkbox" id="ah-l2" checked> 启用 L2 双域名 SNI</label>
    <label class="checkline"><input type="checkbox" id="ah-ws"> L3 发送 WebSocket 握手</label>
  </div>
  <div class="actions"><button type="button" id="ah-run-btn" onclick="runAdHocVerify()">开始检测</button><button type="button" class="sec" id="ah-copy-btn" disabled>复制合格 IP</button></div>
  <div id="ah-summary" class="small" style="margin:10px 0;"></div>
  <div class="table-wrap" style="max-height:360px;overflow:auto;"><table><thead><tr><th>IP:端口</th><th>结果</th><th>身份</th><th>Colo</th><th>延迟</th><th>L1/L2/L3</th><th>说明</th></tr></thead><tbody id="ah-tbody"></tbody></table></div>
</section></dialog>
<script>
function _fmtId(id){return id==='official_cf'?'官方 CF':'第三方反代';}
function _renderVerifyRows(tbody, results){
  tbody.innerHTML='';
  (results||[]).forEach(r=>{
    const tr=document.createElement('tr');
    const st=r.passed?'<span class="badge on">通过</span>':'<span class="badge off">'+escHTML(r.reason||'失败')+'</span>';
    const chk=(r.l1_ok?'✓':'✗')+'/'+(r.l2_ok?'✓':'-')+'/'+(r.l3_ok?'✓':(r.l3_status?r.l3_status:'-'));
    const info=[r.detail||'',r.note||''].filter(Boolean).join(' · ');
    tr.innerHTML='<td><code>'+escHTML(r.ip)+':'+escHTML(r.port)+'</code></td><td>'+st+'</td><td>'+_fmtId(r.identity)+'</td><td>'+escHTML(r.colo||'-')+'</td><td>'+(r.latency_ms?r.latency_ms+'ms':'-')+'</td><td>'+escHTML(chk)+'</td><td class="small">'+escHTML(info)+'</td>';
    tbody.appendChild(tr);
  });
}
function escHTML(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
document.querySelectorAll('[data-verify-detail]').forEach(btn=>{
  btn.addEventListener('click',async ()=>{
    const name=btn.dataset.verifyDetail;
    const dlg=document.getElementById('verify-detail-modal');
    document.getElementById('vd-title').textContent='验证详情：'+name;
    document.getElementById('vd-raw-link').href='/download_raw?profile_name='+encodeURIComponent(name);
    document.getElementById('vd-summary').textContent='加载中...';
    document.getElementById('vd-reasons').innerHTML='';
    document.getElementById('vd-tbody').innerHTML='';
    dlg.showModal();
    try{
      const resp=await fetch('/verify_report?profile_name='+encodeURIComponent(name));
      if(!resp.ok){document.getElementById('vd-summary').textContent='暂无验证报告，请先点击「立即验证」。';return;}
      const d=await resp.json();
      const pct=d.total?Math.round(d.passed*100/d.total):0;
      document.getElementById('vd-summary').textContent='端口 '+d.port+' · 原始 '+d.total+' → 合格 '+d.passed+' ('+pct+'%) · 第三方反代 '+d.proxy_count+' / 官方 '+d.official_count+' · '+d.finished_at+(d.warning?' · ⚠ '+d.warning:'');
      const rb=document.getElementById('vd-reasons');
      Object.entries(d.fail_reasons||{}).forEach(([k,v])=>{const sp=document.createElement('span');sp.className='badge off';sp.textContent=k+': '+v;rb.appendChild(sp);});
      _renderVerifyRows(document.getElementById('vd-tbody'),d.results);
      document.getElementById('vd-copy-passed').onclick=async ()=>{try{await navigator.clipboard.writeText((d.passed_ips||[]).join('\n'));alert('已复制 '+(d.passed_ips||[]).length+' 个合格 IP');}catch(e){}};
    }catch(e){document.getElementById('vd-summary').textContent='读取报告失败：'+e;}
  });
});
async function runAdHocVerify(){
  const btn=document.getElementById('ah-run-btn'),copyBtn=document.getElementById('ah-copy-btn'),sum=document.getElementById('ah-summary'),tb=document.getElementById('ah-tbody');
  btn.disabled=true;sum.textContent='正在检测...';tb.innerHTML='';copyBtn.disabled=true;
  try{
    const resp=await fetch('/verify_adhoc',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      ips:document.getElementById('ah-ips').value,
      port:parseInt(document.getElementById('ah-port').value,10)||443,
      concurrency:parseInt(document.getElementById('ah-conc').value,10)||15,
      timeout_sec:parseInt(document.getElementById('ah-timeout').value,10)||4,
      identity_filter:document.getElementById('ah-id-filter').value,
      l2_sni:document.getElementById('ah-l2').checked,
      l2_host:document.getElementById('ah-l2-host').value,
      colo_filter:document.getElementById('ah-colo').value,
      l3_host:document.getElementById('ah-l3-host').value,
      l3_path:document.getElementById('ah-l3-path').value,
      l3_websocket:document.getElementById('ah-ws').checked,
      l3_expect_status:document.getElementById('ah-l3-status').value
    })});
    const d=await resp.json();
    const pct=d.total?Math.round(d.passed*100/d.total):0;
    sum.textContent='检测完成：共 '+d.total+' → 合格 '+d.passed+' ('+pct+'%) · 第三方反代 '+d.proxy_count+' / 官方 '+d.official_count+(d.warning?' · ⚠ '+d.warning:'');
    _renderVerifyRows(tb,d.results);
    copyBtn.disabled=!(d.passed_ips&&d.passed_ips.length);
    copyBtn.onclick=async ()=>{try{await navigator.clipboard.writeText((d.passed_ips||[]).join('\n'));copyBtn.textContent='已复制 '+d.passed_ips.length+' 个';setTimeout(()=>copyBtn.textContent='复制合格 IP',1500);}catch(e){}};
  }catch(e){sum.textContent='检测失败：'+e;}
  finally{btn.disabled=false;}
}
</script>`)
	b.WriteString(`<section>
  <h2>填写格式速查</h2>
  <table>
    <tr><td>Port</td><td><code>443</code> 或 <code>443,8443</code></td></tr>
    <tr><td>Country</td><td><code>SG</code> 或 <code>SG,US,JP</code></td></tr>
    <tr><td>ASN</td><td><code>AS16509</code> 或 <code>16509,AS13335</code></td></tr>
    <tr><td>Keyword</td><td><code>cloudflare</code> / <code>Forbidden</code>，每行一个</td></tr>
    <tr><td>Extra filters</td><td><code>product:Cloudflare org:"Amazon.com" ssl:true</code></td></tr>
    <tr><td>Raw query</td><td><code>port:443 country:SG asn:AS16509 "cloudflare" "Forbidden"</code></td></tr>
  </table>
</section>`)
}

func (s *Server) writeNodesTab(b *strings.Builder, nodes []*NodeRecord, online map[string]bool) {
	otaState := s.ota.State()
	customPkgs := s.ota.ListCustomPackages()
	latestVer := otaState.LatestNodeVersion
	if latestVer == "" {
		latestVer = otaState.LatestVersion
	}
	lastCheckText := "未检查"
	if otaState.LastCheckedAt != nil {
		lastCheckText = fmtTime(*otaState.LastCheckedAt)
	}

	b.WriteString(`<section>
  <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;margin-bottom:8px;">
    <h2 style="margin:0;">节点远程更新（OTA）</h2>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <span class="small">节点端最新：<strong>` + esc(orDash(latestVer)) + `</strong> · 上次检查：` + esc(lastCheckText) + `</span>
      <form method="post" action="/hub/ota/check" class="inline-form"><button class="sec sm" type="submit">检查最新版本</button></form>
    </div>
  </div>`)
	if otaState.LastError != "" {
		b.WriteString(`<div class="small" style="color:var(--danger);margin-bottom:8px;">上次检查错误：` + esc(otaState.LastError) + `</div>`)
	}

	var relOpts strings.Builder
	if latestVer != "" {
		seenNodeVer := map[string]bool{}
		for _, rel := range otaState.Releases {
			nv := rel.Manifest().NodeVersion
			if nv == "" {
				nv = normalizeVer(rel.TagName)
			}
			if seenNodeVer[nv] {
				continue
			}
			seenNodeVer[nv] = true
			label := nv
			if nv == latestVer {
				label += "（最新）"
			}
			relOpts.WriteString(opt(nv, label, latestVer))
		}
	} else {
		relOpts.WriteString(`<option value="">请先点击「检查最新版本」或手动填版本号</option>`)
	}

	var customOpts strings.Builder
	if len(customPkgs) > 0 {
		seenTag := map[string]bool{}
		for _, pkg := range customPkgs {
			if seenTag[pkg.Tag] {
				continue
			}
			seenTag[pkg.Tag] = true
			customOpts.WriteString(opt(pkg.Tag, pkg.Tag, ""))
		}
	} else {
		customOpts.WriteString(`<option value="">暂无已上传自定义包</option>`)
	}

	b.WriteString(`<form method="post" action="/hub/ota/push" style="background:#f8fafc;border:1px solid #e5ebf3;border-radius:10px;padding:12px;">
    <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(180px,1fr));align-items:end;">
      <div>
        <label style="margin-top:0;">分发方式</label>
        <select name="source" id="ota-source-select" onchange="toggleOTASource()">
          <option value="hub_proxy" selected>经管理端中转缓存分发（推荐）</option>
          <option value="github">节点直连 GitHub</option>
          <option value="custom">自定义上传包</option>
        </select>
      </div>
      <div id="ota-rel-wrap">
        <label style="margin-top:0;">目标 Release 版本</label>
        <select name="version">` + relOpts.String() + `</select>
      </div>
      <div id="ota-ver-custom-wrap">
        <label style="margin-top:0;">或手动指定版本号（可选）</label>
        <input name="version_custom" placeholder="例如 v1.2.1">
      </div>
      <div id="ota-custom-tag-wrap" style="display:none;">
        <label style="margin-top:0;">选择自定义包标签</label>
        <select name="custom_tag">` + customOpts.String() + `</select>
      </div>
    </div>
    <div class="actions" style="justify-content:space-between;">
      <label class="checkline" style="margin:0;"><input type="checkbox" name="force" value="1"> 强制重新下发（即使节点已是同版本）</label>
      <button type="submit" onclick="return confirm('确认向全部符合条件的在线节点批量下发更新？');">批量更新全部落后在线节点</button>
    </div>
    <p class="hint">默认「经管理端中转缓存分发」会在本管理端拉取并校验一次 GitHub Release 后缓存在本地，再通过本面板端口/CDN 高速分发给内网节点，解决国内直连 GitHub 超时问题。并发限制最多 3 台同时下载。</p>
  </form>
  <script>
  function toggleOTASource(){
    const s = document.getElementById('ota-source-select');
    if(!s) return;
    const isCustom = s.value === 'custom';
    const rw = document.getElementById('ota-rel-wrap');
    const vw = document.getElementById('ota-ver-custom-wrap');
    const cw = document.getElementById('ota-custom-tag-wrap');
    if(rw) rw.style.display = isCustom ? 'none' : '';
    if(vw) vw.style.display = isCustom ? 'none' : '';
    if(cw) cw.style.display = isCustom ? '' : 'none';
  }
  </script>

  <details class="group" style="margin-top:12px;">
    <summary><span>上传自定义节点安装包（Linux ELF 二进制）</span><span class="badge blue">已上传 ` + esc(len(customPkgs)) + `</span></summary>
    <form method="post" action="/hub/ota/upload" enctype="multipart/form-data" style="margin-top:10px;">
      <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr));">
        <div><label style="margin-top:0;">版本标签（留空自动生成）</label><input name="tag" placeholder="例如 v1.2.1-test"></div>
        <div><label style="margin-top:0;">目标 CPU 架构</label><select name="arch"><option value="amd64">amd64 (x86_64)</option><option value="arm64">arm64 (aarch64)</option><option value="386">386 (x86)</option></select></div>
        <div><label style="margin-top:0;">备注（可选）</label><input name="note" placeholder="内测构建说明"></div>
        <div><label style="margin-top:0;">选择二进制文件（最大 64 MB）</label><input name="package_file" type="file" required></div>
      </div>
      <div class="actions"><button class="sec" type="submit">上传并校验（ELF + SHA256）</button></div>
    </form>`)
	if len(customPkgs) > 0 {
		b.WriteString(`<div class="table-wrap" style="margin-top:10px;"><table><tr><th>标签</th><th>架构</th><th>大小</th><th>SHA256</th><th>备注 / 时间</th><th>操作</th></tr>`)
		for _, pkg := range customPkgs {
			shaShort := pkg.SHA256
			if len(shaShort) > 12 {
				shaShort = shaShort[:12]
			}
			b.WriteString(`<tr>
        <td><code>` + esc(pkg.Tag) + `</code></td>
        <td><span class="badge blue">` + esc(pkg.Arch) + `</span></td>
        <td class="small">` + esc(fmt.Sprintf("%.2f MB", float64(pkg.Size)/(1024*1024))) + `</td>
        <td><code>` + esc(shaShort) + `</code></td>
        <td class="small">` + esc(orDash(pkg.Note)) + ` · ` + esc(fmtTime(pkg.UploadedAt)) + `</td>
        <td><form method="post" action="/hub/ota/custom/delete" class="inline-form" onsubmit="return confirm('确认删除此自定义包？');"><input type="hidden" name="tag" value="` + esc(pkg.Tag) + `"><input type="hidden" name="arch" value="` + esc(pkg.Arch) + `"><button class="danger sm" type="submit">删除</button></form></td>
      </tr>`)
		}
		b.WriteString(`</table></div>`)
	}
	b.WriteString(`</details>
</section>`)

	b.WriteString(`<section>
  <h2>已对接节点管理</h2>
  <p class="hint">禁用或移除节点会立即断开 WebSocket 长连接并阻止其重连；可按节点单独控制「上报」「下发」「获取 IP 源」权限。</p>`)
	if mismatches := regionMinMBpsMismatches(nodes); len(mismatches) > 0 {
		b.WriteString(`<div style="margin:10px 0;padding:10px 12px;background:#fffbeb;border:1px solid #fde68a;border-radius:8px;font-size:13px;color:#92400e;"><strong>检测到同地区节点测速门槛不一致：</strong>` + esc(strings.Join(mismatches, "；")) + `。管理端已自动启用「恢复速度门槛校验」防止乒乓拉锯；仍建议同地区统一门槛，或仅开启 1 台主节点的黑名单定时重测以节省流量。</div>`)
	}
	if len(nodes) == 0 {
		b.WriteString(`<p class="small" style="padding:18px 0;">暂无已对接节点。请先在“对接口令”中启用口令，然后在节点端 Web 界面发起对接。</p></section>`)
		return
	}
	b.WriteString(`<div class="table-wrap"><table>
    <tr>
      <th>状态</th><th>设备名称 / 版本 / ID</th><th>地区 / 运营商</th><th>连接方式 / IP</th><th>权限开关</th><th>订阅配置 / 贡献</th><th>最近在线</th><th>操作</th>
    </tr>`)
	for _, n := range nodes {
		statusBadge := `<span class="badge">离线</span>`
		if !n.Enabled {
			statusBadge = `<span class="badge off">已禁用</span>`
		} else if online[n.NodeID] {
			statusBadge = `<span class="badge on">在线</span>`
		}
		regLabel := n.Region.DisplayLabel()
		if !n.Region.IsSet() {
			regLabel = `<span class="badge warn">未设置地区（不协同名单）</span>`
		} else {
			regLabel = esc(regLabel)
		}
		subs := "无"
		if len(n.SubscribedProfiles) > 0 {
			subs = strings.Join(n.SubscribedProfiles, ", ")
		}
		minMBpsText := "-"
		if n.MinMBps > 0 {
			minMBpsText = fmtMBps(n.MinMBps)
		}
		speedCfgText := ""
		if n.SpeedMode != "" || n.SpeedStreams > 0 {
			sm := strings.ToUpper(n.SpeedMode)
			if sm == "" {
				sm = "HTTP"
			}
			ss := n.SpeedStreams
			if ss <= 0 {
				ss = 1
			}
			speedCfgText = " · " + sm + "·" + strconv.Itoa(ss) + "流"
		}
		archText := n.Arch
		if archText == "" {
			archText = "未知架构"
		}
		if n.InitSystem != "" {
			archText += " · " + n.InitSystem
		}
		verBadges := ""
		if latestVer != "" && n.Version != "" && updatecheck.IsNewer(latestVer, n.Version) {
			verBadges += ` <span class="badge warn">可更新 ` + esc(latestVer) + `</span>`
		}
		if !n.OTAReady {
			verBadges += ` <span class="badge">未装更新器</span>`
		}
		otaProgress := ""
		if n.UpdateStage != "" {
			cls := "badge warn"
			switch n.UpdateStage {
			case "success":
				cls = "badge on"
			case "failed":
				cls = "badge off"
			}
			otaProgress = `<div class="small" style="margin-top:4px;"><span class="` + cls + `">OTA:` + esc(otaStageLabel(n.UpdateStage)) + optNote(n.UpdateTargetVersion, " ") + `</span> ` + esc(n.UpdateMessage) + `</div>`
		}
		updateBtn := ""
		if online[n.NodeID] && n.Enabled && n.OTAReady {
			updateBtn = `<form method="post" action="/hub/ota/push" class="inline-form" onsubmit="return confirm('确认向节点 ` + esc(n.DeviceName) + ` 下发更新（默认经管理端中转）？');"><input type="hidden" name="node_id" value="` + esc(n.NodeID) + `"><input type="hidden" name="source" value="hub_proxy"><input type="hidden" name="version" value="` + esc(latestVer) + `"><button class="sm" type="submit">更新</button></form>`
		}
		b.WriteString(`<tr>
      <td>` + statusBadge + `</td>
      <td><strong>` + esc(n.DeviceName) + `</strong>` + verBadges + `<div class="small"><code>` + esc(n.NodeID) + `</code>` + optNote(n.Version, " · ") + ` · ` + esc(archText) + ` · 门槛 ` + esc(minMBpsText) + esc(speedCfgText) + `</div>` + otaProgress + `</td>
      <td>` + regLabel + `</td>
      <td><span class="badge blue">` + esc(strings.ToUpper(n.ConnMode)) + `</span><div class="small">` + esc(orDash(n.RemoteIP)) + `</div></td>
      <td><div style="display:flex;flex-wrap:wrap;gap:4px;">` +
			toggleBtn(n.NodeID, "enabled", "启用", n.Enabled) +
			toggleBtn(n.NodeID, "allow_upload", "上报", n.AllowUpload) +
			toggleBtn(n.NodeID, "allow_download", "下发", n.AllowDownload) +
			toggleBtn(n.NodeID, "allow_ip_sources", "IP源", n.AllowIPSources) + `</div></td>
      <td><div class="small">IP源：` + esc(subs) + `</div><div class="small">贡献：黑 ` + esc(n.ContributedBlacklist) + ` / 观察 ` + esc(n.ContributedForceTest) + ` / 免 ` + esc(n.ContributedExempt) + `</div></td>
      <td class="small">` + esc(fmtTime(n.LastSeenAt)) + `</td>
      <td><div style="display:flex;gap:4px;flex-wrap:wrap;">` + updateBtn + `
        <form method="post" action="/hub/node/kick" class="inline-form"><input type="hidden" name="node_id" value="` + esc(n.NodeID) + `"><button class="ghost sm" type="submit">断开</button></form>
        <form method="post" action="/hub/node/delete" class="inline-form" onsubmit="return confirm('确认移除节点 ` + esc(n.DeviceName) + `？将立即踢下线并吊销凭证。');"><input type="hidden" name="node_id" value="` + esc(n.NodeID) + `"><button class="danger sm" type="submit">移除</button></form>
      </div></td>
    </tr>`)
	}
	b.WriteString(`</table></div></section>`)
}

func otaStageLabel(stage string) string {
	switch stage {
	case "downloading":
		return "下载中"
	case "verifying":
		return "校验中"
	case "applying":
		return "应用中"
	case "restarting":
		return "重启中"
	case "success":
		return "成功"
	case "failed":
		return "失败"
	default:
		return stage
	}
}

func toggleBtn(nodeID, field, label string, active bool) string {
	cls := "ghost sm"
	prefix := "关"
	if active {
		cls = "ok sm"
		prefix = "开"
	}
	return `<form method="post" action="/hub/node/toggle" class="inline-form"><input type="hidden" name="node_id" value="` + esc(nodeID) + `"><input type="hidden" name="field" value="` + esc(field) + `"><button class="` + cls + `" type="submit">` + esc(label) + `:` + prefix + `</button></form>`
}

func (s *Server) writeListsTab(b *strings.Builder, auth HubAuthConfig, groups []RegionViewGroup, search, openRegion string) {
	b.WriteString(`<section>
  <h2>分地区三表名单管理（黑名单 / 不免测观察 / 免测）</h2>
  <div style="display:flex;flex-wrap:wrap;gap:12px;justify-content:space-between;align-items:flex-end;">
    <form method="post" action="/hub/lists/settings" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
      <div>
        <label style="margin-top:0;">冲突优先级策略</label>
        <select name="conflict_policy" style="min-width:190px;">` +
		opt(hubproto.PolicyBlacklistFirst, "黑 > 不免测 > 免测（默认）", auth.ConflictPolicy) +
		opt(hubproto.PolicyLatestWins, "最新操作优先", auth.ConflictPolicy) +
		opt(hubproto.PolicyExemptFirst, "免测优先", auth.ConflictPolicy) + `
        </select>
      </div>
      <div>
        <label style="margin-top:0;">多节点拉黑门槛（台）</label>
        <input name="blacklist_quorum" type="number" min="1" max="10" value="` + esc(auth.BlacklistQuorum) + `" style="width:120px;">
      </div>
      <div>
        <label style="margin-top:0;">跨节点恢复冷却（分钟）</label>
        <input name="recover_cooldown_minutes" type="number" min="0" max="10080" value="` + esc(auth.RecoverCooldownMinutes) + `" style="width:140px;">
      </div>
      <button type="submit">保存并广播</button>
    </form>
    <form method="get" action="/" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
      <input type="hidden" name="tab" value="lists">
      <div><label style="margin-top:0;">搜索地区或 IP</label><input name="q" value="` + esc(search) + `" placeholder="例如: 广东 或 1.2.3.4" style="min-width:190px;"></div>
      <button class="sec" type="submit">搜索</button>
      <a class="btn ghost" href="/?tab=lists">重置</a>
      <button class="ghost" type="button" onclick="document.querySelectorAll('details.region-group').forEach(d=>d.open=true)">全部展开</button>
      <button class="ghost" type="button" onclick="document.querySelectorAll('details.region-group').forEach(d=>d.open=false)">全部折叠</button>
    </form>
  </div>
  <p class="hint">完整对齐原版 <code>cfnat-linux</code> 三表状态机：黑名单重测达标 → 移入「不免测（观察）」（不自动进免测）；免测冷却淘汰 → 移出回到普通 IP。管理端手动修改<strong>默认不锁死</strong>，仅点击「锁定」的条目拒绝节点覆盖；删除单条或清空后<strong>允许未来新测速重新收集</strong>。</p>`)

	if len(groups) == 0 {
		b.WriteString(`<p class="small" style="padding:16px 0;">暂无匹配或已聚合的地区名单。</p></section>`)
		return
	}
	searchActive := strings.TrimSpace(search) != ""
	for _, g := range groups {
		voteBadge := ""
		if len(g.PendingVotes) > 0 {
			voteBadge = ` <span class="badge warn">待确认拉黑 ` + esc(len(g.PendingVotes)) + `</span>`
		}
		openAttr := ""
		if searchActive || (openRegion != "" && g.Key == openRegion) {
			openAttr = " open"
		}
		b.WriteString(`<details class="group region-group"` + openAttr + `>
  <summary>
    <span><span class="group-caret"></span>` + esc(g.Region.DisplayLabel()) + ` <span class="small" style="font-weight:400;">(` + esc(g.Key) + ` · v` + esc(g.Version) + `)</span></span>
    <span><span class="badge off">黑名单 ` + esc(len(g.Blacklist)) + `</span> <span class="badge warn">不免测 ` + esc(len(g.ForceTest)) + `</span> <span class="badge on">免测 ` + esc(len(g.Exempt)) + `</span>` + voteBadge + `</span>
  </summary>`)
		if len(g.PendingVotes) > 0 {
			b.WriteString(`<div style="margin-top:10px;padding:8px 10px;background:#fffbeb;border:1px solid #fde68a;border-radius:8px;font-size:12px;"><strong>多节点拉黑门槛待确认（未生效、暂不广播）：</strong> `)
			for _, pv := range g.PendingVotes {
				b.WriteString(`<span class="badge warn" style="margin:2px;">` + esc(pv.IP) + ` (` + esc(pv.Voters) + `/` + esc(pv.Needed) + `)</span> `)
			}
			b.WriteString(`</div>`)
		}
		b.WriteString(`<div class="three-col">`)
		writeListColumn(b, g.Key, listTypeBlacklist, "黑名单", g.Blacklist)
		writeListColumn(b, g.Key, listTypeForceTest, "不免测（观察）", g.ForceTest)
		writeListColumn(b, g.Key, listTypeExempt, "免测名单", g.Exempt)
		b.WriteString(`</div></details>`)
	}
	b.WriteString(`</section>`)
}

func writeListColumn(b *strings.Builder, regionKey, listType, title string, items []*RegionIPEntry) {
	b.WriteString(`<div>
  <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:4px;">
    <strong>` + esc(title) + `（` + esc(len(items)) + `）</strong>
    <div style="display:flex;gap:4px;">
      <a class="btn ghost sm" href="/hub/lists/export?region_key=` + url.QueryEscape(regionKey) + `&list_type=` + esc(listType) + `">导出</a>
      <form method="post" action="/hub/lists/clear" class="inline-form" onsubmit="return confirm('确认清空该地区未锁定的` + esc(title) + `？清空后节点可立即重新收集。');"><input type="hidden" name="region_key" value="` + esc(regionKey) + `"><input type="hidden" name="list_type" value="` + esc(listType) + `"><button class="danger sm" type="submit">清空</button></form>
    </div>
  </div>
  <form method="post" action="/hub/lists/add" style="display:flex;gap:6px;margin-bottom:8px;">
    <input type="hidden" name="region_key" value="` + esc(regionKey) + `"><input type="hidden" name="list_type" value="` + esc(listType) + `">
    <input name="ips" placeholder="手动添加 IP/CIDR，逗号分隔">
    <button class="sm" type="submit">添加</button>
  </form>
  <div class="ip-list">`)
	if len(items) == 0 {
		b.WriteString(`<div class="ip-item"><span class="small">暂无记录</span></div>`)
	}
	for _, e := range items {
		b.WriteString(renderIPItem(regionKey, listType, e))
	}
	b.WriteString(`</div></div>`)
}

func renderIPItem(regionKey, curType string, e *RegionIPEntry) string {
	src := e.LastSource
	if src == "" {
		src = "-"
	} else if src == "manual" {
		src = "手动"
	} else if len(src) > 6 {
		src = src[:6]
	}
	lockBadge := ""
	lockLabel := "锁定"
	lockCls := "ghost sm"
	if e.Locked {
		lockBadge = `<span class="badge blue">已锁</span> `
		lockLabel = "解锁"
		lockCls = "sec sm"
	}
	reqBadge := ""
	if curType == listTypeBlacklist && e.RequiredMBps > 0 {
		reqBadge = ` <span class="badge warn">≥` + esc(fmtMBps(e.RequiredMBps)) + `</span>`
	}
	var moveBtns strings.Builder
	targets := []struct{ t, l string }{
		{listTypeBlacklist, "→黑"},
		{listTypeForceTest, "→观察"},
		{listTypeExempt, "→免"},
	}
	for _, tgt := range targets {
		if tgt.t == curType {
			continue
		}
		moveBtns.WriteString(`<form method="post" action="/hub/lists/move" class="inline-form"><input type="hidden" name="region_key" value="` + esc(regionKey) + `"><input type="hidden" name="ip" value="` + esc(e.IP) + `"><input type="hidden" name="to_type" value="` + esc(tgt.t) + `"><button class="ghost sm" type="submit">` + tgt.l + `</button></form>`)
	}
	return `<div class="ip-item" style="flex-direction:column;align-items:stretch;gap:4px;">
  <div style="display:flex;justify-content:space-between;align-items:center;gap:6px;flex-wrap:wrap;">
    <div>` + lockBadge + `<code>` + esc(e.IP) + `</code>` + reqBadge + ` <span class="small">` + esc(src) + ` · ` + esc(fmtTime(e.UpdatedAt)) + `</span></div>
  </div>
  <div style="display:flex;gap:4px;flex-wrap:wrap;">
    <form method="post" action="/hub/lists/lock" class="inline-form"><input type="hidden" name="region_key" value="` + esc(regionKey) + `"><input type="hidden" name="ip" value="` + esc(e.IP) + `"><button class="` + lockCls + `" type="submit">` + lockLabel + `</button></form>
    ` + moveBtns.String() + `
    <form method="post" action="/hub/lists/delete" class="inline-form"><input type="hidden" name="region_key" value="` + esc(regionKey) + `"><input type="hidden" name="ip" value="` + esc(e.IP) + `"><button class="danger sm" type="submit">删除</button></form>
  </div>
</div>`
}

func (s *Server) writeAuthTab(b *strings.Builder, cfg Config, auth HubAuthConfig) {
	b.WriteString(`<section>
  <h2>1. 固定口令（自定义长期配对口令）</h2>
  <p class="hint">三种口令均仅用于节点<strong>首次对接</strong>。对接成功后管理端会签发独立 <code>node_token</code> 用于后续自动重连，因此即使轮动/一次性口令过期也不会影响已有节点重连。</p>
  <form method="post" action="/hub/auth/fixed">
    <label class="checkline"><input type="checkbox" name="fixed_enabled" value="1"` + checked(auth.FixedEnabled) + `> 启用固定口令</label>
    <label>固定口令内容</label>
    <div style="display:flex;gap:8px;flex-wrap:wrap;">
      <input name="fixed_passcode" value="` + esc(auth.FixedPasscode) + `" placeholder="输入自定义强口令或点击随机生成" style="flex:1;min-width:220px;">
      <button class="sec" type="submit" name="action" value="generate">随机生成并启用</button>
      <button type="submit" name="action" value="save">保存</button>` +
		copyBtnIf(auth.FixedPasscode, "复制口令") + `
    </div>
  </form>
</section>`)

	totpBadge := `<span class="badge">未绑定</span>`
	if auth.TOTPVerified {
		if auth.TOTPEnabled {
			totpBadge = `<span class="badge on">已绑定并启用</span>`
		} else {
			totpBadge = `<span class="badge warn">已绑定（已暂停）</span>`
		}
	}
	b.WriteString(`<section>
  <h2>2. 轮动口令（Google Authenticator / TOTP） ` + totpBadge + `</h2>
  <p class="hint">节点端对接时输入手机 Google Authenticator 上当前的 6 位动态验证码即可完成首次配对。</p>
  <div class="actions">
    <form method="post" action="/hub/auth/totp/generate" class="inline-form"><button type="submit">` + orText(condStr(auth.TOTPVerified, "重新生成绑定二维码", "生成绑定二维码"), "生成绑定二维码") + `</button></form>`)
	if auth.TOTPVerified {
		b.WriteString(`<form method="post" action="/hub/auth/totp/toggle" class="inline-form"><button class="sec" type="submit">` + condStr(auth.TOTPEnabled, "暂停使用", "重新启用") + `</button></form>
    <form method="post" action="/hub/auth/totp/reset" class="inline-form" onsubmit="return confirm('确认解绑轮动口令？');"><button class="danger" type="submit">解绑重置</button></form>`)
	}
	b.WriteString(`</div>`)
	if auth.TOTPPendingSecret != "" {
		uri := BuildOTPAuthURI(cfg.PanelUsername, "cfnat-hub", auth.TOTPPendingSecret)
		svg, _ := RenderQRSVG(uri)
		b.WriteString(`<div class="qr-box">
      <div>` + svg + `</div>
      <div style="flex:1;min-width:240px;">
        <div class="small"><strong>密钥（手动添加）：</strong><code>` + esc(auth.TOTPPendingSecret) + `</code></div>
        <p class="hint">请使用 Google Authenticator / Microsoft Authenticator / 1Password 扫描左侧二维码，然后输入 App 显示的 6 位动态码以确认绑定：</p>
        <form method="post" action="/hub/auth/totp/confirm" style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
          <input name="totp_code" maxlength="6" placeholder="输入 6 位验证码" style="width:170px;" required>
          <button type="submit">确认绑定并启用</button>
        </form>
      </div>
    </div>`)
	}
	b.WriteString(`</section>`)

	b.WriteString(`<section>
  <h2>3. 一次性口令（点击生成 · 有时效性 · 用后即焚）</h2>
  <form method="post" action="/hub/auth/otp/create" style="display:flex;gap:8px;align-items:flex-end;flex-wrap:wrap;">
    <div><label style="margin-top:0;">有效期</label><select name="ttl_minutes" style="width:160px;">
      <option value="5">5 分钟</option><option value="10" selected>10 分钟</option><option value="30">30 分钟</option><option value="60">60 分钟</option>
    </select></div>
    <button type="submit">生成一次性口令</button>
  </form>
  <table>
    <tr><th>口令</th><th>状态</th><th>过期时间</th><th>使用信息</th><th>操作</th></tr>`)
	if len(auth.OneTimeCodes) == 0 {
		b.WriteString(`<tr><td colspan="5" class="small">暂无一次性口令记录。</td></tr>`)
	}
	now := time.Now()
	for _, c := range auth.OneTimeCodes {
		st := `<span class="badge on">有效</span>`
		if c.Used {
			st = `<span class="badge">已使用</span>`
		} else if now.After(c.ExpiresAt) {
			st = `<span class="badge off">已过期</span>`
		}
		usedInfo := "-"
		if c.Used && c.UsedAt != nil {
			usedInfo = c.UsedBy + " @ " + fmtTime(*c.UsedAt)
		}
		b.WriteString(`<tr>
      <td><code>` + esc(c.Code) + `</code> ` + copyBtnIf(c.Code, "复制") + `</td>
      <td>` + st + `</td>
      <td class="small">` + esc(fmtTime(c.ExpiresAt)) + `</td>
      <td class="small">` + esc(usedInfo) + `</td>
      <td><form method="post" action="/hub/auth/otp/revoke" class="inline-form"><input type="hidden" name="otp_id" value="` + esc(c.ID) + `"><button class="ghost sm" type="submit">作废</button></form></td>
    </tr>`)
	}
	b.WriteString(`</table></section>`)
}

func (s *Server) writeBackupTab(b *strings.Builder) {
	b.WriteString(`<section>
  <h2>备份与恢复</h2>
  <p class="hint">备份包含：Shodan 配置、历史结果、对接口令设置、已对接节点、分地区黑名单/免测名单。</p>
  <div class="actions"><form method="post" action="/backup/create"><button type="submit">立即创建备份</button></form></div>
  <form method="post" action="/backup/import_restore" enctype="multipart/form-data" onsubmit="return confirm('确认导入并恢复此备份？当前数据会先自动备份一次。');" style="margin-top:14px;">
    <label>上传并恢复备份（.tar.gz）</label>
    <input name="backup_file" type="file" accept=".tar.gz,application/gzip,application/x-gzip">
    <div class="actions"><button class="sec" type="submit">上传并恢复</button></div>
  </form>
  <table><tr><th>文件</th><th>时间</th><th>大小</th><th>下载</th><th>恢复</th></tr>`)
	backups := s.listBackups()
	if len(backups) == 0 {
		b.WriteString(`<tr><td colspan="5" class="small">尚未建立备份。</td></tr>`)
	}
	for i, fi := range backups {
		if i >= 15 {
			break
		}
		kb := fi.Size() / 1024
		if kb < 1 {
			kb = 1
		}
		enc := url.PathEscape(fi.Name())
		b.WriteString(`<tr>
      <td>` + esc(fi.Name()) + `</td>
      <td class="small">` + esc(fmtTime(fi.ModTime())) + `</td>
      <td class="small">` + esc(kb) + ` KB</td>
      <td><a class="btn ghost sm" href="/backup/download/` + enc + `" target="_blank">下载</a></td>
      <td><form method="post" action="/backup/restore" class="inline-form" onsubmit="return confirm('确认恢复此备份？当前数据会先自动备份一次。');"><input type="hidden" name="backup_name" value="` + esc(fi.Name()) + `"><button class="sec sm" type="submit">恢复</button></form></td>
    </tr>`)
	}
	b.WriteString(`</table></section>`)
}

func (s *Server) writeSettingsTab(b *strings.Builder, cfg Config) {
	otaState := s.ota.State()
	hasUpd, latest := s.ota.HasServerUpdate()
	lastCheck := "未检查"
	if otaState.LastCheckedAt != nil {
		lastCheck = fmtTime(*otaState.LastCheckedAt)
	}
	updBadge := `<span class="badge">未检查</span>`
	if hasUpd {
		updBadge = `<span class="badge warn">发现新版本 ` + esc(latest) + `</span>`
	} else if latest != "" {
		updBadge = `<span class="badge on">已是最新</span>`
	}
	b.WriteString(`<section>
  <h2>管理端版本与在线升级 ` + updBadge + `</h2>
  <div class="grid" style="margin-bottom:12px;">
    <div class="card"><div class="k">当前版本</div><div class="v">` + esc(s.version) + `</div><div class="s">架构：` + esc(runtime.GOARCH) + `</div></div>
    <div class="card"><div class="k">GitHub 最新版本</div><div class="v">` + esc(orDash(latest)) + `</div><div class="s">上次检查：` + esc(lastCheck) + `</div></div>
  </div>`)
	if otaState.LastError != "" {
		b.WriteString(`<p class="small" style="color:var(--danger);">上次检查失败：` + esc(otaState.LastError) + `</p>`)
	}
	b.WriteString(`<div class="actions">
    <form method="post" action="/panel/check_update" class="inline-form"><button class="sec" type="submit">检查管理端新版本</button></form>
  </div>
  <form method="post" action="/panel/self_update" style="max-width:520px;margin-top:12px;" onsubmit="return confirm('确认下载校验并一键升级管理端？服务将自动重启约 2-3 秒。');">
    <label>目标版本（留空默认最新 Release）</label>
    <input name="version" value="` + esc(latest) + `" placeholder="留空自动升级至最新版">
    <label class="checkline"><input type="checkbox" name="force" value="1"> 强制重装当前版本</label>
    <div class="actions"><button type="submit">一键升级管理端</button></div>
    <p class="hint">升级前会自动校验 SHA256 与 ELF 文件头，备份旧二进制至 <code>.bak</code>，验证 <code>--version</code> 可运行后再原子替换并自动重启服务。</p>
  </form>
</section>
<section>
  <h2>面板设置</h2>
  <form method="post" action="/panel_settings" style="max-width:480px;">
    <label>管理面板端口（同时用于节点端 API/WebSocket）</label>
    <input name="panel_port" type="number" min="1" max="65535" value="` + esc(cfg.PanelPort) + `">
    <div class="hint">修改端口后服务会自动重启，请使用新的端口打开管理面板，并更新直连节点配置。</div>
    <label>管理员用户名</label>
    <input name="panel_username" value="` + esc(cfg.PanelUsername) + `">
    <label>新密码</label>
    <input name="panel_password" type="password" value="" placeholder="留空表示不修改">
    <div class="actions"><button type="submit">保存面板设置</button></div>
  </form>
</section>`)
}

func checked(v bool) string {
	if v {
		return " checked"
	}
	return ""
}

func opt(val, label, cur string) string {
	sel := ""
	if val == cur {
		sel = " selected"
	}
	return `<option value="` + esc(val) + `"` + sel + `>` + esc(label) + `</option>`
}

func weekdayOpts(cur string) string {
	days := []string{"周一", "周二", "周三", "周四", "周五", "周六", "周日"}
	var sb strings.Builder
	for i, label := range days {
		sb.WriteString(opt(fmt.Sprint(i+1), label, cur))
	}
	return sb.String()
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

func orText(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func condStr(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

func optNote(v, prefix string) string {
	if v == "" {
		return ""
	}
	return prefix + esc(v)
}

func copyBtnIf(val, label string) string {
	if strings.TrimSpace(val) == "" {
		return ""
	}
	return `<button type="button" class="ghost sm" data-copy="` + esc(val) + `">` + esc(label) + `</button>`
}
