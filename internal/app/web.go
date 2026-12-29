package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hostnet"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/shodan"
)

type webServer struct {
	app    *App
	shodan *shodan.Manager
	tmpl   *template.Template
}

func (a *App) serveWeb(ctx context.Context, ready chan<- error) error {
	ws := &webServer{app: a, shodan: shodan.New(a.cfg.Shodan)}
	ws.shodan.SetOnChange(a.broadcastState)
	if a.cfg.Shodan.Enabled {
		go ws.shodan.AutoFetchLoop(ctx)
	}
	ws.tmpl = template.Must(template.New("panel").Funcs(template.FuncMap{
		"join": strings.Join,
	}).Parse(panelHTML))
	mux := http.NewServeMux()
	mux.HandleFunc("/", ws.handleIndex)
	mux.HandleFunc("/login", ws.handleLogin)
	mux.HandleFunc("/logout", ws.handleLogout)
	mux.HandleFunc("/api/status", ws.requireAuth(ws.handleAPIStatus))
	mux.HandleFunc("/events", ws.requireAuth(ws.handleEvents))
	mux.HandleFunc("/logs/events", ws.requireAuth(ws.handleLogEvents))
	mux.HandleFunc("/cfnat/scan", ws.requireAuth(ws.handleCFNatScan))
	mux.HandleFunc("/cfnat/scan-pause", ws.requireAuth(ws.handleCFNatScanPause))
	mux.HandleFunc("/cfnat/restart-process", ws.requireAuth(ws.handleCFNatRestartProcess))
	mux.HandleFunc("/cfnat/toggle", ws.requireAuth(ws.handleCFNatToggle))
	mux.HandleFunc("/cfnat/config", ws.requireAuth(ws.handleCFNatConfig))
	mux.HandleFunc("/cfnat/config-file", ws.requireAuth(ws.handleCFNatConfigFile))
	mux.HandleFunc("/cfnat/clear-lists", ws.requireAuth(ws.handleCFNatClearLists))
	mux.HandleFunc("/api/regions", ws.requireAuth(ws.handleAPIRegions))
	mux.HandleFunc("/cfnat/hub/config", ws.requireAuth(ws.handleHubConfig))
	mux.HandleFunc("/cfnat/hub/ip-sources", ws.requireAuth(ws.handleHubIPSources))
	mux.HandleFunc("/cfnat/hub/sync", ws.requireAuth(ws.handleHubSync))
	mux.HandleFunc("/cfnat/hub/ota-dismiss", ws.requireAuth(ws.handleHubOTADismiss))
	mux.HandleFunc("/cfnat/hub/disconnect", ws.requireAuth(ws.handleHubDisconnect))
	mux.HandleFunc("/shodan/save", ws.requireAuth(ws.handleShodanSave))
	mux.HandleFunc("/shodan/fetch", ws.requireAuth(ws.handleShodanFetch))
	mux.HandleFunc("/shodan/schedule", ws.requireAuth(ws.handleShodanSchedule))
	mux.HandleFunc("/shodan/download/", ws.requireAuth(ws.handleShodanDownload))
	mux.HandleFunc("/shodan/toggle-download", ws.requireAuth(ws.handleShodanToggleDownload))
	mux.HandleFunc("/shodan/switch", ws.requireAuth(ws.handleShodanSwitch))
	mux.HandleFunc("/shodan/new", ws.requireAuth(ws.handleShodanNew))
	mux.HandleFunc("/shodan/delete", ws.requireAuth(ws.handleShodanDelete))
	ws.registerChannelRoutes(mux)
	ws.registerHostNetRoutes(mux)

	lc := net.ListenConfig{}
	listener, err := lc.Listen(ctx, "tcp", a.cfg.Web.Listen)
	if err != nil {
		if ready != nil {
			ready <- err
		}
		return err
	}
	server := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = server.Shutdown(shutdownCtx)
	}()
	a.logger.Info("Web 管理面板已启动", "listen", a.cfg.Web.Listen, "shodan_enabled", a.cfg.Shodan.Enabled)
	if ready != nil {
		ready <- nil
	}
	err = server.Serve(listener)
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

func (w *webServer) handleIndex(rw http.ResponseWriter, r *http.Request) {
	if !w.authed(r) {
		w.renderLogin(rw, "")
		return
	}
	w.render(rw, w.consumeFlash(rw, r))
}

func (w *webServer) handleLogin(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.renderLogin(rw, "")
		return
	}
	_ = r.ParseForm()
	username := r.Form.Get("username")
	password := r.Form.Get("password")
	if !w.passwordOK(username, password) {
		w.renderLogin(rw, "用户名或密码错误。")
		return
	}
	http.SetCookie(rw, &http.Cookie{Name: "cfnat_web_session", Value: w.sessionValue(), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 86400})
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *webServer) handleLogout(rw http.ResponseWriter, r *http.Request) {
	http.SetCookie(rw, &http.Cookie{Name: "cfnat_web_session", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *webServer) consumeFlash(rw http.ResponseWriter, r *http.Request) string {
	cookie, err := r.Cookie("cfnat_flash")
	if err != nil {
		return ""
	}
	http.SetCookie(rw, &http.Cookie{Name: "cfnat_flash", Value: "", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode})
	msg, err := url.QueryUnescape(cookie.Value)
	if err != nil {
		return cookie.Value
	}
	return msg
}

func (w *webServer) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		if !w.authed(r) {
			w.renderLogin(rw, "请先登录。")
			return
		}
		next(rw, r)
	}
}

func (w *webServer) authed(r *http.Request) bool {
	cookie, err := r.Cookie("cfnat_web_session")
	return err == nil && cookie.Value == w.sessionValue()
}

func (w *webServer) sessionValue() string {
	w.app.mu.Lock()
	user := w.app.cfg.Web.Username
	hash := w.app.cfg.Web.PasswordSHA256
	w.app.mu.Unlock()
	sum := sha256.Sum256([]byte("cfnat-web:" + user + ":" + hash))
	return hex.EncodeToString(sum[:])
}

func (w *webServer) passwordOK(username, password string) bool {
	w.app.mu.Lock()
	user := w.app.cfg.Web.Username
	hash := w.app.cfg.Web.PasswordSHA256
	w.app.mu.Unlock()
	if username != user {
		return false
	}
	sum := sha256.Sum256([]byte(password))
	return hex.EncodeToString(sum[:]) == strings.ToLower(hash)
}

func (w *webServer) handleCFNatScan(rw http.ResponseWriter, r *http.Request) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		if err := w.app.rescan(ctx, "web"); err != nil {
			if !errors.Is(err, errScanInProgress) && !errors.Is(err, errScanPaused) {
				w.app.logger.Error("Web 触发扫描失败", "error", err)
			}
		}
	}()
	w.redirect(rw, "已触发 cfnat 重新扫描。")
}

func (w *webServer) handleCFNatScanPause(rw http.ResponseWriter, r *http.Request) {
	paused := w.app.ToggleScanPause()
	w.app.broadcastState()
	if paused {
		w.redirect(rw, "扫描已暂停；TCP 转发和健康检查继续运行。")
		return
	}
	w.redirect(rw, "扫描已恢复。")
}

func (w *webServer) handleCFNatRestartProcess(rw http.ResponseWriter, r *http.Request) {
	requestPath := "/var/lib/cfnat/restart-request"
	data := []byte(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
	if err := os.WriteFile(requestPath, data, 0640); err != nil {
		w.app.logger.Error("Web 触发重启进程失败", "error", err, "request", requestPath)
		w.render(rw, "触发重启进程失败："+err.Error())
		return
	}
	w.redirect(rw, "已提交重启进程请求，服务管理器将重启 cfnat 并重新优选。")
}

func (w *webServer) handleCFNatToggle(rw http.ResponseWriter, r *http.Request) {
	enabled := w.app.proxy.Toggle()
	w.app.broadcastState()
	if enabled {
		w.redirect(rw, "TCP 转发已恢复。")
		return
	}
	w.redirect(rw, "TCP 转发已暂停，Web 面板保持运行。")
}

func (w *webServer) handleAPIStatus(rw http.ResponseWriter, r *http.Request) {
	payload := w.statusPayload()
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(rw).Encode(payload)
}

func (w *webServer) handleEvents(rw http.ResponseWriter, r *http.Request) {
	flusher, ok := rw.(http.Flusher)
	if !ok {
		http.Error(rw, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Header().Set("Connection", "keep-alive")
	send := func() bool {
		data, err := json.Marshal(w.statusPayload())
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(rw, "event: status\ndata: %s\n\n", data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}
	if !send() {
		return
	}
	seq := w.app.stateSequence()
	for r.Context().Err() == nil {
		seq = w.app.waitStateChange(r.Context(), seq)
		if r.Context().Err() != nil {
			return
		}
		if !send() {
			return
		}
	}
}

func (w *webServer) handleLogEvents(rw http.ResponseWriter, r *http.Request) {
	flusher, ok := rw.(http.Flusher)
	if !ok {
		http.Error(rw, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-cache")
	rw.Header().Set("Connection", "keep-alive")

	ch := hubproto.NormalizeLogChannel(r.URL.Query().Get("channel"))
	sendEvent := func(event string, payload any) bool {
		data, err := json.Marshal(payload)
		if err != nil {
			return false
		}
		if _, err := fmt.Fprintf(rw, "event: %s\ndata: %s\n\n", event, data); err != nil {
			return false
		}
		flusher.Flush()
		return true
	}

	hub := w.app.rootApp().logHub
	if hub == nil {
		_ = sendEvent("reset", map[string]any{"channel": ch, "lines": []string{"当前实例未启用内存分通道日志缓冲"}})
		return
	}
	snap, updates, unsub := hub.Subscribe(ch)
	defer unsub()
	if !sendEvent("reset", map[string]any{"channel": ch, "lines": snap}) {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case line, ok := <-updates:
			if !ok {
				return
			}
			if !sendEvent("log", map[string]string{"channel": ch, "line": line}) {
				return
			}
		}
	}
}

func isCFNatOpenWrtLogLine(line string) bool {
	return strings.Contains(line, "run-openwrt.sh") || strings.Contains(line, "cfnat-linux")
}

func (w *webServer) handleCFNatConfig(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	ipSources := []string{}
	for _, source := range r.Form["ip_sources"] {
		source = strings.TrimSpace(source)
		if source != "" {
			ipSources = append(ipSources, source)
		}
	}
	ipBlacklist := []string{}
	for _, item := range r.Form["ip_blacklist"] {
		item = strings.TrimSpace(item)
		if item != "" {
			ipBlacklist = append(ipBlacklist, item)
		}
	}
	postPoolExemptList := []string{}
	for _, item := range r.Form["post_pool_speed_test_exempt_list"] {
		item = strings.TrimSpace(item)
		if item != "" {
			postPoolExemptList = append(postPoolExemptList, item)
		}
	}
	postPoolForceTestList := []string{}
	for _, item := range r.Form["post_pool_speed_test_force_test_list"] {
		item = strings.TrimSpace(item)
		if item != "" {
			postPoolForceTestList = append(postPoolForceTestList, item)
		}
	}
	previousCfg := w.app.cfg
	if cfg, err := config.Load(w.app.configPath); err == nil {
		previousCfg = cfg
	}
	addedExempt := addedListEntries(postPoolExemptList, previousCfg.PostPoolSpeedTest.ExemptList)
	if len(addedExempt) > 0 {
		ipBlacklist = removeListEntries(ipBlacklist, addedExempt)
		postPoolForceTestList = removeListEntries(postPoolForceTestList, addedExempt)
	}
	addedForce := addedListEntries(postPoolForceTestList, previousCfg.PostPoolSpeedTest.ForceTestList)
	if len(addedForce) > 0 {
		ipBlacklist = removeListEntries(ipBlacklist, addedForce)
		postPoolExemptList = removeListEntries(postPoolExemptList, addedForce)
	}
	addedBlacklist := addedListEntries(ipBlacklist, previousCfg.IPBlacklist)
	if len(addedBlacklist) > 0 {
		postPoolForceTestList = removeListEntries(postPoolForceTestList, addedBlacklist)
		postPoolExemptList = removeListEntries(postPoolExemptList, addedBlacklist)
	}
	updates := []config.KeyValue{
		{Key: "ip_sources", Value: strings.Join(ipSources, "\n")},
		{Key: "ip_blacklist", Value: strings.Join(ipBlacklist, "\n")},
		{Key: "max_candidates", Value: r.Form.Get("max_candidates")},
		{Key: "max_latency", Value: r.Form.Get("max_latency") + "ms"},
		{Key: "health_latency_multiplier", Value: r.Form.Get("health_latency_multiplier")},
		{Key: "availability_check_enabled", Value: boolText(r.Form.Get("availability_check_enabled") == "on")},
		{Key: "check_url", Value: r.Form.Get("check_url")},
		{Key: "expected_status", Value: r.Form.Get("expected_status")},
		{Key: "probe_mode", Value: r.Form.Get("probe_mode")},
		{Key: "scan_probe_mode", Value: r.Form.Get("scan_probe_mode")},
		{Key: "scan_probe_concurrency", Value: r.Form.Get("scan_probe_concurrency")},
		{Key: "health_probe_mode", Value: r.Form.Get("health_probe_mode")},
		{Key: "health_concurrency_enabled", Value: boolText(r.Form.Get("health_concurrency_enabled") == "on")},
		{Key: "health_concurrency", Value: r.Form.Get("health_concurrency")},
		{Key: "recovery_probe_mode", Value: r.Form.Get("recovery_probe_mode")},
		{Key: "recovery_concurrency_enabled", Value: boolText(r.Form.Get("recovery_concurrency_enabled") == "on")},
		{Key: "recovery_concurrency", Value: r.Form.Get("recovery_concurrency")},
		{Key: "min_healthy_count", Value: r.Form.Get("min_healthy_count")},
		{Key: "latency_monitor_interval", Value: r.Form.Get("latency_monitor_interval") + "s"},
		{Key: "speed_test_enabled", Value: boolText(r.Form.Get("speed_test_enabled") == "on")},
		{Key: "speed_test_mode", Value: r.Form.Get("speed_test_mode")},
		{Key: "speed_test_url", Value: r.Form.Get("speed_test_url")},
		{Key: "speed_test_token", Value: r.Form.Get("speed_test_token")},
		{Key: "speed_test_streams", Value: r.Form.Get("speed_test_streams")},
		{Key: "speed_test_warmup", Value: r.Form.Get("speed_test_warmup") + "s"},
		{Key: "speed_test_early_stop", Value: boolText(r.Form.Get("speed_test_early_stop") == "on")},
		{Key: "speed_test_min_mbps", Value: r.Form.Get("speed_test_min_mbps")},
		{Key: "speed_test_timeout", Value: r.Form.Get("speed_test_timeout") + "s"},
		{Key: "speed_test_max_candidates", Value: r.Form.Get("speed_test_max_candidates")},
		{Key: "speed_test_concurrency", Value: r.Form.Get("speed_test_concurrency")},
		{Key: "post_pool_speed_test_enabled", Value: boolText(r.Form.Get("post_pool_speed_test_enabled") == "on")},
		{Key: "post_pool_speed_test_min_mbps", Value: r.Form.Get("post_pool_speed_test_min_mbps")},
		{Key: "post_pool_speed_test_timeout", Value: r.Form.Get("post_pool_speed_test_timeout") + "s"},
		{Key: "post_pool_speed_test_auto_blacklist", Value: boolText(r.Form.Get("post_pool_speed_test_auto_blacklist") == "on")},
		{Key: "post_pool_speed_test_blacklist_fail_threshold", Value: r.Form.Get("post_pool_speed_test_blacklist_fail_threshold")},
		{Key: "post_pool_speed_test_blacklist_fail_window", Value: r.Form.Get("post_pool_speed_test_blacklist_fail_window") + "h"},
		{Key: "post_pool_speed_test_exempt_enabled", Value: boolText(r.Form.Get("post_pool_speed_test_exempt_enabled") == "on")},
		{Key: "post_pool_speed_test_exempt_list", Value: strings.Join(postPoolExemptList, "\n")},
		{Key: "post_pool_speed_test_force_test_list", Value: strings.Join(postPoolForceTestList, "\n")},
		{Key: "post_pool_speed_test_exempt_direct_pool_enabled", Value: boolText(r.Form.Get("post_pool_speed_test_exempt_direct_pool_enabled") == "on")},
		{Key: "post_pool_speed_test_exempt_latency_filter_enabled", Value: boolText(r.Form.Get("post_pool_speed_test_exempt_latency_filter_enabled") == "on")},
		{Key: "post_pool_speed_test_exempt_max_latency", Value: r.Form.Get("post_pool_speed_test_exempt_max_latency") + "ms"},
		{Key: "post_pool_speed_test_exempt_probe_mode", Value: r.Form.Get("post_pool_speed_test_exempt_probe_mode")},
		{Key: "post_pool_speed_test_exempt_latency_concurrency", Value: r.Form.Get("post_pool_speed_test_exempt_latency_concurrency")},
		{Key: "post_pool_speed_test_exempt_recovery_evict_enabled", Value: boolText(r.Form.Get("post_pool_speed_test_exempt_recovery_evict_enabled") == "on")},
		{Key: "post_pool_speed_test_exempt_recovery_window", Value: r.Form.Get("post_pool_speed_test_exempt_recovery_window") + "h"},
		{Key: "post_pool_speed_test_exempt_recovery_max_ratio", Value: r.Form.Get("post_pool_speed_test_exempt_recovery_max_ratio")},
		{Key: "post_pool_speed_test_exempt_recovery_min_samples", Value: r.Form.Get("post_pool_speed_test_exempt_recovery_min_samples")},
		{Key: "blacklist_speed_test_enabled", Value: boolText(r.Form.Get("blacklist_speed_test_enabled") == "on")},
		{Key: "blacklist_speed_test_interval", Value: r.Form.Get("blacklist_speed_test_interval") + "h"},
		{Key: "blacklist_speed_test_timeout", Value: r.Form.Get("blacklist_speed_test_timeout") + "s"},
		{Key: "blacklist_speed_test_concurrency", Value: r.Form.Get("blacklist_speed_test_concurrency")},
		{Key: "proxy_hedge_enabled", Value: boolText(r.Form.Get("proxy_hedge_enabled") == "on")},
		{Key: "proxy_hedge_delay_ms", Value: r.Form.Get("proxy_hedge_delay_ms")},
		{Key: "proxy_hedge_width", Value: r.Form.Get("proxy_hedge_width")},
		{Key: "proxy_jitter_penalty_weight", Value: r.Form.Get("proxy_jitter_penalty_weight")},
		{Key: "dns_enabled", Value: boolText(r.Form.Get("dns_enabled") == "on")},
		{Key: "record_name", Value: r.Form.Get("record_name")},
		{Key: "zone_id", Value: r.Form.Get("zone_id")},
		{Key: "web_enabled", Value: boolText(r.Form.Get("web_enabled") == "on")},
		{Key: "web_listen", Value: r.Form.Get("web_listen")},
		{Key: "web_username", Value: r.Form.Get("web_username")},
		{Key: "shodan_enabled", Value: boolText(r.Form.Get("shodan_enabled") == "on")},
	}
	if password := r.Form.Get("web_password"); password != "" {
		sum := sha256.Sum256([]byte(password))
		updates = append(updates, config.KeyValue{Key: "web_password_sha256", Value: hex.EncodeToString(sum[:])})
	}
	w.app.mu.Lock()
	oldBL := append([]string(nil), w.app.cfg.IPBlacklist...)
	oldFT := append([]string(nil), w.app.cfg.PostPoolSpeedTest.ForceTestList...)
	oldEX := append([]string(nil), w.app.cfg.PostPoolSpeedTest.ExemptList...)
	w.app.mu.Unlock()
	filtered := make([]config.KeyValue, 0, len(updates))
	for _, kv := range updates {
		if kv.Key != "speed_test_token" && kv.Key != "ip_sources" && kv.Key != "ip_blacklist" && kv.Key != "post_pool_speed_test_exempt_list" && kv.Key != "post_pool_speed_test_force_test_list" && (strings.TrimSpace(kv.Value) == "" || kv.Value == "ms" || kv.Value == "s" || kv.Value == "m" || kv.Value == "h") {
			continue
		}
		filtered = append(filtered, kv)
	}
	if err := config.ApplyUpdates(w.app.configPath, filtered); err != nil {
		w.render(rw, fmt.Sprintf("配置保存失败（已保持原配置未写入）：%v", err))
		return
	}
	if cfg, err := config.Load(w.app.configPath); err == nil {
		root := w.app.rootApp()
		root.configFileMu.Lock()
		root.mu.Lock()
		root.cfg = cfg
		root.replaceScannerLocked(cfg)
		root.replaceDNSLocked(cfg)
		if root.proxy != nil {
			root.proxy.UpdateOptions(proxyOptionsFromConfig(cfg))
		}
		root.mu.Unlock()
		root.configFileMu.Unlock()
		for _, ch := range hubproto.SecondaryProviders {
			child := root.channel(ch)
			if child != nil && child != root {
				view := cfg.ChannelView(ch)
				child.mu.Lock()
				child.cfg = view
				child.replaceScannerLocked(view)
				child.replaceDNSLocked(view)
				if child.proxy != nil {
					child.proxy.UpdateOptions(proxyOptionsFromConfig(view))
				}
				child.mu.Unlock()
			}
		}
		if w.app.hubClient != nil {
			w.app.hubClient.NotifyProfileUpdate()
			addBL, remBL := diffStringSlices(oldBL, cfg.IPBlacklist)
			addFT, remFT := diffStringSlices(oldFT, cfg.PostPoolSpeedTest.ForceTestList)
			addEX, remEX := diffStringSlices(oldEX, cfg.PostPoolSpeedTest.ExemptList)
			w.app.hubClient.ReportPayload(hubproto.ListsReportPayload{
				AddBlacklist:    addBL,
				RemoveBlacklist: remBL,
				AddForceTest:    addFT,
				RemoveForceTest: remFT,
				AddExempt:       addEX,
				RemoveExempt:    remEX,
				Manual:          true,
			})
		}
	}
	w.app.refreshPinnedPool(r.Context(), "web_config")
	removed, dnsNeedsSync := w.app.applyBlacklistNow()
	if dnsNeedsSync {
		w.app.syncDNS(r.Context())
	}
	w.app.broadcastState()
	if removed > 0 {
		w.redirect(rw, fmt.Sprintf("配置已保存，已实时从转发池剔除黑名单 IP %d 个。监听地址、Web 开关、Shodan 开关等项目需要重启 cfnat 服务后完全生效。", removed))
		return
	}
	w.redirect(rw, "配置已保存。监听地址、Web 开关、Shodan 开关等项目需要重启 cfnat 服务后完全生效。")
}

func (w *webServer) handleCFNatClearLists(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	if err := w.app.clearManagedIPLists(r.Context()); err != nil {
		w.redirect(rw, "清空名单失败："+err.Error())
		return
	}
	if w.app.hubClient != nil {
		w.app.hubClient.ClearSyncBaseline()
	}
	w.app.broadcastState()
	w.redirect(rw, "已清空本机三个名单；如已对接管理端，下次同步将拉回地区共享名单，如需清空全区请到管理端操作。")
}

func (w *webServer) handleCFNatConfigFile(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	content := strings.TrimSpace(r.FormValue("config_json"))
	if content == "" {
		w.render(rw, "配置文件保存失败：内容为空。")
		return
	}
	var js any
	if err := json.Unmarshal([]byte(content), &js); err != nil {
		w.render(rw, "配置文件保存失败：JSON 格式错误："+err.Error())
		return
	}
	dir := filepath.Dir(w.app.cfg.StateFile)
	if strings.TrimSpace(dir) == "" || dir == "." {
		dir = "/var/lib/cfnat"
	}
	if err := os.MkdirAll(dir, 0750); err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	tmp, err := os.CreateTemp(dir, ".config-web-*.json")
	if err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(append([]byte(content), '\n')); err != nil {
		_ = tmp.Close()
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	if err := tmp.Chmod(0640); err != nil {
		_ = tmp.Close()
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	if out, err := exec.Command("/usr/local/bin/cfnat", "-config", tmpPath, "check-config").CombinedOutput(); err != nil {
		w.render(rw, fmt.Sprintf("配置文件验证失败：%s\n%s", err, string(out)))
		return
	}
	normalizedCfg, err := config.Load(tmpPath)
	if err != nil {
		w.render(rw, "配置文件验证失败："+err.Error())
		return
	}
	normalizedContent, err := json.MarshalIndent(normalizedCfg, "", "  ")
	if err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	content = string(append(normalizedContent, '\n'))
	old, _ := os.ReadFile(w.app.configPath)
	w.app.mu.Lock()
	oldBL := append([]string(nil), w.app.cfg.IPBlacklist...)
	oldFT := append([]string(nil), w.app.cfg.PostPoolSpeedTest.ForceTestList...)
	oldEX := append([]string(nil), w.app.cfg.PostPoolSpeedTest.ExemptList...)
	w.app.mu.Unlock()
	info, err := os.Stat(w.app.configPath)
	if err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	if err := os.WriteFile(w.app.configPath, append([]byte(content), '\n'), info.Mode().Perm()); err != nil {
		w.render(rw, "配置文件保存失败："+err.Error())
		return
	}
	if out, err := exec.Command("/usr/local/bin/cfnatctl", "check").CombinedOutput(); err != nil {
		_ = os.WriteFile(w.app.configPath, old, info.Mode().Perm())
		w.render(rw, fmt.Sprintf("cfnatctl check 验证失败，已恢复旧配置：%s\n%s", err, string(out)))
		return
	}
	if cfg, err := config.Load(w.app.configPath); err == nil {
		root := w.app.rootApp()
		root.configFileMu.Lock()
		root.mu.Lock()
		root.cfg = cfg
		root.replaceScannerLocked(cfg)
		root.replaceDNSLocked(cfg)
		if root.proxy != nil {
			root.proxy.UpdateOptions(proxyOptionsFromConfig(cfg))
		}
		root.mu.Unlock()
		root.configFileMu.Unlock()
		for _, ch := range hubproto.SecondaryProviders {
			child := root.channel(ch)
			if child != nil && child != root {
				view := cfg.ChannelView(ch)
				child.mu.Lock()
				child.cfg = view
				child.replaceScannerLocked(view)
				child.replaceDNSLocked(view)
				if child.proxy != nil {
					child.proxy.UpdateOptions(proxyOptionsFromConfig(view))
				}
				child.mu.Unlock()
			}
		}
		if w.app.hubClient != nil {
			w.app.hubClient.NotifyProfileUpdate()
			addBL, remBL := diffStringSlices(oldBL, cfg.IPBlacklist)
			addFT, remFT := diffStringSlices(oldFT, cfg.PostPoolSpeedTest.ForceTestList)
			addEX, remEX := diffStringSlices(oldEX, cfg.PostPoolSpeedTest.ExemptList)
			w.app.hubClient.ReportPayload(hubproto.ListsReportPayload{
				AddBlacklist:    addBL,
				RemoveBlacklist: remBL,
				AddForceTest:    addFT,
				RemoveForceTest: remFT,
				AddExempt:       addEX,
				RemoveExempt:    remEX,
				Manual:          true,
			})
		}
	}
	w.app.refreshPinnedPool(r.Context(), "web_config_file")
	if _, dnsNeedsSync := w.app.applyBlacklistNow(); dnsNeedsSync {
		w.app.syncDNS(r.Context())
	}
	w.app.broadcastState()
	w.redirect(rw, "配置文件已保存，并通过 cfnatctl check 验证；需要重启服务后完全生效。")
}

func (w *webServer) handleShodanSave(rw http.ResponseWriter, r *http.Request) {
	if !w.app.cfg.Shodan.Enabled {
		w.redirect(rw, "Shodan IP Panel 未启用。")
		return
	}
	_ = r.ParseForm()
	fetchCount, _ := strconv.Atoi(r.Form.Get("fetch_count"))
	err := w.shodan.UpdateActive(shodan.Profile{
		APIKey: r.Form.Get("api_key"), Ports: r.Form.Get("ports"), Countries: r.Form.Get("countries"),
		ASNs: r.Form.Get("asns"), Keywords: r.Form.Get("keywords"), ExtraFilters: r.Form.Get("extra_filters"),
		RawQuery: r.Form.Get("raw_query"), FetchCount: fetchCount,
	})
	if err != nil {
		w.render(rw, "Shodan 配置保存失败："+err.Error())
		return
	}
	w.app.broadcastState()
	w.redirect(rw, "Shodan 当前配置已保存。")
}

func (w *webServer) handleShodanFetch(rw http.ResponseWriter, r *http.Request) {
	if w.app.cfg.Shodan.Enabled {
		w.shodan.FetchAsync(context.Background())
		w.redirect(rw, "已开始获取 Shodan IP，状态会在页面中实时更新。")
		return
	}
	w.redirect(rw, "Shodan IP Panel 未启用。")
}

func (w *webServer) handleShodanSchedule(rw http.ResponseWriter, r *http.Request) {
	if !w.app.cfg.Shodan.Enabled {
		w.redirect(rw, "Shodan IP Panel 未启用。")
		return
	}
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	enabled := r.Form.Get("auto_fetch_enabled") == "on"
	mode := r.Form.Get("auto_fetch_mode")
	interval := r.Form.Get("auto_fetch_interval")
	clock := r.Form.Get("auto_fetch_time")
	weekday, _ := strconv.Atoi(r.Form.Get("auto_fetch_weekday"))
	monthDay, _ := strconv.Atoi(r.Form.Get("auto_fetch_month_day"))
	if err := w.shodan.UpdateActiveSchedule(enabled, mode, interval, clock, weekday, monthDay); err != nil {
		w.render(rw, "Shodan 定时获取配置保存失败："+err.Error())
		return
	}
	w.redirect(rw, "Shodan 定时获取配置已保存。")
}

func (w *webServer) handleShodanToggleDownload(rw http.ResponseWriter, r *http.Request) {
	if err := w.shodan.ToggleDownload(); err != nil {
		w.render(rw, "下载开关切换失败："+err.Error())
		return
	}
	w.app.broadcastState()
	w.redirect(rw, "Shodan 下载链接状态已切换。")
}

func (w *webServer) handleShodanSwitch(rw http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if err := w.shodan.SwitchProfile(r.Form.Get("profile_name")); err != nil {
		w.render(rw, "切换失败："+err.Error())
		return
	}
	w.app.broadcastState()
	w.redirect(rw, "已切换 Shodan 配置。")
}

func (w *webServer) handleShodanNew(rw http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if err := w.shodan.NewProfile(r.Form.Get("profile_name")); err != nil {
		w.render(rw, "新增配置失败："+err.Error())
		return
	}
	fetchCount, _ := strconv.Atoi(r.Form.Get("fetch_count"))
	if strings.TrimSpace(r.Form.Get("api_key")+r.Form.Get("ports")+r.Form.Get("countries")+r.Form.Get("asns")+r.Form.Get("keywords")+r.Form.Get("extra_filters")+r.Form.Get("raw_query")) != "" || fetchCount > 0 {
		_ = w.shodan.UpdateActive(shodan.Profile{
			APIKey: r.Form.Get("api_key"), Ports: r.Form.Get("ports"), Countries: r.Form.Get("countries"),
			ASNs: r.Form.Get("asns"), Keywords: r.Form.Get("keywords"), ExtraFilters: r.Form.Get("extra_filters"),
			RawQuery: r.Form.Get("raw_query"), FetchCount: fetchCount,
		})
	}
	w.app.broadcastState()
	w.redirect(rw, "已新增 Shodan 配置。")
}

func (w *webServer) handleShodanDelete(rw http.ResponseWriter, r *http.Request) {
	if err := w.shodan.DeleteActive(); err != nil {
		w.render(rw, "删除配置失败："+err.Error())
		return
	}
	w.app.broadcastState()
	w.redirect(rw, "已删除 Shodan 当前配置。")
}

func (w *webServer) handleShodanDownload(rw http.ResponseWriter, r *http.Request) {
	name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/shodan/download/"), ".txt")
	cfg, err := w.shodan.Config()
	if err != nil {
		http.NotFound(rw, r)
		return
	}
	for profileName, profile := range cfg.Profiles {
		if shodan.Slug(profileName) == name && profile.DownloadEnabled {
			path := w.shodan.ProfilePath(profileName)
			data, err := os.ReadFile(path)
			if err != nil {
				data, err = os.ReadFile(w.shodan.LegacyProfilePath(profileName))
				if err != nil {
					http.NotFound(rw, r)
					return
				}
			}
			rw.Header().Set("Content-Type", "text/plain; charset=utf-8")
			rw.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="shodan_ips_%s.txt"`, name))
			_, _ = rw.Write(data)
			return
		}
	}
	http.NotFound(rw, r)
}

func (w *webServer) renderLogin(rw http.ResponseWriter, msg string) {
	_, _ = rw.Write([]byte(`<!doctype html><html lang="zh-Hans"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>cfnat-hub 节点登录</title><style>` + css + `</style></head><body><main class="login"><h1>cfnat-hub 节点控制台</h1><p>` + template.HTMLEscapeString(msg) + `</p><form method="post" action="/login"><label>Web 用户名</label><input name="username" autocomplete="username" autofocus><label>Web 密码</label><input name="password" type="password" autocomplete="current-password"><button>登录</button></form></main></body></html>`))
}

func (w *webServer) render(rw http.ResponseWriter, msg string) {
	w.app.mu.Lock()
	cfg := w.app.cfg
	w.app.mu.Unlock()
	payload := w.statusPayload()
	var shodanCfg shodan.StoreConfig
	var shodanProfile shodan.Profile
	var shodanStatus shodan.Status
	var shodanErr string
	var shodanProfilePath string
	if cfg.Shodan.Enabled {
		var err error
		shodanCfg, shodanProfile, shodanStatus, err = w.shodan.Active()
		if err != nil {
			shodanErr = err.Error()
		} else {
			shodanProfilePath = w.shodan.ProfilePath(shodanCfg.ActiveProfile)
		}
	}
	configText := ""
	if data, err := os.ReadFile(w.app.configPath); err == nil {
		configText = string(data)
	} else {
		configText = "读取配置文件失败：" + err.Error()
	}
	state, _ := ReadState(cfg.StateFile)
	data := map[string]any{
		"CSS":                         template.CSS(css),
		"Message":                     msg,
		"Payload":                     payload,
		"Version":                     w.app.version,
		"UpdateAvailable":             state.Update.UpdateAvailable,
		"LatestVersion":               state.Update.LatestVersion,
		"Config":                      cfg,
		"ConfigText":                  configText,
		"MaxLatencyMS":                cfg.MaxLatency.Value().Milliseconds(),
		"LatencySecs":                 int(cfg.LatencyMonitorInterval.Value().Seconds()),
		"PostPoolSpeedSecs":           int(cfg.PostPoolSpeedTest.Timeout.Value().Seconds()),
		"SpeedTestTimeoutSecs":        int(cfg.SpeedTest.Timeout.Value().Seconds()),
		"PostPoolExemptLatencyMS":     cfg.PostPoolSpeedTest.ExemptMaxLatency.Value().Milliseconds(),
		"PostPoolExemptRecoveryHours": int(cfg.PostPoolSpeedTest.ExemptRecoveryWindow.Value().Hours()),
		"BlacklistSpeedIntervalHours": int(cfg.BlacklistSpeedTest.Interval.Value().Hours()),
		"BlacklistSpeedSecs":          int(cfg.BlacklistSpeedTest.Timeout.Value().Seconds()),
		"SpeedWarmupSec":              strconv.FormatFloat(cfg.SpeedTest.Warmup.Value().Seconds(), 'f', -1, 64),
		"BlacklistFailWindowHours":    int(cfg.PostPoolSpeedTest.BlacklistFailWindow.Value().Hours()),
		"WorkerScript":                cloudflareWorkerTemplate,
		"ShodanConfig":                shodanCfg,
		"ShodanProfile":               shodanProfile,
		"ShodanStatus":                shodanStatus,
		"ShodanQuery":                 shodan.BuildQuery(shodanProfile),
		"ShodanError":                 shodanErr,
		"ShodanMaskKey":               shodan.MaskKey(shodanProfile.APIKey),
		"ShodanFilePath":              shodanProfilePath,
		"PoolConfigScript":            template.HTML(poolConfigScriptHTML),
	}
	if err := w.tmpl.Execute(rw, data); err != nil {
		http.Error(rw, err.Error(), http.StatusInternalServerError)
	}
}

func (w *webServer) statusPayload() map[string]any {
	w.app.mu.Lock()
	cfg := w.app.cfg
	w.app.mu.Unlock()
	var status bytes.Buffer
	PrintStatus(&status, cfg)
	state, _ := ReadState(cfg.StateFile)
	summary := map[string]string{
		"cfnat":      statusText(state.Status),
		"scan":       scanSummary(state.Scan),
		"speed":      postPoolSpeedSummary(cfg, state.PostPoolSpeed),
		"pinned":     pinnedPoolSummary(state.PinnedPool),
		"primary_ip": valueOr(state.PrimaryIP, "暂无"),
		"dns":        dnsSummary(cfg, state),
		"update":     updateSummary(state),
	}
	shodanSummary := map[string]string{"enabled": boolLabel(cfg.Shodan.Enabled), "state": "未启用", "ips": "0", "error": ""}
	if cfg.Shodan.Enabled {
		st := w.shodan.Status()
		store, profile, _, err := w.shodan.Active()
		if err != nil {
			shodanSummary["state"] = "错误"
			shodanSummary["error"] = err.Error()
		} else {
			shodanSummary["state"] = shodanStateText(st.State)
			shodanSummary["state_raw"] = valueOr(st.State, "idle")
			shodanSummary["ips"] = fmt.Sprint(profile.UniqueIPsWritten)
			shodanSummary["profile"] = store.ActiveProfile
			shodanSummary["last_success"] = profile.LastSuccessAt
			shodanSummary["download_enabled"] = boolLabel(profile.DownloadEnabled)
			if st.ActiveProfile == "" || st.ActiveProfile == store.ActiveProfile || st.State == "running" {
				shodanSummary["error"] = st.LastError
			}
		}
	}
	hubStatus := map[string]any{"enabled": cfg.NodeHub.Enabled, "connected": false, "state": "disabled"}
	channelsDetail := w.allChannelsDetailMap()
	channelsSummary := w.app.channelsSummarySlice()
	out := map[string]any{
		"summary":         summary,
		"channels":        channelsSummary,
		"channels_detail": channelsDetail,
		"host_ipv6_ready": hostnet.QuickIPv6Ready(),
		"cfnat": map[string]any{
			"version":          w.app.version,
			"update_available": state.Update.UpdateAvailable,
			"latest_version":   state.Update.LatestVersion,
			"text":             status.String(),
			"status":           statusText(state.Status),
			"proxy":            proxyStatusText(w.app.proxy.Enabled()),
			"proxy_on":         w.app.proxy.Enabled(),
			"scan_paused":      w.app.scansPaused(),
			"recovery":         len(state.Recovery),
			"scan":             scanSummary(state.Scan),
			"speed":            postPoolSpeedSummary(cfg, state.PostPoolSpeed),
			"primary_ip":       valueOr(state.PrimaryIP, "暂无"),
			"dns":              dnsSummary(cfg, state),
			"targets":          len(state.Targets),
			"pinned":           state.PinnedPool,
		},
		"shodan": shodanSummary,
	}
	if w.app.hubClient != nil {
		out["hub"] = w.app.hubClient.Status()
	}
	_ = hubStatus
	return out
}

func scanSummary(scan ScanState) string {
	if scan.InProgress {
		return "扫描中"
	}
	if scan.Completed {
		return "已完成"
	}
	if scan.LastError != "" {
		return "失败"
	}
	return "未完成"
}

func postPoolSpeedSummary(cfg config.Config, speed PostPoolSpeedState) string {
	if !cfg.PostPoolSpeedTest.Enabled {
		return "未启用"
	}
	if speed.InProgress {
		if speed.Total > 0 {
			if speed.Skipped > 0 {
				return fmt.Sprintf("测速中 %d/%d，跳过 %d，剔除 %d", speed.Checked, speed.Total, speed.Skipped, speed.Removed)
			}
			return fmt.Sprintf("测速中 %d/%d，剔除 %d", speed.Checked, speed.Total, speed.Removed)
		}
		return "测速中"
	}
	if speed.LastError != "" && !speed.Completed {
		return "已中断"
	}
	if speed.Completed {
		if speed.Skipped > 0 {
			return fmt.Sprintf("已完成，跳过 %d，剔除 %d", speed.Skipped, speed.Removed)
		}
		return fmt.Sprintf("已完成，剔除 %d", speed.Removed)
	}
	return "等待"
}

func pinnedPoolSummary(pinned PinnedPoolState) string {
	if !pinned.Enabled {
		return "未启用"
	}
	if pinned.Total == 0 {
		return "无固定 IP"
	}
	return fmt.Sprintf("固定 %d，健康 %d，冷却 %d", pinned.Total, pinned.Active, pinned.Cooling)
}

func dnsSummary(cfg config.Config, state RuntimeState) string {
	if !cfg.DNS.Enabled {
		return "未启用"
	}
	if state.DNS.Synced {
		return "已同步"
	}
	return "未同步"
}

func updateSummary(state RuntimeState) string {
	if state.Update.UpdateAvailable {
		return "发现 " + state.Update.LatestVersion
	}
	if state.Update.LastError != "" {
		return "检查失败"
	}
	if state.Update.LastCheckedAt != nil {
		return "已是最新"
	}
	return "未检查"
}

func shodanStateText(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running":
		return "获取中"
	case "error":
		return "错误"
	case "idle", "":
		return "空闲"
	default:
		return state
	}
}

func proxyStatusText(enabled bool) string {
	if enabled {
		return "转发中"
	}
	return "已暂停"
}

func boolLabel(v bool) string {
	if v {
		return "已启用"
	}
	return "未启用"
}

func (w *webServer) redirect(rw http.ResponseWriter, msg string) {
	http.SetCookie(rw, &http.Cookie{Name: "cfnat_flash", Value: url.QueryEscape(msg), Path: "/", HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: 30})
	rw.Header().Set("Location", "/")
	rw.WriteHeader(http.StatusSeeOther)
}

func boolText(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func addedListEntries(current, previous []string) []string {
	prev := listEntrySet(previous)
	added := []string{}
	seen := map[string]struct{}{}
	for _, item := range current {
		key := strings.ToLower(strings.TrimSpace(item))
		if key == "" {
			continue
		}
		if _, ok := prev[key]; ok {
			continue
		}
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		added = append(added, item)
	}
	return added
}

func removeListEntries(items, remove []string) []string {
	removeSet := listEntrySet(remove)
	if len(removeSet) == 0 {
		return items
	}
	filtered := make([]string, 0, len(items))
	for _, item := range items {
		key := strings.ToLower(strings.TrimSpace(item))
		if _, ok := removeSet[key]; ok {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func listEntrySet(items []string) map[string]struct{} {
	set := map[string]struct{}{}
	for _, item := range items {
		key := strings.ToLower(strings.TrimSpace(item))
		if key != "" {
			set[key] = struct{}{}
		}
	}
	return set
}

const css = `
:root{--bg:#f4f7fb;--panel:#fff;--line:#dfe7f0;--text:#17202a;--muted:#66758a;--blue:#1769e0;--green:#168047;--red:#c7362f;--amber:#a86b00;--shadow:0 14px 38px rgba(20,35,60,.08)}*{box-sizing:border-box}body{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;margin:0;background:linear-gradient(180deg,#edf4ff 0,#f7f8fb 280px);color:var(--text)}main{max-width:1160px;margin:0 auto;padding:22px 16px 56px}.login{max-width:430px;margin-top:12vh;background:var(--panel);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow);padding:24px}.topbar{display:flex;align-items:center;justify-content:space-between;gap:14px;margin-bottom:18px}.brand h1{margin:0;font-size:26px}.brand p{margin:5px 0 0;color:var(--muted);font-size:14px}.top-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}a{color:var(--blue)}section,.panel{background:rgba(255,255,255,.96);border:1px solid var(--line);border-radius:20px;box-shadow:var(--shadow);padding:18px;margin:14px 0}h2{margin:0 0 4px;font-size:20px}h4{margin:14px 0 6px;font-size:14px;color:#2c4a73}
.pool-tabs{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin:12px 0 14px}.pool-tab{border:1px solid #d5e0ec;background:#f7faff;color:var(--text);border-radius:14px;padding:10px 12px;cursor:pointer;display:flex;flex-wrap:wrap;align-items:center;gap:6px 8px;text-align:left;font-weight:600;transition:all .15s}.pool-tab:hover{background:#eef4ff;border-color:#9fc0ef}.pool-tab.active{background:#1769e0;border-color:#1769e0;color:#fff;box-shadow:0 6px 18px rgba(23,105,224,.22)}.pool-tab-name{font-size:14px;font-weight:750}.pool-tab-port{font-size:11px;font-family:ui-monospace,monospace;padding:1px 6px;border-radius:999px;background:rgba(0,0,0,.06)}.pool-tab.active .pool-tab-port{background:rgba(255,255,255,.22);color:#fff}.pool-tab-meta{width:100%;font-size:12px;font-weight:500;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.pool-tab.active .pool-tab-meta{color:rgba(255,255,255,.9)}.dot{width:8px;height:8px;border-radius:50%;flex:0 0 auto}.dot-on{background:#15b76a}.dot-warn{background:#e59400}.dot-off{background:#94a3b8}.pool-tab.active .dot-on{background:#86efac}
.summary-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.card{background:#f9fbfe;border:1px solid #e6edf5;border-radius:16px;padding:13px 14px;min-width:0}.card b{display:block;color:var(--muted);font-size:11px;margin-bottom:6px;text-transform:uppercase;letter-spacing:.04em}.value{font-size:19px;font-weight:760;line-height:1.25;overflow-wrap:anywhere}.card-sub{margin-top:4px;font-size:12px;color:var(--muted);line-height:1.35;overflow-wrap:anywhere}.ok{color:var(--green)}.warn{color:var(--amber)}.bad{color:var(--red)}
.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px}.grid-3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}.sub-box{margin-top:12px;padding:12px;border:1px solid #e4edf8;border-radius:12px;background:#f8fbff}
label{display:block;font-weight:650;margin:10px 0 5px;font-size:13px}.inline-check{display:inline-flex;align-items:center;gap:7px;font-weight:600;margin:8px 0;cursor:pointer}.inline-check input{width:auto;margin:0}input,textarea,select{width:100%;border:1px solid #cfd9e5;border-radius:10px;padding:9px 10px;font-size:14px;background:#fff}textarea{min-height:76px}button,.button{border:0;border-radius:10px;background:var(--blue);color:#fff;padding:9px 14px;cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;justify-content:center;font-size:13px;font-weight:650;white-space:nowrap}button:disabled{opacity:.5;cursor:not-allowed}.secondary{background:#59697b}.danger{background:var(--red)}.ghost{background:#eef4ff;color:#1e4a8a;border:1px solid #cfe0fa}.ghost.active{background:#1769e0;color:#fff;border-color:#1769e0}.sm{padding:5px 10px;font-size:12px;border-radius:8px}.logout{background:#17202a;color:#fff;border-radius:999px;padding:8px 14px;text-decoration:none;font-size:13px;font-weight:600}.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}.msg{background:#edf7ed;border:1px solid #b9dfbc;color:#14532d;padding:10px 12px;border-radius:12px;margin:10px 0;font-size:13px}.msg-err{background:#fdecea;border-color:#f5c2c0;color:#991b1b}.hint,.muted{color:var(--muted);font-size:12px;line-height:1.45}pre{white-space:pre-wrap;background:#0f1724;color:#dce8ff;border-radius:12px;padding:12px 14px;overflow:auto;font-size:12px;line-height:1.5;max-height:380px}
details{border:1px solid #e1e8f0;border-radius:14px;padding:11px 14px;margin:10px 0;background:#fbfcfe}details.config-group{background:#fff;border-color:#e4ebf3}details.pool-config-panel{background:#f8fbff;border:1px solid #d5e2f2;padding:12px 14px}details.pool-config-panel[open]{background:#fff;border-color:#9fc0ef}.pool-cfg-body{margin-top:10px}summary{cursor:pointer;font-weight:720;font-size:14px}.pill{display:inline-flex;align-items:center;gap:6px;border-radius:999px;padding:4px 10px;background:#eef4ff;color:#31527c;font-size:12px;font-weight:600}.pill-ok{background:#edf7ed;color:#168047}.pill-err{background:#fdecea;color:#c7362f}.pill-warn{background:#fff4db;color:#9a5b00}.live-dot{width:8px;height:8px;border-radius:50%;background:#15b76a;box-shadow:0 0 0 4px rgba(21,183,106,.15)}.section-title{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap}.source-row{display:flex;gap:8px;align-items:center;margin:6px 0}.source-row input{flex:1}.source-row button{flex:0 0 auto}.config-editor{min-height:360px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;line-height:1.5}.ver{display:inline-flex;align-items:center;font-size:12px;font-weight:700;padding:3px 9px;border-radius:999px;background:#e7eef8;color:#2c4a73}.ver-up{background:#fff4db;color:#9a5b00;border:1px solid #f5d38c}.hub-summary{display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;list-style:none}.hub-summary::-webkit-details-marker{display:none}.hub-summary-left,.hub-summary-right{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
@media(max-width:900px){.pool-tabs{grid-template-columns:1fr}.summary-grid,.grid-3{grid-template-columns:repeat(2,minmax(0,1fr))}}@media(max-width:600px){.summary-grid,.grid,.grid-3{grid-template-columns:1fr}.source-row{flex-direction:column;align-items:stretch}.actions button{flex:1}}
`

const panelHTML = `<!doctype html><html lang="zh-Hans"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>cfnat-hub 节点控制台</title><style>{{.CSS}}</style></head><body><main>
<div class="topbar">
  <div class="brand">
    <h1 style="display:flex;align-items:center;gap:8px;flex-wrap:wrap">
      <span>cfnat-hub 节点控制台</span>
      <span class="ver" id="node-version">{{.Version}}</span>
      <span class="ver ver-up" id="node-update-badge" style="{{if not .UpdateAvailable}}display:none{{end}}">可更新 {{.LatestVersion}}</span>
    </h1>
    <p>Cloudflare · AWS CloudFront · Gcore CDN 三池平级管理</p>
  </div>
  <div class="top-actions">
    <span class="pill"><span class="live-dot"></span><span id="live-state">实时连接中</span></span>
    <a class="logout" href="/logout">退出登录</a>
  </div>
</div>

{{if .Message}}<div class="msg">{{.Message}}</div>{{end}}
<div id="global-toast" class="msg" style="display:none"></div>

<!-- Section 1: 即时状态总览（顶部三池平级切换） -->
<section id="overview-section">
  <div class="section-title">
    <div>
      <h2>即时状态总览</h2>
      <span class="hint">点击上方任意池切换查看状态指标、运行明细、独立日志与快捷操作</span>
    </div>
    <button type="button" class="ghost sm" onclick="jumpToPoolConfig()">定位到当前池配置 ↓</button>
  </div>

  <div class="pool-tabs" id="ov-pool-tabs"></div>

  <div class="summary-grid">
    <div class="card"><b>通道状态</b><div class="value" id="sum-cfnat">-</div><div class="card-sub" id="sum-cfnat-sub"></div></div>
    <div class="card"><b>扫描状态</b><div class="value" id="sum-scan">-</div><div class="card-sub" id="sum-scan-sub"></div></div>
    <div class="card"><b>测速状态</b><div class="value" id="sum-speed">-</div><div class="card-sub" id="sum-speed-sub"></div></div>
    <div class="card"><b>固定免测池</b><div class="value" id="sum-pinned">-</div><div class="card-sub" id="sum-pinned-sub"></div></div>
    <div class="card"><b>最优 IP</b><div class="value" style="display:flex;align-items:center;gap:8px;flex-wrap:wrap"><span id="sum-primary">-</span><button type="button" class="ghost sm" id="ov-copy-ip" style="display:none" onclick="copyPrimaryIP()">复制</button></div><div class="card-sub" id="sum-primary-sub"></div></div>
    <div class="card"><b>Cloudflare DNS</b><div class="value" id="sum-dns">-</div><div class="card-sub" id="sum-dns-sub"></div></div>
  </div>

  <div class="actions" style="margin-top:14px">
    <button type="button" class="secondary" id="ov-btn-enable" onclick="ovAction('toggle_enabled')">停用本通道</button>
    <button type="button" class="secondary" id="ov-btn-proxy" onclick="ovAction('toggle_proxy')">暂停转发</button>
    <button type="button" class="secondary" id="ov-btn-pause" onclick="ovAction('toggle_pause')">暂停扫描</button>
    <button type="button" onclick="ovAction('scan')">立即重新扫描</button>
    <button type="button" class="secondary" id="ov-btn-dns" onclick="ovAction('sync_dns')">立即同步本池 DNS</button>
    <button type="button" class="ghost" id="ov-btn-reset" style="display:none" onclick="ovAction('reset_defaults')">恢复官方默认源</button>
  </div>

  <details style="margin-top:12px">
    <summary id="ov-status-summary">查看完整运行状态明细</summary>
    <pre id="cfnat-status">加载中...</pre>
  </details>
  <details id="log-details">
    <summary style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap">
      <span id="ov-log-summary">查看 Cloudflare 实时日志</span>
      <span style="display:inline-flex;gap:6px" onclick="event.preventDefault();event.stopPropagation()">
        <button type="button" class="ghost sm active" data-log-mode="channel" onclick="setLogMode('channel')">本通道日志</button>
        <button type="button" class="ghost sm" data-log-mode="system" onclick="setLogMode('system')">系统公共日志</button>
      </span>
    </summary>
    <pre id="realtime-log" style="margin-top:10px">正在等待日志连接...</pre>
  </details>
</section>

<!-- Section 2: cfnat 配置（三池平级折叠） -->
<section id="config-section">
  <div class="section-title">
    <div>
      <h2>cfnat 配置</h2>
      <span class="hint">三个 CDN 池完全独立配置与保存（无刷新热生效）；可同时展开多个池对照参数</span>
    </div>
  </div>
  <div id="pool-config-panels"></div>
</section>

<!-- Section 3: 节点登记与管理端对接（全局共用，默认折叠） -->
<section id="hub-panel" style="padding:10px 16px">
  <details id="hub-panel-details" style="border:0;margin:0;padding:0;background:transparent">
    <summary class="hub-summary">
      <span class="hub-summary-left">
        <span style="font-size:17px;font-weight:760">▸ 节点登记与管理端对接</span>
        <span class="hint" id="hub-summary-meta" style="font-weight:400">{{if not .Config.NodeHub.Enabled}}未启用管理端对接{{else if .Config.NodeHub.Region.Province}}{{.Config.NodeHub.Region.DisplayLabel}} · {{if or .Config.NodeHub.SyncLists .Config.NodeHub.SyncBlacklist .Config.NodeHub.SyncExempt}}三表协同已开启{{else}}三表协同未开启{{end}}{{else}}未设置地区 · 不协同三表{{end}}</span>
      </span>
      <span class="hub-summary-right">
        <span class="pill pill-warn" id="hub-ota-pill" style="display:none"></span>
        <span class="pill pill-err" id="hub-err-badge" style="display:none">异常</span>
        <span class="pill" id="hub-conn-pill">未连接</span>
      </span>
    </summary>
    <div style="margin-top:12px">
      <div class="hint" style="margin-bottom:8px">整台设备全局共用（三池复用同一条管理端 WebSocket 通道）。共享 IP 源已迁移至上方各池「2. IP 源设置」中按 CDN 独立选择。</div>
      <div class="summary-grid" style="margin:12px 0">
        <div class="card"><b>对接状态</b><div class="value" id="hub-state-text">未启用</div><div class="card-sub" id="hub-last-sync"></div></div>
        <div class="card"><b>节点地区分组</b><div class="value" id="hub-region-text">{{if .Config.NodeHub.Region.Province}}{{.Config.NodeHub.Region.DisplayLabel}}{{else}}未设置地区{{end}}</div><div class="card-sub">四池按 地区::通道 独立协同</div></div>
        <div class="card">
          <b>管理端协同三表（黑 / 观察 / 免）</b>
          <div id="hub-lists-off" class="value" style="display:none;color:var(--muted);font-size:15px">未开启三表协同</div>
          <div id="hub-lists-rows" style="font-size:13px;font-weight:680;line-height:1.65;color:var(--text)">
            <div>CF: <span id="hub-bl-cnt">0</span> / <span id="hub-ft-cnt">0</span> / <span id="hub-ex-cnt">0</span></div>
            <div>AWS: <span id="hub-aws-bl-cnt">0</span> / <span id="hub-aws-ft-cnt">0</span> / <span id="hub-aws-ex-cnt">0</span></div>
            <div>AWS v6: <span id="hub-aws6-bl-cnt">0</span> / <span id="hub-aws6-ft-cnt">0</span> / <span id="hub-aws6-ex-cnt">0</span></div>
            <div>Gcore: <span id="hub-gc-bl-cnt">0</span> / <span id="hub-gc-ft-cnt">0</span> / <span id="hub-gc-ex-cnt">0</span></div>
          </div>
          <div class="card-sub" id="hub-policy-text">策略: -</div>
        </div>
      </div>
      <p id="hub-last-err" class="hint" style="color:var(--red)"></p>
      <form method="post" action="/cfnat/hub/config">
        <label class="inline-check"><input type="checkbox" name="hub_enabled" value="1" {{if .Config.NodeHub.Enabled}}checked{{end}}> 启用管理端对接（WebSocket 长连接）</label>
        <div class="grid">
          <div><label>设备名称（留空自动随机生成）</label><input name="device_name" value="{{.Config.NodeHub.DeviceName}}" placeholder="留空将随机生成"></div>
          <div>
            <label>节点 ID</label>
            <div class="source-row" style="margin:0">
              <input id="hub-node-id-input" value="{{.Config.NodeHub.NodeID}}" readonly>
              <button type="button" class="secondary" id="hub-node-id-btn" data-paired="{{if .Config.NodeHub.NodeToken}}1{{else}}0{{end}}" onclick="regenerateNodeID()">重新生成 ID</button>
            </div>
          </div>
        </div>
        <div class="grid" style="grid-template-columns:repeat(auto-fit,minmax(160px,1fr))">
          <div><label>省 / 直辖市 / 自治区（可选）</label><select name="region_province" id="hub-province" data-init="{{.Config.NodeHub.Region.Province}}"><option value="">未设置</option></select></div>
          <div><label>市 / 州（可选）</label><select name="region_city" id="hub-city" data-init="{{.Config.NodeHub.Region.City}}"><option value="">未设置</option></select></div>
          <div><label>区 / 县（可选）</label><select name="region_district" id="hub-district" data-init="{{.Config.NodeHub.Region.District}}"><option value="">未设置</option></select></div>
          <div><label>运营商（可选）</label><select name="region_isp" id="hub-isp"><option value="" {{if eq .Config.NodeHub.Region.ISP ""}}selected{{end}}>不限</option><option value="电信" {{if eq .Config.NodeHub.Region.ISP "电信"}}selected{{end}}>电信</option><option value="联通" {{if eq .Config.NodeHub.Region.ISP "联通"}}selected{{end}}>联通</option><option value="移动" {{if eq .Config.NodeHub.Region.ISP "移动"}}selected{{end}}>移动</option><option value="广电" {{if eq .Config.NodeHub.Region.ISP "广电"}}selected{{end}}>广电</option><option value="其他" {{if eq .Config.NodeHub.Region.ISP "其他"}}selected{{end}}>其他</option></select></div>
        </div>
        <div class="actions" style="margin-top:6px"><button type="button" class="secondary" onclick="clearHubRegion()">清空地区</button></div>
        <div style="margin-top:10px">
          <label>连接方式</label>
          <div style="display:flex;gap:16px;align-items:center;flex-wrap:wrap">
            <label class="inline-check" style="margin:0"><input type="radio" name="connection_mode" value="port" {{if ne .Config.NodeHub.ConnectionMode "cdn"}}checked{{end}} onchange="toggleHubMode()"> 端口直连（IP/域名 + API 端口）</label>
            <label class="inline-check" style="margin:0"><input type="radio" name="connection_mode" value="cdn" {{if eq .Config.NodeHub.ConnectionMode "cdn"}}checked{{end}} onchange="toggleHubMode()"> CDN 回源（仅域名，不含 https）</label>
          </div>
        </div>
        <div class="grid">
          <div><label id="hub-host-label">管理端 IP / 域名</label><input name="server_host" value="{{.Config.NodeHub.ServerHost}}" placeholder="例如: 1.2.3.4 或 hub.example.com"></div>
          <div id="hub-port-wrap"><label>API 端口（管理端 Web 端口）</label><input name="server_port" type="number" min="1" max="65535" value="{{if .Config.NodeHub.ServerPort}}{{.Config.NodeHub.ServerPort}}{{else}}8787{{end}}"></div>
        </div>
        <div id="hub-tls-wrap"><label class="inline-check"><input type="checkbox" name="use_tls" value="1" {{if .Config.NodeHub.UseTLS}}checked{{end}}> 端口模式启用 TLS 加密（WSS）</label></div>
        <label>对接口令（首次对接必填：固定口令 / Google Authenticator 6位动态码 / 一次性口令）</label>
        <input name="passcode" type="password" autocomplete="off" placeholder="{{if .Config.NodeHub.NodeToken}}已保存长期凭证，留空保持当前对接；重新配对请填写口令{{else}}请输入管理端对接口令{{end}}">
        <label class="inline-check"><input type="checkbox" name="sync_lists" value="1" {{if .Config.NodeHub.SyncLists}}checked{{end}}> 启用地区三表协同（黑名单 / 不免测观察 / 免测名单）</label>
        <div class="actions">
          <button type="submit">保存并对接</button>
          <button type="submit" class="secondary" form="hub-sync-form">立即同步</button>
          <button type="submit" class="secondary" form="hub-disconnect-form">暂停对接</button>
          <button type="submit" class="danger" form="hub-reset-form">清除凭证并断开</button>
        </div>
      </form>
      <form id="hub-sync-form" method="post" action="/cfnat/hub/sync"></form>
      <form id="hub-disconnect-form" method="post" action="/cfnat/hub/disconnect"></form>
      <form id="hub-reset-form" method="post" action="/cfnat/hub/disconnect" onsubmit="return confirm('确认清除本地节点凭证？下次对接需重新输入口令。');"><input type="hidden" name="clear_token" value="1"></form>
    </div>
  </details>
</section>

<!-- Section 4: 系统与全局设置（默认折叠） -->
<section id="system-panel" style="padding:10px 16px">
  <details id="system-panel-details" style="border:0;margin:0;padding:0;background:transparent">
    <summary class="hub-summary">
      <span class="hub-summary-left"><span style="font-size:17px;font-weight:760">▸ 系统与全局设置</span><span class="hint" style="font-weight:400">进程重启 · 主机 IPv6 网络 · Web 控制台凭证 · 原始 config.json</span></span>
    </summary>
    <div style="margin-top:12px">
      <div class="sub-box" style="margin-top:0">
        <div class="section-title">
          <div><strong style="font-size:14px">进程运维</strong><div class="hint">重启整个 cfnat 进程（三池全部重新启动并优选）</div></div>
          <form method="post" action="/cfnat/restart-process" onsubmit="return confirm('确认重启整个 cfnat 进程并重新优选？');"><button class="danger">重启 cfnat 进程</button></form>
        </div>
      </div>` + hostIPv6CardHTML + `

      <details class="config-group" style="margin-top:12px">
        <summary>Web 面板与登录凭证</summary>
        <div class="grid">
          <div><label>Web 监听地址</label><input id="sys-web-listen" value="{{.Config.Web.Listen}}"></div>
          <div><label>Web 用户名</label><input id="sys-web-user" value="{{.Config.Web.Username}}" autocomplete="username"></div>
          <div><label>新密码（留空不修改）</label><input id="sys-web-pass" type="password" autocomplete="new-password" placeholder="留空不修改"></div>
          <div><label class="inline-check" style="margin-top:32px"><input type="checkbox" id="sys-web-en" {{if .Config.Web.Enabled}}checked{{end}}> 启用 Web 管理面板</label></div>
        </div>
        <div class="actions"><button type="button" onclick="saveWebSettings()">保存 Web 设置</button></div>
        <p class="hint">修改 Web 监听地址或开关后需重启 cfnat 进程生效。</p>
      </details>

      <details class="config-group">
        <summary>配置文件修改（原始 /etc/cfnat/config.json）</summary>
        <form method="post" action="/cfnat/config-file">
          <textarea class="config-editor" name="config_json">{{.ConfigText}}</textarea>
          <p class="hint">保存前会先验证 JSON 并执行 <code>cfnatctl check</code>；验证失败不会覆盖正式配置。</p>
          <div class="actions"><button class="danger">验证并保存配置文件</button></div>
        </form>
      </details>
    </div>
  </details>
</section>

<script>window._cfWorkerScript = {{.WorkerScript}};</script>
{{.PoolConfigScript}}
<script>
function setText(id, v) { const el = document.getElementById(id); if (el) el.textContent = (v === null || v === undefined) ? '' : String(v); }

function applyStatus(d) {
  if (!d) return;
  _latestStatusPayload = d;
  if (d.cfnat) {
    if (d.cfnat.version) setText('node-version', d.cfnat.version);
    const ub = document.getElementById('node-update-badge');
    if (ub) {
      if (d.cfnat.update_available && d.cfnat.latest_version) { ub.style.display = ''; ub.textContent = '可更新 ' + d.cfnat.latest_version; }
      else { ub.style.display = 'none'; }
    }
  }
  renderOverviewSwitcher(d.channels_detail || {}, d.channels || []);
  renderOverviewDetail((d.channels_detail || {})[_curOvPool] || null);
  renderPoolConfigSummaries(d.channels_detail || {});
  const h6Warn = document.getElementById('pc-cloudfront_v6-hostv6-warn');
  if (h6Warn && typeof d.host_ipv6_ready === 'boolean') {
    h6Warn.style.display = d.host_ipv6_ready ? 'none' : '';
  }
  if (d.hub) {
    _latestHubStatus = d.hub;
    renderHubStatus(d.hub);
    POOL_LIST.forEach(p => { if (_poolConfigs[p.id]) renderPoolHubProfiles(p.id); });
  }
}

function connectEvents() {
  const live = document.getElementById('live-state');
  const es = new EventSource('/events');
  es.onopen = () => { if (live) live.textContent = '实时已连接'; };
  es.onerror = () => { if (live) live.textContent = '连接中断，重连中'; };
  es.addEventListener('status', ev => { try { applyStatus(JSON.parse(ev.data)); } catch (e) {} });
}

let _hubRegionsData = null;
async function initHubRegions() {
  const pSel = document.getElementById('hub-province'), cSel = document.getElementById('hub-city'), dSel = document.getElementById('hub-district');
  if (!pSel || !cSel || !dSel) return;
  try { const r = await fetch('/api/regions'); _hubRegionsData = await r.json(); } catch (e) { return; }
  const initP = pSel.dataset.init || '', initC = cSel.dataset.init || '', initD = dSel.dataset.init || '';
  pSel.innerHTML = '<option value="">未设置</option>';
  Object.keys(_hubRegionsData).forEach(p => { const o = document.createElement('option'); o.value = p; o.textContent = p; if (p === initP) o.selected = true; pSel.appendChild(o); });
  const fillCities = (selC) => { cSel.innerHTML = '<option value="">未设置</option>'; dSel.innerHTML = '<option value="">未设置</option>'; const cmap = _hubRegionsData[pSel.value]; if (!cmap) return; Object.keys(cmap).forEach(c => { const o = document.createElement('option'); o.value = c; o.textContent = c; if (c === selC) o.selected = true; cSel.appendChild(o); }); };
  const fillDists = (selD) => { dSel.innerHTML = '<option value="">未设置</option>'; const cmap = _hubRegionsData[pSel.value]; const list = cmap && cmap[cSel.value]; if (!list) return; list.forEach(d => { const o = document.createElement('option'); o.value = d; o.textContent = d; if (d === selD) o.selected = true; dSel.appendChild(o); }); };
  fillCities(initC); fillDists(initD);
  pSel.addEventListener('change', () => fillCities(''));
  cSel.addEventListener('change', () => fillDists(''));
}
function clearHubRegion() { ['hub-province', 'hub-city', 'hub-district', 'hub-isp'].forEach(id => { const el = document.getElementById(id); if (el) el.value = ''; }); }
function toggleHubMode() {
  const cdn = document.querySelector('input[name="connection_mode"]:checked')?.value === 'cdn';
  const pw = document.getElementById('hub-port-wrap'), tw = document.getElementById('hub-tls-wrap'), hl = document.getElementById('hub-host-label');
  if (pw) pw.style.display = cdn ? 'none' : '';
  if (tw) tw.style.display = cdn ? 'none' : '';
  if (hl) hl.textContent = cdn ? '管理端域名（不含 https）' : '管理端 IP / 域名';
}
let _nodeOTAHideTimer = null;
async function dismissNodeOTAPill() {
  if (_nodeOTAHideTimer) { clearTimeout(_nodeOTAHideTimer); _nodeOTAHideTimer = null; }
  const otaPill = document.getElementById('hub-ota-pill');
  if (otaPill) otaPill.style.display = 'none';
  try { await fetch('/cfnat/hub/ota-dismiss', { method: 'POST', headers: { 'Accept': 'application/json' } }); } catch (e) {}
}
function renderHubStatus(h) {
  if (!h) return;
  const stMap = { disabled: '未启用', unpaired: '待口令对接', connecting: '连接中', connected: '已连接', reconnecting: '重连中', auth_failed: '认证失败', disconnected: '已断开', error: '错误' };
  const pill = document.getElementById('hub-conn-pill');
  if (pill) {
    pill.textContent = h.connected ? '管理端已连接' : (stMap[h.state] || h.state);
    pill.className = 'pill ' + (h.connected ? 'pill-ok' : (h.state === 'error' || h.state === 'auth_failed' ? 'pill-err' : ''));
  }
  const meta = document.getElementById('hub-summary-meta');
  if (meta) {
    if (!h.enabled) {
      meta.textContent = '未启用管理端对接';
    } else if (!h.region_label) {
      meta.textContent = '未设置地区 · 不协同三表';
    } else if (!h.sync_lists) {
      meta.textContent = h.region_label + ' · 三表协同未开启';
    } else {
      meta.textContent = h.region_label + ' · 三表协同已开启';
    }
  }
  const errBadge = document.getElementById('hub-err-badge');
  if (errBadge) {
    if (h.last_error) { errBadge.style.display = ''; errBadge.textContent = '异常'; errBadge.title = h.last_error; }
    else { errBadge.style.display = 'none'; }
  }
  const otaPill = document.getElementById('hub-ota-pill');
  if (otaPill) {
    if (_nodeOTAHideTimer) { clearTimeout(_nodeOTAHideTimer); _nodeOTAHideTimer = null; }
    const otaMap = { downloading: '更新下载中', verifying: '校验安装包', applying: '正在替换', restarting: '重启升级中', success: '更新完成', failed: '更新失败' };
    let showOTA = !!h.update_stage;
    if (showOTA && h.update_stage === 'success' && h.update_updated_at) {
      const ts = Date.parse(h.update_updated_at);
      if (!Number.isNaN(ts)) {
        const remain = ts + 180000 - Date.now();
        if (remain <= 0) {
          showOTA = false;
        } else {
          _nodeOTAHideTimer = setTimeout(() => {
            _nodeOTAHideTimer = null;
            const el = document.getElementById('hub-ota-pill');
            if (el) el.style.display = 'none';
          }, remain);
        }
      }
    }
    if (showOTA) {
      otaPill.style.display = '';
      otaPill.textContent = '';
      const label = document.createElement('span');
      label.textContent = (otaMap[h.update_stage] || h.update_stage) + (h.update_target_version ? (' ' + h.update_target_version) : '');
      otaPill.appendChild(label);
      if (h.update_stage === 'success' || h.update_stage === 'failed') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = '×';
        btn.title = '关闭提示';
        btn.style.cssText = 'border:0;background:transparent;color:inherit;padding:0 0 0 6px;font-size:14px;line-height:1;cursor:pointer;font-weight:700';
        btn.addEventListener('click', ev => { ev.preventDefault(); ev.stopPropagation(); dismissNodeOTAPill(); });
        otaPill.appendChild(btn);
      }
      otaPill.title = h.update_message || '';
      otaPill.className = 'pill ' + (h.update_stage === 'failed' ? 'pill-err' : (h.update_stage === 'success' ? 'pill-ok' : 'pill-warn'));
    } else {
      otaPill.style.display = 'none';
    }
  }
  setText('hub-state-text', stMap[h.state] || h.state);
  setText('hub-last-sync', h.last_sync_at ? ('最近同步: ' + h.last_sync_at) : '');
  setText('hub-region-text', h.region_label || '未设置地区');
  const listsOff = document.getElementById('hub-lists-off');
  const listsRows = document.getElementById('hub-lists-rows');
  if (!h.sync_lists) {
    if (listsOff) listsOff.style.display = '';
    if (listsRows) listsRows.style.display = 'none';
  } else {
    if (listsOff) listsOff.style.display = 'none';
    if (listsRows) listsRows.style.display = '';
    const crl = h.channel_remote_lists || {};
    const cf = crl.cloudflare || {};
    const aws = crl.cloudfront || {};
    const aws6 = crl.cloudfront_v6 || {};
    const gc = crl.gcore || {};
    setText('hub-bl-cnt', crl.cloudflare ? (cf.blacklist || 0) : (h.remote_blacklist_count || 0));
    setText('hub-ft-cnt', crl.cloudflare ? (cf.force_test || 0) : (h.remote_force_test_count || 0));
    setText('hub-ex-cnt', crl.cloudflare ? (cf.exempt || 0) : (h.remote_exempt_count || 0));
    setText('hub-aws-bl-cnt', aws.blacklist || 0);
    setText('hub-aws-ft-cnt', aws.force_test || 0);
    setText('hub-aws-ex-cnt', aws.exempt || 0);
    setText('hub-aws6-bl-cnt', aws6.blacklist || 0);
    setText('hub-aws6-ft-cnt', aws6.force_test || 0);
    setText('hub-aws6-ex-cnt', aws6.exempt || 0);
    setText('hub-gc-bl-cnt', gc.blacklist || 0);
    setText('hub-gc-ft-cnt', gc.force_test || 0);
    setText('hub-gc-ex-cnt', gc.exempt || 0);
  }
  const pMap = { blacklist_first: '黑>观察>免', latest_wins: '最新优先', exempt_first: '免测优先' };
  setText('hub-policy-text', '策略: ' + (pMap[h.conflict_policy] || '-') + (h.blacklist_quorum > 1 ? (' · 拉黑门槛 ' + h.blacklist_quorum + ' 台') : ''));
  setText('hub-last-err', h.last_error || '');
  const idBtn = document.getElementById('hub-node-id-btn');
  if (idBtn) idBtn.dataset.paired = h.paired ? '1' : '0';
}

` + hostIPv6ScriptJS + `
[['hub-panel-details', '节点登记与管理端对接'], ['system-panel-details', '系统与全局设置']].forEach(([id, label]) => {
  const det = document.getElementById(id);
  if (det) det.addEventListener('toggle', () => {
    const t = det.querySelector('.hub-summary-left span');
    if (t) t.textContent = (det.open ? '▾ ' : '▸ ') + label;
    if (id === 'system-panel-details' && det.open && !_h6Loaded) loadHostIPv6Status();
  });
});

toggleHubMode();
initHubRegions();
initPoolPanels();
fetch('/api/status').then(r => r.json()).then(d => applyStatus(d)).catch(() => {});
connectEvents();
reconnectLogs();
</script></main></body></html>`
