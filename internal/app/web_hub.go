package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

func (w *webServer) handleAPIRegions(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.Header().Set("Cache-Control", "public, max-age=86400")
	_, _ = rw.Write(region.RawJSON())
}

func (w *webServer) handleHubConfig(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	root := w.app.rootApp()
	root.configFileMu.Lock()
	root.mu.Lock()
	cfg := root.cfg
	oldHost := cfg.NodeHub.ServerHost
	oldPort := cfg.NodeHub.ServerPort
	oldMode := cfg.NodeHub.ConnectionMode
	oldTLS := cfg.NodeHub.UseTLS
	oldRegionKey := cfg.NodeHub.Region.Key()
	oldEnabled := cfg.NodeHub.Enabled
	cfgPath := root.configPath
	root.mu.Unlock()

	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			cfg = diskCfg
		}
	}

	cfg.NodeHub.Enabled = r.FormValue("hub_enabled") == "1"
	if strings.TrimSpace(cfg.NodeHub.NodeID) == "" {
		cfg.NodeHub.NodeID = config.RandomNodeID()
	}
	name := strings.TrimSpace(r.FormValue("device_name"))
	if name == "" {
		name = config.RandomDeviceName()
	}
	cfg.NodeHub.DeviceName = name
	cfg.NodeHub.Region = region.Region{
		Province: r.FormValue("region_province"),
		City:     r.FormValue("region_city"),
		District: r.FormValue("region_district"),
		ISP:      r.FormValue("region_isp"),
	}.Normalize()

	mode := strings.TrimSpace(r.FormValue("connection_mode"))
	if mode != "cdn" {
		mode = "port"
	}
	cfg.NodeHub.ConnectionMode = mode
	cfg.NodeHub.ServerHost = hubproto.CleanHost(r.FormValue("server_host"))
	if mode == "port" {
		if p, err := strconv.Atoi(strings.TrimSpace(r.FormValue("server_port"))); err == nil && p >= 1 && p <= 65535 {
			cfg.NodeHub.ServerPort = p
		} else if cfg.NodeHub.ServerPort < 1 || cfg.NodeHub.ServerPort > 65535 {
			cfg.NodeHub.ServerPort = 8787
		}
		cfg.NodeHub.UseTLS = r.FormValue("use_tls") == "1"
	} else {
		cfg.NodeHub.UseTLS = true
	}
	if strings.TrimSpace(cfg.NodeHub.WSPath) == "" {
		cfg.NodeHub.WSPath = hubproto.DefaultWSPath
	}
	syncLists := r.FormValue("sync_lists") == "1"
	cfg.NodeHub.SyncLists = syncLists
	cfg.NodeHub.SyncBlacklist = syncLists
	cfg.NodeHub.SyncExempt = syncLists

	if cfgPath != "" {
		if err := config.Save(cfgPath, cfg); err != nil {
			root.configFileMu.Unlock()
			w.redirect(rw, "节点对接配置保存失败："+err.Error())
			return
		}
	}
	root.mu.Lock()
	root.cfg = cfg
	root.mu.Unlock()
	root.configFileMu.Unlock()
	root.syncNodeHubToChannels(cfg.NodeHub)

	passcode := strings.TrimSpace(r.FormValue("passcode"))
	if !cfg.NodeHub.Enabled {
		w.app.hubClient.Disconnect()
		w.app.broadcastState()
		w.redirect(rw, "已保存节点设置并关闭管理端对接。")
		return
	}

	if passcode != "" {
		if err := w.app.hubClient.Pair(r.Context(), passcode); err != nil {
			w.app.broadcastState()
			w.redirect(rw, "配置已保存，但对接失败："+err.Error())
			return
		}
		w.app.broadcastState()
		w.redirect(rw, fmt.Sprintf("对接成功！设备：%s，地区：%s。", cfg.NodeHub.DeviceName, cfg.NodeHub.Region.DisplayLabel()))
		return
	}

	connChanged := oldEnabled != cfg.NodeHub.Enabled ||
		oldHost != cfg.NodeHub.ServerHost ||
		oldPort != cfg.NodeHub.ServerPort ||
		oldMode != cfg.NodeHub.ConnectionMode ||
		oldTLS != cfg.NodeHub.UseTLS
	if connChanged {
		w.app.hubClient.Reconnect()
	} else {
		w.app.hubClient.NotifyProfileUpdate()
		if cfg.NodeHub.Region.Key() != oldRegionKey && cfg.NodeHub.Region.IsSet() {
			w.app.hubClient.SyncNow()
		}
	}
	w.app.broadcastState()
	if strings.TrimSpace(cfg.NodeHub.NodeToken) == "" {
		w.redirect(rw, "节点信息已保存；首次对接请输入管理端对接口令后再点击「保存并对接」。")
		return
	}
	w.redirect(rw, "节点登记与对接配置已保存并同步到管理端。")
}

func (w *webServer) handleHubRegenerateID(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "请使用 POST"})
			return
		}
		w.redirect(rw, "请求方法无效。")
		return
	}
	root := w.app.rootApp()
	newID, hadToken, err := root.regenerateNodeID()
	if err != nil {
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeWebJSON(rw, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		w.redirect(rw, "重新生成节点 ID 失败："+err.Error())
		return
	}
	msg := fmt.Sprintf("已重新生成节点 ID：%s", newID)
	if hadToken {
		msg = fmt.Sprintf("已重新生成节点 ID（%s），已断开管理端并清除旧对接凭证；请使用对接口令重新配对，并在管理端手动移除旧节点记录。", newID)
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true, "node_id": newID, "had_token": hadToken, "message": msg})
		return
	}
	w.redirect(rw, msg)
}

func (a *App) regenerateNodeID() (string, bool, error) {
	root := a.rootApp()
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
	hadToken := strings.TrimSpace(cfg.NodeHub.NodeToken) != ""
	newID := config.RandomNodeID()
	cfg.NodeHub.NodeID = newID
	cfg.NodeHub.NodeToken = ""

	if cfgPath != "" {
		if err := config.Save(cfgPath, cfg); err != nil {
			root.configFileMu.Unlock()
			return "", hadToken, err
		}
	}
	root.mu.Lock()
	root.cfg = cfg
	root.mu.Unlock()
	root.configFileMu.Unlock()
	root.syncNodeHubToChannels(cfg.NodeHub)

	if root.hubClient != nil {
		root.hubClient.Disconnect()
		root.hubClient.ClearSyncBaseline()
	}
	root.broadcastState()
	if root.sysLogger != nil {
		root.sysLogger.Info("已重新生成节点 ID 并清除旧对接凭证", "node_id", newID, "had_token", hadToken)
	}
	return newID, hadToken, nil
}

func (w *webServer) handleHubIPSources(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	selected := dedupTrimList(r.Form["selected_profiles"])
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
	cfg.NodeHub.SelectedProfiles = selected
	if cfgPath != "" {
		if err := config.Save(cfgPath, cfg); err != nil {
			root.configFileMu.Unlock()
			w.redirect(rw, "保存管理端 IP 源选择失败："+err.Error())
			return
		}
	}
	root.mu.Lock()
	root.cfg = cfg
	root.mu.Unlock()
	root.configFileMu.Unlock()
	root.syncNodeHubToChannels(cfg.NodeHub)

	if w.app.hubClient != nil {
		w.app.hubClient.PruneUnselectedCaches(hubclient.AllSelectedProfiles(cfg))
		w.app.hubClient.NotifyProfileUpdate()
		if len(selected) > 0 {
			w.app.hubClient.RequestIPSources(selected)
		}
	}
	w.app.broadcastState()
	w.redirect(rw, fmt.Sprintf("已更新管理端 IP 源选择（共 %d 个配置），正在拉取最新 IP 资源。", len(selected)))
}

func (w *webServer) handleHubSync(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	w.app.hubClient.SyncNow()
	w.app.broadcastState()
	w.redirect(rw, "已向管理端发起立即同步请求。")
}

func (w *webServer) handleHubOTADismiss(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeWebJSON(rw, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "method not allowed"})
		return
	}
	if w.app.hubClient != nil {
		w.app.hubClient.DismissUpdateStatus()
	}
	w.app.broadcastState()
	writeWebJSON(rw, http.StatusOK, map[string]any{"ok": true})
}

func (w *webServer) handleHubDisconnect(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	clearToken := r.FormValue("clear_token") == "1"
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
	cfg.NodeHub.Enabled = false
	if clearToken {
		cfg.NodeHub.NodeToken = ""
	}
	if cfgPath != "" {
		if err := config.Save(cfgPath, cfg); err != nil {
			root.configFileMu.Unlock()
			w.redirect(rw, "断开保存失败："+err.Error())
			return
		}
	}
	root.mu.Lock()
	root.cfg = cfg
	root.mu.Unlock()
	root.configFileMu.Unlock()
	root.syncNodeHubToChannels(cfg.NodeHub)
	w.app.hubClient.Disconnect()
	w.app.broadcastState()
	if clearToken {
		w.redirect(rw, "已断开对接并清除本地节点凭证，下次对接需重新输入口令。")
		return
	}
	w.redirect(rw, "已暂停与管理端的对接。")
}

