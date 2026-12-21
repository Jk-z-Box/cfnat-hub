package app

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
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
	w.app.mu.Lock()
	cfg := w.app.cfg
	oldHost := cfg.NodeHub.ServerHost
	oldPort := cfg.NodeHub.ServerPort
	oldMode := cfg.NodeHub.ConnectionMode
	oldTLS := cfg.NodeHub.UseTLS
	oldRegionKey := cfg.NodeHub.Region.Key()
	oldEnabled := cfg.NodeHub.Enabled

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
	w.app.mu.Unlock()

	if err := config.Save(w.app.configPath, cfg); err != nil {
		w.redirect(rw, "节点对接配置保存失败："+err.Error())
		return
	}
	w.app.mu.Lock()
	w.app.cfg = cfg
	w.app.mu.Unlock()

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
	} else if connChanged {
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

func (w *webServer) handleHubIPSources(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	selected := dedupTrimList(r.Form["selected_profiles"])
	w.app.mu.Lock()
	cfg := w.app.cfg
	cfg.NodeHub.SelectedProfiles = selected
	w.app.mu.Unlock()

	if err := config.Save(w.app.configPath, cfg); err != nil {
		w.redirect(rw, "保存管理端 IP 源选择失败："+err.Error())
		return
	}
	w.app.mu.Lock()
	w.app.cfg = cfg
	w.app.mu.Unlock()

	w.app.hubClient.PruneUnselectedCaches(selected)
	w.app.hubClient.NotifyProfileUpdate()
	if len(selected) > 0 {
		w.app.hubClient.RequestIPSources(selected)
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

func (w *webServer) handleHubDisconnect(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.redirect(rw, "请求方法无效。")
		return
	}
	_ = r.ParseForm()
	clearToken := r.FormValue("clear_token") == "1"
	w.app.mu.Lock()
	cfg := w.app.cfg
	cfg.NodeHub.Enabled = false
	if clearToken {
		cfg.NodeHub.NodeToken = ""
	}
	w.app.mu.Unlock()
	if err := config.Save(w.app.configPath, cfg); err != nil {
		w.redirect(rw, "断开保存失败："+err.Error())
		return
	}
	w.app.mu.Lock()
	w.app.cfg = cfg
	w.app.mu.Unlock()
	w.app.hubClient.Disconnect()
	w.app.broadcastState()
	if clearToken {
		w.redirect(rw, "已断开对接并清除本地节点凭证，下次对接需重新输入口令。")
		return
	}
	w.redirect(rw, "已暂停与管理端的对接。")
}
