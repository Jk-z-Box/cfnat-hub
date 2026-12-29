package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const (
	tabCookieName        = "cfnat_tab"
	openRegionCookieName = "cfnat_open_region"
	listsSearchCookie    = "cfnat_lists_q"
)

func normalizeTab(tab string) string {
	switch strings.TrimSpace(tab) {
	case "overview", "profiles", "nodes", "lists", "auth", "backup", "settings":
		return strings.TrimSpace(tab)
	default:
		return "overview"
	}
}

func setCookieSimple(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    url.QueryEscape(value),
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: false,
		SameSite: http.SameSiteLaxMode,
	})
}

func getCookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	v, err := url.QueryUnescape(c.Value)
	if err != nil {
		return c.Value
	}
	return v
}

func setOpenRegion(w http.ResponseWriter, regionKey string) {
	regionKey = strings.TrimSpace(regionKey)
	if regionKey == "" {
		setCookieSimple(w, openRegionCookieName, "", -1)
		return
	}
	setCookieSimple(w, openRegionCookieName, regionKey, 30)
}

func popOpenRegion(w http.ResponseWriter, r *http.Request) string {
	if _, err := r.Cookie(openRegionCookieName); err != nil {
		return ""
	}
	val := getCookieValue(r, openRegionCookieName)
	setCookieSimple(w, openRegionCookieName, "", -1)
	return val
}

func (s *Server) flashTabRedirect(w http.ResponseWriter, r *http.Request, msg, tab, openRegion string) {
	if tab != "" {
		setCookieSimple(w, tabCookieName, normalizeTab(tab), 86400*7)
	}
	setOpenRegion(w, openRegion)
	setFlash(w, msg)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleSwitchTab(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthed(r) {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	_ = r.ParseForm()
	tab := normalizeTab(r.FormValue("tab"))
	setCookieSimple(w, tabCookieName, tab, 86400*7)
	if r.Form.Has("open") {
		setOpenRegion(w, r.FormValue("open"))
	} else if tab != "lists" {
		setOpenRegion(w, "")
	}
	if r.Form.Has("q") {
		qVal := strings.TrimSpace(r.FormValue("q"))
		if qVal == "" {
			setCookieSimple(w, listsSearchCookie, "", -1)
		} else {
			setCookieSimple(w, listsSearchCookie, qVal, 3600)
		}
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleHubListsClearAll(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	scope := strings.TrimSpace(r.FormValue("scope")) // "region" | "all"
	includeLocked := r.FormValue("include_locked") == "1"
	if scope == "all" {
		regions, count, err := s.hub.store.manualClearAllRegions(includeLocked)
		if err != nil {
			s.flashTabRedirect(w, r, "全局清空三表失败："+err.Error(), "lists", "")
			return
		}
		s.hub.BroadcastAllRegionLists()
		s.notifyAdminState()
		s.emitAdminAlert("warn", fmt.Sprintf("已一键清除全部 %d 个地区的 %d 条名单记录（含锁定：%v）", len(regions), count, includeLocked))
		s.flashTabRedirect(w, r, fmt.Sprintf("已清空全部 %d 个地区的三表名单（共清除 %d 条，已保留分组水位线并广播给所有在线节点）。", len(regions), count), "lists", "")
		return
	}

	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	if regionKey == "" {
		s.flashTabRedirect(w, r, "缺少地区分组标识。", "lists", "")
		return
	}
	if !s.hub.store.hasRegionKey(regionKey) {
		s.flashTabRedirect(w, r, "当前分组暂无数据，无需清空。", "lists", regionKey)
		return
	}
	count, err := s.hub.store.manualClearGroup(regionKey, "", includeLocked)
	if err != nil {
		s.flashTabRedirect(w, r, "清空本区三表失败："+err.Error(), "lists", regionKey)
		return
	}
	s.hub.BroadcastRegionLists(regionKey)
	s.notifyAdminState()
	s.emitAdminAlert("info", fmt.Sprintf("已清除地区 %s 的全部三表名单（共 %d 条）", regionKey, count))
	s.flashTabRedirect(w, r, fmt.Sprintf("已清空地区 %s 的全部三表名单（共清除 %d 条，已通知同地区在线节点）。", regionKey, count), "lists", regionKey)
}

func (s *Server) handleHubRegionConfigSave(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	if regionKey == "" {
		s.flashTabRedirect(w, r, "缺少地区分组标识。", "lists", "")
		return
	}
	var p hubproto.RegionNodePolicy
	p.Enabled = r.FormValue("policy_enabled") == "1"

	parseIntPtr := func(enKey, valKey string) (*int, error) {
		if r.FormValue(enKey) != "1" {
			return nil, nil
		}
		v, err := strconv.Atoi(strings.TrimSpace(r.FormValue(valKey)))
		if err != nil {
			return nil, fmt.Errorf("字段 %s 必须是有效整数", valKey)
		}
		return &v, nil
	}
	parseFloatPtr := func(enKey, valKey string) (*float64, error) {
		if r.FormValue(enKey) != "1" {
			return nil, nil
		}
		v, err := strconv.ParseFloat(strings.TrimSpace(r.FormValue(valKey)), 64)
		if err != nil {
			return nil, fmt.Errorf("字段 %s 必须是有效数字", valKey)
		}
		return &v, nil
	}
	parseBoolPtr := func(enKey, valKey string) *bool {
		if r.FormValue(enKey) != "1" {
			return nil
		}
		b := r.FormValue(valKey) == "1"
		return &b
	}
	parseStrPtr := func(enKey, valKey string) *string {
		if r.FormValue(enKey) != "1" {
			return nil
		}
		v := strings.TrimSpace(r.FormValue(valKey))
		return &v
	}

	var err error
	if p.MaxLatencyMS, err = parseIntPtr("m_max_latency_ms", "max_latency_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.HealthLatencyMultiplier, err = parseFloatPtr("m_health_latency_multiplier", "health_latency_multiplier"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.CheckURL = parseStrPtr("m_check_url", "check_url")
	p.AvailabilityCheckEnabled = parseBoolPtr("m_availability_check_enabled", "availability_check_enabled")
	if p.ExpectedStatus, err = parseIntPtr("m_expected_status", "expected_status"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.ProbeMode = parseStrPtr("m_probe_mode", "probe_mode")
	p.ScanProbeMode = parseStrPtr("m_scan_probe_mode", "scan_probe_mode")
	p.HealthProbeMode = parseStrPtr("m_health_probe_mode", "health_probe_mode")
	p.RecoveryProbeMode = parseStrPtr("m_recovery_probe_mode", "recovery_probe_mode")
	// Sync legacy ProbeMode only when all 3 phases are managed and identical (for older v1.13.9 nodes).
	if p.ScanProbeMode != nil && p.HealthProbeMode != nil && p.RecoveryProbeMode != nil {
		sm := strings.ToLower(strings.TrimSpace(*p.ScanProbeMode))
		hm := strings.ToLower(strings.TrimSpace(*p.HealthProbeMode))
		rm := strings.ToLower(strings.TrimSpace(*p.RecoveryProbeMode))
		if sm == hm && hm == rm && sm != "" {
			v := sm
			p.ProbeMode = &v
		} else {
			p.ProbeMode = nil
		}
	}
	parseColoList := func(enKey, valKey string) *[]string {
		if r.FormValue(enKey) != "1" {
			return nil
		}
		parts := []string{}
		for _, tok := range strings.FieldsFunc(r.FormValue(valKey), func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
		}) {
			tok = strings.ToUpper(strings.TrimSpace(tok))
			if tok != "" {
				parts = append(parts, tok)
			}
		}
		return &parts
	}
	p.Colos = parseColoList("m_colos", "colos")

	p.SpeedTestEnabled = parseBoolPtr("m_speed_test_enabled", "speed_test_enabled")
	p.SpeedMode = parseStrPtr("m_speed_mode", "speed_mode")
	p.SpeedURL = parseStrPtr("m_speed_url", "speed_url")
	p.SpeedToken = parseStrPtr("m_speed_token", "speed_token")
	clearToken := r.FormValue("clear_speed_token") == "1"
	if p.SpeedStreams, err = parseIntPtr("m_speed_streams", "speed_streams"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.SpeedWarmupMS, err = parseIntPtr("m_speed_warmup_ms", "speed_warmup_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.SpeedEarlyStop = parseBoolPtr("m_speed_early_stop", "speed_early_stop")
	if p.SpeedMinMBps, err = parseFloatPtr("m_speed_min_mbps", "speed_min_mbps"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if r.FormValue("m_speed_max_bytes") == "1" {
		v, perr := strconv.ParseInt(strings.TrimSpace(r.FormValue("speed_max_bytes")), 10, 64)
		if perr != nil {
			s.flashTabRedirect(w, r, "字段 speed_max_bytes 必须是有效整数", "lists", regionKey)
			return
		}
		p.SpeedMaxBytes = &v
	}
	if r.FormValue("m_exclude_colos") == "1" {
		parts := []string{}
		for _, tok := range strings.FieldsFunc(r.FormValue("exclude_colos"), func(r rune) bool {
			return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t'
		}) {
			tok = strings.ToUpper(strings.TrimSpace(tok))
			if tok != "" {
				parts = append(parts, tok)
			}
		}
		p.ExcludeColos = &parts
	}

	p.PostPoolEnabled = parseBoolPtr("m_post_pool_enabled", "post_pool_enabled")
	if p.PostPoolMinMBps, err = parseFloatPtr("m_post_pool_min_mbps", "post_pool_min_mbps"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.AutoBlacklist = parseBoolPtr("m_auto_blacklist", "auto_blacklist")
	if p.BlacklistFailThreshold, err = parseIntPtr("m_blacklist_fail_threshold", "blacklist_fail_threshold"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.BlacklistFailWindowHours, err = parseIntPtr("m_blacklist_fail_window_hours", "blacklist_fail_window_hours"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	p.ExemptEnabled = parseBoolPtr("m_exempt_enabled", "exempt_enabled")
	if p.ExemptMaxLatencyMS, err = parseIntPtr("m_exempt_max_latency_ms", "exempt_max_latency_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	p.BlacklistRetestEnabled = parseBoolPtr("m_blacklist_retest_enabled", "blacklist_retest_enabled")
	if p.BlacklistRetestIntervalHours, err = parseIntPtr("m_blacklist_retest_interval_hours", "blacklist_retest_interval_hours"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	p.ProxyHedgeEnabled = parseBoolPtr("m_proxy_hedge_enabled", "proxy_hedge_enabled")
	if p.ProxyHedgeDelayMS, err = parseIntPtr("m_proxy_hedge_delay_ms", "proxy_hedge_delay_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ProxyHedgeWidth, err = parseIntPtr("m_proxy_hedge_width", "proxy_hedge_width"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ProxyJitterPenaltyWeight, err = parseFloatPtr("m_proxy_jitter_penalty_weight", "proxy_jitter_penalty_weight"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	p.IPSampleMode = parseStrPtr("m_ip_sample_mode", "ip_sample_mode")
	if p.SampleSubnetBits, err = parseIntPtr("m_sample_subnet_bits", "sample_subnet_bits"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.SubnetSampleCount, err = parseIntPtr("m_subnet_sample_count", "subnet_sample_count"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.ScanUnlimitedCandidates = parseBoolPtr("m_scan_unlimited_candidates", "scan_unlimited_candidates")
	if p.ScanTCPTimeoutMS, err = parseIntPtr("m_scan_tcp_timeout_ms", "scan_tcp_timeout_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.ScanFullProbe = parseBoolPtr("m_scan_full_probe", "scan_full_probe")
	if p.MaxIPsPerSubnet, err = parseIntPtr("m_max_ips_per_subnet", "max_ips_per_subnet"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ExemptMaxPoolSize, err = parseIntPtr("m_exempt_max_pool_size", "exempt_max_pool_size"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.ExemptStandbyRefreshInterval = parseStrPtr("m_exempt_standby_refresh_interval", "exempt_standby_refresh_interval")

	// Pool sizing, fault-tolerance & scan scheduling (+12)
	if p.PoolSize, err = parseIntPtr("m_pool_size", "pool_size"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ValidIPCount, err = parseIntPtr("m_valid_ip_count", "valid_ip_count"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.MinHealthyCount, err = parseIntPtr("m_min_healthy_count", "min_healthy_count"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.DialTimeoutMS, err = parseIntPtr("m_dial_timeout_ms", "dial_timeout_ms"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.MaxCandidates, err = parseIntPtr("m_max_candidates", "max_candidates"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.LatencyMonitorIntervalSec, err = parseIntPtr("m_latency_monitor_interval_sec", "latency_monitor_interval_sec"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.ScanIntervalEnabled = parseBoolPtr("m_scan_interval_enabled", "scan_interval_enabled")
	p.ScanInterval = parseStrPtr("m_scan_interval", "scan_interval")
	p.HealthInterval = parseStrPtr("m_health_interval", "health_interval")
	if p.HealthFailures, err = parseIntPtr("m_health_failures", "health_failures"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.RecoveryCooldown = parseStrPtr("m_recovery_cooldown", "recovery_cooldown")
	if p.RecoverySuccesses, err = parseIntPtr("m_recovery_successes", "recovery_successes"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	// Concurrency controls (+9)
	if p.Concurrency, err = parseIntPtr("m_concurrency", "concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ScanProbeConcurrency, err = parseIntPtr("m_scan_probe_concurrency", "scan_probe_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.HealthConcurrencyEnabled = parseBoolPtr("m_health_concurrency_enabled", "health_concurrency_enabled")
	if p.HealthConcurrency, err = parseIntPtr("m_health_concurrency", "health_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	p.RecoveryConcurrencyEnabled = parseBoolPtr("m_recovery_concurrency_enabled", "recovery_concurrency_enabled")
	if p.RecoveryConcurrency, err = parseIntPtr("m_recovery_concurrency", "recovery_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.SpeedTestConcurrency, err = parseIntPtr("m_speed_test_concurrency", "speed_test_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ExemptLatencyConcurrency, err = parseIntPtr("m_exempt_latency_concurrency", "exempt_latency_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.BlacklistRetestConcurrency, err = parseIntPtr("m_blacklist_retest_concurrency", "blacklist_retest_concurrency"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	// Speed test durations & batch caps (+4)
	if p.SpeedTestTimeoutSec, err = parseIntPtr("m_speed_test_timeout_sec", "speed_test_timeout_sec"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.SpeedTestMaxCandidates, err = parseIntPtr("m_speed_test_max_candidates", "speed_test_max_candidates"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.PostPoolTimeoutSec, err = parseIntPtr("m_post_pool_timeout_sec", "post_pool_timeout_sec"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.BlacklistRetestTimeoutSec, err = parseIntPtr("m_blacklist_retest_timeout_sec", "blacklist_retest_timeout_sec"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	// Exempt advanced & cooling eviction (+7)
	p.ExemptDirectPoolEnabled = parseBoolPtr("m_exempt_direct_pool_enabled", "exempt_direct_pool_enabled")
	p.ExemptLatencyFilterEnabled = parseBoolPtr("m_exempt_latency_filter_enabled", "exempt_latency_filter_enabled")
	p.ExemptProbeMode = parseStrPtr("m_exempt_probe_mode", "exempt_probe_mode")
	p.ExemptRecoveryEvictEnabled = parseBoolPtr("m_exempt_recovery_evict_enabled", "exempt_recovery_evict_enabled")
	if p.ExemptRecoveryWindowHours, err = parseIntPtr("m_exempt_recovery_window_hours", "exempt_recovery_window_hours"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ExemptRecoveryMaxRatio, err = parseFloatPtr("m_exempt_recovery_max_ratio", "exempt_recovery_max_ratio"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}
	if p.ExemptRecoveryMinSamples, err = parseIntPtr("m_exempt_recovery_min_samples", "exempt_recovery_min_samples"); err != nil {
		s.flashTabRedirect(w, r, err.Error(), "lists", regionKey)
		return
	}

	saved, err := s.hub.store.setRegionPolicy(regionKey, p, clearToken)
	if err != nil {
		s.flashTabRedirect(w, r, "保存地区统一配置失败："+err.Error(), "lists", regionKey)
		return
	}
	sent := 0
	if saved.Policy != nil && saved.Policy.Enabled {
		sent = s.hub.BroadcastRegionConfig(hubproto.RegionProviderKey(saved.RegionKey, saved.Channel))
	}
	s.notifyAdminState()
	if saved.Policy != nil && saved.Policy.Enabled {
		s.flashTabRedirect(w, r, fmt.Sprintf("地区 %s 统一节点配置已保存（v%d，托管 %d 项），已下发给 %d 台在线节点。", regionKey, saved.Policy.Version, len(saved.Policy.ManagedFieldNames()), sent), "lists", regionKey)
	} else {
		s.flashTabRedirect(w, r, fmt.Sprintf("地区 %s 统一节点配置已保存为停用状态（v%d）。", regionKey, saved.Policy.Version), "lists", regionKey)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) execNodeRemoteGetConfig(ctx context.Context, nodeID string) (map[string]any, int, error) {
	return s.execNodeRemoteGetConfigChannel(ctx, nodeID, "")
}

func (s *Server) execNodeRemoteGetConfigChannel(ctx context.Context, nodeID, channel string) (map[string]any, int, error) {
	nodeID = strings.TrimSpace(nodeID)
	ch := hubproto.NormalizeProvider(channel)
	node, ok := s.hub.store.getNode(nodeID)
	if !ok {
		return nil, http.StatusNotFound, errors.New("节点不存在")
	}
	resp, err := s.hub.CallNodeRPCChannel(ctx, nodeID, ch, "get_config", nil)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	var managed []string
	if node.RegionConfigAllowed() && node.Region.IsSet() {
		managed = s.hub.store.regionManagedFields(hubproto.RegionProviderKey(node.Region.Key(), ch))
	}
	catalog := s.hub.sharedProfilesCatalog()
	availableProfiles := make([]string, 0, len(catalog))
	for _, p := range catalog {
		if hubproto.NormalizeProvider(p.Provider) == ch {
			availableProfiles = append(availableProfiles, p.Name)
		}
	}
	return map[string]any{
		"node_id":             node.NodeID,
		"channel":             ch,
		"device_name":         node.DeviceName,
		"region_label":        node.Region.DisplayLabel(),
		"allow_region_config": node.RegionConfigAllowed(),
		"managed_fields":      managed,
		"available_profiles":  availableProfiles,
		"multi_cdn_capable":     node.HasCapability(hubproto.CapMultiCDN),
		"cloudfront_v6_capable": node.HasCapability(hubproto.CapCloudFrontV6),
		"host_ipv6_ready":       node.HostIPv6Ready,
		"config":                json.RawMessage(resp.Data),
	}, http.StatusOK, nil
}

func (s *Server) execNodeRemoteSetConfig(ctx context.Context, nodeID string, patch map[string]any) (json.RawMessage, int, error) {
	return s.execNodeRemoteSetConfigChannel(ctx, nodeID, "", patch)
}

func (s *Server) execNodeRemoteSetConfigChannel(ctx context.Context, nodeID, channel string, patch map[string]any) (json.RawMessage, int, error) {
	nodeID = strings.TrimSpace(nodeID)
	ch := hubproto.NormalizeProvider(channel)
	node, ok := s.hub.store.getNode(nodeID)
	if !ok {
		return nil, http.StatusNotFound, errors.New("节点不存在")
	}
	// Enforce region-managed field locking when node follows region policy.
	if patch == nil {
		patch = map[string]any{}
	}
	if node.RegionConfigAllowed() && node.Region.IsSet() {
		for _, f := range s.hub.store.regionManagedFields(hubproto.RegionProviderKey(node.Region.Key(), ch)) {
			delete(patch, f)
			if f == "speed_token" {
				delete(patch, "clear_speed_token")
			}
			if f == "speed_warmup_ms" {
				delete(patch, "speed_warmup_secs")
			}
			if f == "probe_mode" {
				delete(patch, "scan_probe_mode")
				delete(patch, "health_probe_mode")
				delete(patch, "recovery_probe_mode")
			}
		}
	}
	resp, err := s.hub.CallNodeRPCChannel(ctx, nodeID, ch, "set_config", patch)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	s.notifyAdminState()
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) execNodeRemoteGetRuntime(ctx context.Context, nodeID string) (json.RawMessage, int, error) {
	return s.execNodeRemoteGetRuntimeChannel(ctx, nodeID, "")
}

func (s *Server) execNodeRemoteGetRuntimeChannel(ctx context.Context, nodeID, channel string) (json.RawMessage, int, error) {
	return s.execNodeRemoteGetRuntimeChannelLog(ctx, nodeID, channel, "")
}

func (s *Server) execNodeRemoteGetRuntimeChannelLog(ctx context.Context, nodeID, channel, logChannel string) (json.RawMessage, int, error) {
	var params any
	if lc := strings.ToLower(strings.TrimSpace(logChannel)); lc != "" {
		params = map[string]string{"log_channel": lc}
	}
	resp, err := s.hub.CallNodeRPCChannel(ctx, strings.TrimSpace(nodeID), channel, "get_runtime", params)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) execNodeRemoteAction(ctx context.Context, nodeID, action string) (json.RawMessage, int, error) {
	return s.execNodeRemoteActionChannel(ctx, nodeID, "", action)
}

func (s *Server) execNodeRemoteActionChannel(ctx context.Context, nodeID, channel, action string) (json.RawMessage, int, error) {
	resp, err := s.hub.CallNodeRPCChannel(ctx, strings.TrimSpace(nodeID), channel, "action", map[string]string{"action": strings.TrimSpace(action)})
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	s.notifyAdminState()
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) execNodeRemoteTestSpeedURL(ctx context.Context, nodeID, channel, speedURL string) (json.RawMessage, int, error) {
	resp, err := s.hub.CallNodeRPCChannel(ctx, strings.TrimSpace(nodeID), channel, "test_speed_url", map[string]string{"url": strings.TrimSpace(speedURL)})
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) handleHubNodeRemoteConfig(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	channel := strings.TrimSpace(r.URL.Query().Get("channel"))
	if r.Method == http.MethodPost {
		var reqBody struct {
			NodeID  string         `json:"node_id"`
			Channel string         `json:"channel"`
			Patch   map[string]any `json:"patch"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求 JSON 无效"})
			return
		}
		if reqBody.NodeID != "" {
			nodeID = strings.TrimSpace(reqBody.NodeID)
		}
		if reqBody.Channel != "" {
			channel = strings.TrimSpace(reqBody.Channel)
		}
		data, code, err := s.execNodeRemoteSetConfigChannel(r.Context(), nodeID, channel, reqBody.Patch)
		if err != nil {
			writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}

	// GET: fetch current sanitized config + region managed field lock list.
	out, code, err := s.execNodeRemoteGetConfigChannel(r.Context(), nodeID, channel)
	if err != nil {
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	out["ok"] = true
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleHubNodeRemoteRuntime(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	channel := strings.TrimSpace(r.URL.Query().Get("channel"))
	logChannel := strings.TrimSpace(r.URL.Query().Get("log_channel"))
	data, code, err := s.execNodeRemoteGetRuntimeChannelLog(r.Context(), nodeID, channel, logChannel)
	if err != nil {
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) execNodeRemoteGetConfigFile(ctx context.Context, nodeID string) (json.RawMessage, int, error) {
	resp, err := s.hub.CallNodeRPC(ctx, strings.TrimSpace(nodeID), "get_config_file", nil)
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) execNodeRemoteSetConfigFile(ctx context.Context, nodeID, configJSON string) (json.RawMessage, int, error) {
	resp, err := s.hub.CallNodeRPC(ctx, strings.TrimSpace(nodeID), "set_config_file", map[string]string{"config_json": configJSON})
	if err != nil {
		return nil, http.StatusBadGateway, err
	}
	if !resp.OK {
		return nil, http.StatusBadRequest, errors.New(resp.Error)
	}
	s.notifyAdminState()
	return json.RawMessage(resp.Data), http.StatusOK, nil
}

func (s *Server) handleHubNodeRemoteConfigFile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			NodeID     string `json:"node_id"`
			ConfigJSON string `json:"config_json"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求 JSON 无效"})
			return
		}
		data, code, err := s.execNodeRemoteSetConfigFile(r.Context(), body.NodeID, body.ConfigJSON)
		if err != nil {
			writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
		return
	}
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	data, code, err := s.execNodeRemoteGetConfigFile(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) handleHubNodeRemoteAction(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID  string `json:"node_id"`
		Channel string `json:"channel"`
		Action  string `json:"action"`
		URL     string `json:"url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求 JSON 无效"})
		return
	}
	var (
		data json.RawMessage
		code int
		err  error
	)
	if strings.TrimSpace(body.Action) == "test_speed_url" {
		data, code, err = s.execNodeRemoteTestSpeedURL(r.Context(), body.NodeID, body.Channel, body.URL)
	} else {
		data, code, err = s.execNodeRemoteActionChannel(r.Context(), body.NodeID, body.Channel, body.Action)
	}
	if err != nil {
		writeJSON(w, code, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}
