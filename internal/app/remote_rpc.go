package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

// RemoteConfigView is the sanitized, editable subset of node configuration exposed over hub WS-RPC.
type RemoteConfigView struct {
	Listen          string   `json:"listen"`
	TargetPort      int      `json:"target_port"`
	IPSources       []string `json:"ip_sources"`
	MaxLatencyMS    int      `json:"max_latency_ms"`
	CheckURL        string   `json:"check_url"`
	ProbeMode       string   `json:"probe_mode"`
	DialTimeoutMS   int      `json:"dial_timeout_ms"`
	ValidIPCount    int      `json:"valid_ip_count"`
	PoolSize        int      `json:"pool_size"`
	MinHealthyCount int      `json:"min_healthy_count"`
	Concurrency     int      `json:"concurrency"`
	ScanIntervalEn  bool     `json:"scan_interval_enabled"`
	ScanInterval    string   `json:"scan_interval"`

	SpeedTestEnabled  bool    `json:"speed_test_enabled"`
	SpeedMode         string  `json:"speed_mode"`
	SpeedURL          string  `json:"speed_url"`
	SpeedTokenSet     bool    `json:"speed_token_set"`
	SpeedStreams      int     `json:"speed_streams"`
	SpeedWarmupMS     int     `json:"speed_warmup_ms"`
	SpeedEarlyStop    bool    `json:"speed_early_stop"`
	SpeedMinMBps      float64 `json:"speed_min_mbps"`
	SpeedTimeoutMS    int     `json:"speed_timeout_ms"`
	SpeedMaxCand      int     `json:"speed_max_candidates"`
	SpeedConcurrency  int     `json:"speed_concurrency"`

	PostPoolEnabled          bool    `json:"post_pool_enabled"`
	PostPoolMinMBps          float64 `json:"post_pool_min_mbps"`
	PostPoolTimeoutMS        int     `json:"post_pool_timeout_ms"`
	AutoBlacklist            bool    `json:"auto_blacklist"`
	BlacklistFailThreshold   int     `json:"blacklist_fail_threshold"`
	BlacklistFailWindowHours int     `json:"blacklist_fail_window_hours"`
	ExemptEnabled            bool    `json:"exempt_enabled"`
	ExemptMaxLatencyMS       int     `json:"exempt_max_latency_ms"`

	BlacklistRetestEnabled       bool `json:"blacklist_retest_enabled"`
	BlacklistRetestIntervalHours int  `json:"blacklist_retest_interval_hours"`

	DNSEnabled    bool   `json:"dns_enabled"`
	DNSRecordName string `json:"dns_record_name"`
}

// RemoteConfigPatch holds editable fields accepted from the management server via WS-RPC.
// Strictly excludes node_hub, web, management, shodan, and cloudflare_dns secrets to prevent lockout.
type RemoteConfigPatch struct {
	IPSources       *[]string `json:"ip_sources,omitempty"`
	MaxLatencyMS    *int      `json:"max_latency_ms,omitempty"`
	CheckURL        *string   `json:"check_url,omitempty"`
	ProbeMode       *string   `json:"probe_mode,omitempty"`
	DialTimeoutMS   *int      `json:"dial_timeout_ms,omitempty"`
	ValidIPCount    *int      `json:"valid_ip_count,omitempty"`
	PoolSize        *int      `json:"pool_size,omitempty"`
	MinHealthyCount *int      `json:"min_healthy_count,omitempty"`
	Concurrency     *int      `json:"concurrency,omitempty"`
	ScanIntervalEn  *bool     `json:"scan_interval_enabled,omitempty"`
	ScanInterval    *string   `json:"scan_interval,omitempty"`

	SpeedTestEnabled *bool    `json:"speed_test_enabled,omitempty"`
	SpeedMode        *string  `json:"speed_mode,omitempty"`
	SpeedURL         *string  `json:"speed_url,omitempty"`
	SpeedToken       *string  `json:"speed_token,omitempty"`
	ClearSpeedToken  bool     `json:"clear_speed_token,omitempty"`
	SpeedStreams     *int     `json:"speed_streams,omitempty"`
	SpeedWarmupMS    *int     `json:"speed_warmup_ms,omitempty"`
	SpeedEarlyStop   *bool    `json:"speed_early_stop,omitempty"`
	SpeedMinMBps     *float64 `json:"speed_min_mbps,omitempty"`
	SpeedTimeoutMS   *int     `json:"speed_timeout_ms,omitempty"`
	SpeedMaxCand     *int     `json:"speed_max_candidates,omitempty"`
	SpeedConcurrency *int     `json:"speed_concurrency,omitempty"`

	PostPoolEnabled          *bool    `json:"post_pool_enabled,omitempty"`
	PostPoolMinMBps          *float64 `json:"post_pool_min_mbps,omitempty"`
	PostPoolTimeoutMS        *int     `json:"post_pool_timeout_ms,omitempty"`
	AutoBlacklist            *bool    `json:"auto_blacklist,omitempty"`
	BlacklistFailThreshold   *int     `json:"blacklist_fail_threshold,omitempty"`
	BlacklistFailWindowHours *int     `json:"blacklist_fail_window_hours,omitempty"`
	ExemptEnabled            *bool    `json:"exempt_enabled,omitempty"`
	ExemptMaxLatencyMS       *int     `json:"exempt_max_latency_ms,omitempty"`

	BlacklistRetestEnabled       *bool `json:"blacklist_retest_enabled,omitempty"`
	BlacklistRetestIntervalHours *int  `json:"blacklist_retest_interval_hours,omitempty"`
}

func buildRemoteConfigView(cfg config.Config) RemoteConfigView {
	return RemoteConfigView{
		Listen:          cfg.Listen,
		TargetPort:      cfg.TargetPort,
		IPSources:       append([]string(nil), cfg.IPSources...),
		MaxLatencyMS:    int(cfg.MaxLatency.Value() / time.Millisecond),
		CheckURL:        cfg.CheckURL,
		ProbeMode:       cfg.ProbeMode,
		DialTimeoutMS:   int(cfg.DialTimeout.Value() / time.Millisecond),
		ValidIPCount:    cfg.ValidIPCount,
		PoolSize:        cfg.PoolSize,
		MinHealthyCount: cfg.MinHealthyCount,
		Concurrency:     cfg.Concurrency,
		ScanIntervalEn:  cfg.ScanIntervalEnabled,
		ScanInterval:    cfg.ScanInterval.Value().String(),

		SpeedTestEnabled: cfg.SpeedTest.Enabled,
		SpeedMode:        cfg.SpeedTest.Mode,
		SpeedURL:         cfg.SpeedTest.URL,
		SpeedTokenSet:    cfg.SpeedTest.Token != "",
		SpeedStreams:     cfg.SpeedTest.Streams,
		SpeedWarmupMS:    int(cfg.SpeedTest.Warmup.Value() / time.Millisecond),
		SpeedEarlyStop:   cfg.SpeedTest.EarlyStop,
		SpeedMinMBps:     cfg.SpeedTest.MinMBps,
		SpeedTimeoutMS:   int(cfg.SpeedTest.Timeout.Value() / time.Millisecond),
		SpeedMaxCand:     cfg.SpeedTest.MaxCandidates,
		SpeedConcurrency: cfg.SpeedTest.Concurrency,

		PostPoolEnabled:          cfg.PostPoolSpeedTest.Enabled,
		PostPoolMinMBps:          cfg.PostPoolSpeedTest.MinMBps,
		PostPoolTimeoutMS:        int(cfg.PostPoolSpeedTest.Timeout.Value() / time.Millisecond),
		AutoBlacklist:            cfg.PostPoolSpeedTest.AutoBlacklist,
		BlacklistFailThreshold:   cfg.PostPoolSpeedTest.BlacklistFailThreshold,
		BlacklistFailWindowHours: int(cfg.PostPoolSpeedTest.BlacklistFailWindow.Value() / time.Hour),
		ExemptEnabled:            cfg.PostPoolSpeedTest.ExemptEnabled,
		ExemptMaxLatencyMS:       int(cfg.PostPoolSpeedTest.ExemptMaxLatency.Value() / time.Millisecond),

		BlacklistRetestEnabled:       cfg.BlacklistSpeedTest.Enabled,
		BlacklistRetestIntervalHours: int(cfg.BlacklistSpeedTest.Interval.Value() / time.Hour),

		DNSEnabled:    cfg.DNS.Enabled,
		DNSRecordName: cfg.DNS.RecordName,
	}
}

func (a *App) applyHubRegionConfig(payload hubproto.RegionConfigSyncPayload) error {
	p := payload.Policy
	if p == nil || !p.Enabled {
		return nil
	}
	a.mu.Lock()
	next := a.cfg
	if p.MaxLatencyMS != nil {
		next.MaxLatency = config.Duration(time.Duration(*p.MaxLatencyMS) * time.Millisecond)
	}
	if p.CheckURL != nil && strings.TrimSpace(*p.CheckURL) != "" {
		next.CheckURL = strings.TrimSpace(*p.CheckURL)
	}
	if p.ProbeMode != nil && strings.TrimSpace(*p.ProbeMode) != "" {
		m := strings.ToLower(strings.TrimSpace(*p.ProbeMode))
		next.ProbeMode = m
		next.ScanProbeMode = m
		next.HealthProbeMode = m
		next.RecoveryProbeMode = m
	}
	if p.SpeedTestEnabled != nil {
		next.SpeedTest.Enabled = *p.SpeedTestEnabled
	}
	if p.SpeedMode != nil && strings.TrimSpace(*p.SpeedMode) != "" {
		next.SpeedTest.Mode = strings.ToLower(strings.TrimSpace(*p.SpeedMode))
	}
	if p.SpeedURL != nil && strings.TrimSpace(*p.SpeedURL) != "" {
		next.SpeedTest.URL = strings.TrimSpace(*p.SpeedURL)
	}
	if p.SpeedToken != nil {
		next.SpeedTest.Token = *p.SpeedToken
	}
	if p.SpeedStreams != nil {
		next.SpeedTest.Streams = *p.SpeedStreams
	}
	if p.SpeedWarmupMS != nil {
		next.SpeedTest.Warmup = config.Duration(time.Duration(*p.SpeedWarmupMS) * time.Millisecond)
	}
	if p.SpeedEarlyStop != nil {
		next.SpeedTest.EarlyStop = *p.SpeedEarlyStop
	}
	if p.SpeedMinMBps != nil {
		next.SpeedTest.MinMBps = *p.SpeedMinMBps
	}
	if p.PostPoolEnabled != nil {
		next.PostPoolSpeedTest.Enabled = *p.PostPoolEnabled
	}
	if p.PostPoolMinMBps != nil {
		next.PostPoolSpeedTest.MinMBps = *p.PostPoolMinMBps
	}
	if p.AutoBlacklist != nil {
		next.PostPoolSpeedTest.AutoBlacklist = *p.AutoBlacklist
	}
	if p.BlacklistFailThreshold != nil {
		next.PostPoolSpeedTest.BlacklistFailThreshold = *p.BlacklistFailThreshold
	}
	if p.BlacklistFailWindowHours != nil {
		next.PostPoolSpeedTest.BlacklistFailWindow = config.Duration(time.Duration(*p.BlacklistFailWindowHours) * time.Hour)
	}
	if p.ExemptEnabled != nil {
		next.PostPoolSpeedTest.ExemptEnabled = *p.ExemptEnabled
	}
	if p.ExemptMaxLatencyMS != nil {
		next.PostPoolSpeedTest.ExemptMaxLatency = config.Duration(time.Duration(*p.ExemptMaxLatencyMS) * time.Millisecond)
	}
	if p.BlacklistRetestEnabled != nil {
		next.BlacklistSpeedTest.Enabled = *p.BlacklistRetestEnabled
	}
	if p.BlacklistRetestIntervalHours != nil {
		next.BlacklistSpeedTest.Interval = config.Duration(time.Duration(*p.BlacklistRetestIntervalHours) * time.Hour)
	}
	a.mu.Unlock()

	if err := next.Validate(); err != nil {
		return fmt.Errorf("地区统一配置校验未通过: %w", err)
	}
	if a.configPath != "" {
		if err := config.Save(a.configPath, next); err != nil {
			return fmt.Errorf("写入配置失败: %w", err)
		}
	}
	a.mu.Lock()
	// Re-preserve any concurrent token/list changes that shouldn't be clobbered.
	next.IPBlacklist = a.cfg.IPBlacklist
	next.PostPoolSpeedTest.ExemptList = a.cfg.PostPoolSpeedTest.ExemptList
	next.PostPoolSpeedTest.ForceTestList = a.cfg.PostPoolSpeedTest.ForceTestList
	next.NodeHub.NodeToken = a.cfg.NodeHub.NodeToken
	a.cfg = next
	a.scanner = scanner.New(next, a.logger)
	a.mu.Unlock()
	a.broadcastState()
	a.logger.Info("已应用管理端地区统一节点配置", "region", payload.RegionKey, "version", p.Version, "managed", p.ManagedFieldNames())
	return nil
}

func (a *App) applyRemoteConfigPatch(patch RemoteConfigPatch) error {
	a.mu.Lock()
	next := a.cfg
	a.mu.Unlock()

	if patch.IPSources != nil {
		cleaned := make([]string, 0, len(*patch.IPSources))
		for _, s := range *patch.IPSources {
			s = strings.TrimSpace(s)
			if s != "" {
				cleaned = append(cleaned, s)
			}
		}
		next.IPSources = cleaned
	}
	if patch.MaxLatencyMS != nil {
		next.MaxLatency = config.Duration(time.Duration(*patch.MaxLatencyMS) * time.Millisecond)
	}
	if patch.CheckURL != nil && strings.TrimSpace(*patch.CheckURL) != "" {
		next.CheckURL = strings.TrimSpace(*patch.CheckURL)
	}
	if patch.ProbeMode != nil && strings.TrimSpace(*patch.ProbeMode) != "" {
		m := strings.ToLower(strings.TrimSpace(*patch.ProbeMode))
		next.ProbeMode = m
		next.ScanProbeMode = m
		next.HealthProbeMode = m
		next.RecoveryProbeMode = m
	}
	if patch.DialTimeoutMS != nil {
		next.DialTimeout = config.Duration(time.Duration(*patch.DialTimeoutMS) * time.Millisecond)
	}
	if patch.ValidIPCount != nil {
		next.ValidIPCount = *patch.ValidIPCount
	}
	if patch.PoolSize != nil {
		next.PoolSize = *patch.PoolSize
	}
	if patch.MinHealthyCount != nil {
		next.MinHealthyCount = *patch.MinHealthyCount
	}
	if patch.Concurrency != nil {
		next.Concurrency = *patch.Concurrency
	}
	if patch.ScanIntervalEn != nil {
		next.ScanIntervalEnabled = *patch.ScanIntervalEn
	}
	if patch.ScanInterval != nil && strings.TrimSpace(*patch.ScanInterval) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*patch.ScanInterval))
		if err != nil {
			return fmt.Errorf("无效的扫描间隔: %w", err)
		}
		next.ScanInterval = config.Duration(dur)
	}
	if patch.SpeedTestEnabled != nil {
		next.SpeedTest.Enabled = *patch.SpeedTestEnabled
	}
	if patch.SpeedMode != nil && strings.TrimSpace(*patch.SpeedMode) != "" {
		next.SpeedTest.Mode = strings.ToLower(strings.TrimSpace(*patch.SpeedMode))
	}
	if patch.SpeedURL != nil && strings.TrimSpace(*patch.SpeedURL) != "" {
		next.SpeedTest.URL = strings.TrimSpace(*patch.SpeedURL)
	}
	if patch.ClearSpeedToken {
		next.SpeedTest.Token = ""
	} else if patch.SpeedToken != nil && strings.TrimSpace(*patch.SpeedToken) != "" {
		next.SpeedTest.Token = strings.TrimSpace(*patch.SpeedToken)
	}
	if patch.SpeedStreams != nil {
		next.SpeedTest.Streams = *patch.SpeedStreams
	}
	if patch.SpeedWarmupMS != nil {
		next.SpeedTest.Warmup = config.Duration(time.Duration(*patch.SpeedWarmupMS) * time.Millisecond)
	}
	if patch.SpeedEarlyStop != nil {
		next.SpeedTest.EarlyStop = *patch.SpeedEarlyStop
	}
	if patch.SpeedMinMBps != nil {
		next.SpeedTest.MinMBps = *patch.SpeedMinMBps
	}
	if patch.SpeedTimeoutMS != nil {
		next.SpeedTest.Timeout = config.Duration(time.Duration(*patch.SpeedTimeoutMS) * time.Millisecond)
	}
	if patch.SpeedMaxCand != nil {
		next.SpeedTest.MaxCandidates = *patch.SpeedMaxCand
	}
	if patch.SpeedConcurrency != nil {
		next.SpeedTest.Concurrency = *patch.SpeedConcurrency
	}
	if patch.PostPoolEnabled != nil {
		next.PostPoolSpeedTest.Enabled = *patch.PostPoolEnabled
	}
	if patch.PostPoolMinMBps != nil {
		next.PostPoolSpeedTest.MinMBps = *patch.PostPoolMinMBps
	}
	if patch.PostPoolTimeoutMS != nil {
		next.PostPoolSpeedTest.Timeout = config.Duration(time.Duration(*patch.PostPoolTimeoutMS) * time.Millisecond)
	}
	if patch.AutoBlacklist != nil {
		next.PostPoolSpeedTest.AutoBlacklist = *patch.AutoBlacklist
	}
	if patch.BlacklistFailThreshold != nil {
		next.PostPoolSpeedTest.BlacklistFailThreshold = *patch.BlacklistFailThreshold
	}
	if patch.BlacklistFailWindowHours != nil {
		next.PostPoolSpeedTest.BlacklistFailWindow = config.Duration(time.Duration(*patch.BlacklistFailWindowHours) * time.Hour)
	}
	if patch.ExemptEnabled != nil {
		next.PostPoolSpeedTest.ExemptEnabled = *patch.ExemptEnabled
	}
	if patch.ExemptMaxLatencyMS != nil {
		next.PostPoolSpeedTest.ExemptMaxLatency = config.Duration(time.Duration(*patch.ExemptMaxLatencyMS) * time.Millisecond)
	}
	if patch.BlacklistRetestEnabled != nil {
		next.BlacklistSpeedTest.Enabled = *patch.BlacklistRetestEnabled
	}
	if patch.BlacklistRetestIntervalHours != nil {
		next.BlacklistSpeedTest.Interval = config.Duration(time.Duration(*patch.BlacklistRetestIntervalHours) * time.Hour)
	}

	if err := next.Validate(); err != nil {
		return err
	}
	if a.configPath != "" {
		if err := config.Save(a.configPath, next); err != nil {
			return err
		}
	}
	a.mu.Lock()
	next.IPBlacklist = a.cfg.IPBlacklist
	next.PostPoolSpeedTest.ExemptList = a.cfg.PostPoolSpeedTest.ExemptList
	next.PostPoolSpeedTest.ForceTestList = a.cfg.PostPoolSpeedTest.ForceTestList
	next.NodeHub.NodeToken = a.cfg.NodeHub.NodeToken
	a.cfg = next
	a.scanner = scanner.New(next, a.logger)
	a.mu.Unlock()
	if a.hubClient != nil {
		a.hubClient.NotifyProfileUpdate()
	}
	a.broadcastState()
	a.logger.Info("已通过管理端远程更新节点配置")
	return nil
}

func (a *App) handleHubNodeRPC(ctx context.Context, req hubproto.NodeRPCRequestPayload) hubproto.NodeRPCResponsePayload {
	replyOK := func(data any) hubproto.NodeRPCResponsePayload {
		raw, err := json.Marshal(data)
		if err != nil {
			return hubproto.NodeRPCResponsePayload{OK: false, Error: err.Error()}
		}
		return hubproto.NodeRPCResponsePayload{OK: true, Data: raw}
	}
	replyErr := func(err error) hubproto.NodeRPCResponsePayload {
		return hubproto.NodeRPCResponsePayload{OK: false, Error: err.Error()}
	}

	switch req.Method {
	case "get_config":
		a.mu.Lock()
		cfg := a.cfg
		a.mu.Unlock()
		return replyOK(buildRemoteConfigView(cfg))

	case "set_config":
		var patch RemoteConfigPatch
		if err := json.Unmarshal(req.Params, &patch); err != nil {
			return replyErr(fmt.Errorf("解析远程配置参数失败: %w", err))
		}
		if err := a.applyRemoteConfigPatch(patch); err != nil {
			return replyErr(err)
		}
		a.mu.Lock()
		cfg := a.cfg
		a.mu.Unlock()
		return replyOK(map[string]any{
			"message": "配置已保存并生效",
			"config":  buildRemoteConfigView(cfg),
		})

	case "get_runtime":
		a.mu.Lock()
		st := a.state
		paused := a.scanPaused
		recCount := len(a.recovery)
		a.mu.Unlock()
		proxyEnabled := true
		if a.proxy != nil {
			proxyEnabled = a.proxy.Enabled()
		}
		targets := st.Targets
		if len(targets) > 50 {
			targets = targets[:50]
		}
		logs := readRecentNodeLogs(ctx, 100)
		return replyOK(map[string]any{
			"status":          st.Status,
			"primary_ip":      st.PrimaryIP,
			"listen":          st.Listen,
			"max_latency":     st.MaxLatency,
			"scan_paused":     paused,
			"proxy_enabled":   proxyEnabled,
			"targets_total":   len(st.Targets),
			"targets":         targets,
			"recovery_count":  recCount,
			"scan":            st.Scan,
			"post_pool_speed": st.PostPoolSpeed,
			"dns":             st.DNS,
			"logs":            logs,
		})

	case "action":
		var params struct {
			Action string `json:"action"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return replyErr(err)
		}
		switch strings.TrimSpace(params.Action) {
		case "scan":
			go func() {
				sctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
				defer cancel()
				if err := a.rescan(sctx, "remote_hub"); err != nil && !errors.Is(err, errScanInProgress) && !errors.Is(err, errScanPaused) {
					a.logger.Warn("管理端远程触发扫描失败", "error", err)
				}
			}()
			return replyOK(map[string]string{"message": "已触发节点重新扫描"})
		case "toggle_pause":
			paused := a.ToggleScanPause()
			a.broadcastState()
			msg := "已恢复节点定时扫描"
			if paused {
				msg = "已暂停节点扫描（TCP 转发和健康检查继续运行）"
			}
			return replyOK(map[string]any{"message": msg, "scan_paused": paused})
		case "toggle_proxy":
			if a.proxy == nil {
				return replyErr(errors.New("转发服务未初始化"))
			}
			en := a.proxy.Toggle()
			a.broadcastState()
			msg := "已暂停节点 TCP 转发"
			if en {
				msg = "已恢复节点 TCP 转发"
			}
			return replyOK(map[string]any{"message": msg, "proxy_enabled": en})
		case "restart":
			requestPath := "/var/lib/cfnat/restart-request"
			data := []byte(time.Now().UTC().Format(time.RFC3339Nano) + "\n")
			if err := os.WriteFile(requestPath, data, 0o640); err != nil {
				return replyErr(fmt.Errorf("提交重启请求失败: %w", err))
			}
			return replyOK(map[string]string{"message": "已提交重启请求，节点将在数秒内重启"})
		default:
			return replyErr(fmt.Errorf("不支持的远程操作: %s", params.Action))
		}

	default:
		return replyErr(fmt.Errorf("未知 RPC 方法: %s", req.Method))
	}
}

func readRecentNodeLogs(ctx context.Context, lines int) []string {
	if lines <= 0 || lines > 200 {
		lines = 100
	}
	var out []byte
	var err error
	if _, lookErr := exec.LookPath("journalctl"); lookErr == nil {
		cmd := exec.CommandContext(ctx, "journalctl", "-u", "cfnat", "-n", fmt.Sprintf("%d", lines), "--no-pager", "-o", "short-iso")
		out, err = cmd.CombinedOutput()
	} else if _, lookErr := exec.LookPath("logread"); lookErr == nil {
		cmd := exec.CommandContext(ctx, "logread", "-l", fmt.Sprintf("%d", lines))
		out, err = cmd.CombinedOutput()
	} else {
		return []string{"未找到 journalctl 或 logread，无法读取日志"}
	}
	if err != nil && len(out) == 0 {
		return []string{"读取日志失败: " + err.Error()}
	}
	rawLines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(rawLines) > lines {
		rawLines = rawLines[len(rawLines)-lines:]
	}
	return rawLines
}
