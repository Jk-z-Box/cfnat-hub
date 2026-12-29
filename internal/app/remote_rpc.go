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
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const redactedSecretPlaceholder = "__REDACTED_KEEP__"

// RemoteConfigView is the sanitized, editable subset of node configuration exposed over hub WS-RPC.
// Strictly excludes Web/Management/Shodan/DNS credentials and node_hub tokens.
type RemoteConfigView struct {
	SchemaVersion int    `json:"schema_version"`
	Channel       string `json:"channel"`
	Enabled       bool   `json:"enabled"`

	Listen           string   `json:"listen"`
	TargetPort       int      `json:"target_port"`
	IPSources        []string `json:"ip_sources"`
	SelectedProfiles []string `json:"selected_profiles"`
	HubSyncLists     bool     `json:"hub_sync_lists"`
	RegionSet        bool     `json:"region_set"`
	Colos            []string `json:"colos"`
	ExcludeColos     []string `json:"exclude_colos"`

	MaxLatencyMS               int     `json:"max_latency_ms"`
	HealthLatencyMultiplier    float64 `json:"health_latency_multiplier"`
	AvailabilityCheckEnabled   bool   `json:"availability_check_enabled"`
	CheckURL                   string `json:"check_url"`
	ExpectedStatus             int    `json:"expected_status"`
	ProbeMode                  string `json:"probe_mode"`
	ScanProbeMode              string `json:"scan_probe_mode"`
	HealthProbeMode            string `json:"health_probe_mode"`
	RecoveryProbeMode          string `json:"recovery_probe_mode"`
	ScanProbeConcurrency       int    `json:"scan_probe_concurrency"`
	HealthConcurrencyEnabled   bool   `json:"health_concurrency_enabled"`
	HealthConcurrency          int    `json:"health_concurrency"`
	RecoveryConcurrencyEnabled bool   `json:"recovery_concurrency_enabled"`
	RecoveryConcurrency        int    `json:"recovery_concurrency"`
	LatencyMonitorIntervalSecs int    `json:"latency_monitor_interval_secs"`
	IPSampleMode               string `json:"ip_sample_mode"`
	SampleSubnetBits           int    `json:"sample_subnet_bits"`
	SubnetSampleCount          int    `json:"subnet_sample_count"`
	ScanUnlimitedCandidates    bool   `json:"scan_unlimited_candidates"`
	ScanTCPTimeoutMS           int    `json:"scan_tcp_timeout_ms"`
	ScanFullProbe              bool   `json:"scan_full_probe"`
	MaxIPsPerSubnet            int    `json:"max_ips_per_subnet"`
	MaxCandidates              int    `json:"max_candidates"`
	DialTimeoutMS              int    `json:"dial_timeout_ms"`
	ValidIPCount               int    `json:"valid_ip_count"`
	PoolSize                   int    `json:"pool_size"`
	MinHealthyCount            int    `json:"min_healthy_count"`
	Concurrency                int    `json:"concurrency"`
	ScanIntervalEn             bool   `json:"scan_interval_enabled"`
	ScanInterval               string `json:"scan_interval"`
	HealthInterval             string `json:"health_interval"`
	HealthFailures             int    `json:"health_failures"`
	RecoveryCooldown           string `json:"recovery_cooldown"`
	RecoverySuccesses          int    `json:"recovery_successes"`

	SpeedTestEnabled bool    `json:"speed_test_enabled"`
	SpeedMode        string  `json:"speed_mode"`
	SpeedURL         string  `json:"speed_url"`
	SpeedTokenSet    bool    `json:"speed_token_set"`
	SpeedMaxBytes    int64   `json:"speed_max_bytes"`
	SpeedStreams     int     `json:"speed_streams"`
	SpeedWarmupMS    int     `json:"speed_warmup_ms"`
	SpeedWarmupSecs  float64 `json:"speed_warmup_secs"`
	SpeedEarlyStop   bool    `json:"speed_early_stop"`
	SpeedMinMBps     float64 `json:"speed_min_mbps"`
	SpeedTimeoutMS   int     `json:"speed_timeout_ms"`
	SpeedTimeoutSecs int     `json:"speed_timeout_secs"`
	SpeedMaxCand     int     `json:"speed_max_candidates"`
	SpeedConcurrency int     `json:"speed_concurrency"`

	PostPoolEnabled            bool    `json:"post_pool_enabled"`
	PostPoolMinMBps            float64 `json:"post_pool_min_mbps"`
	PostPoolTimeoutMS          int     `json:"post_pool_timeout_ms"`
	PostPoolTimeoutSecs        int     `json:"post_pool_timeout_secs"`
	AutoBlacklist              bool    `json:"auto_blacklist"`
	BlacklistFailThreshold     int     `json:"blacklist_fail_threshold"`
	BlacklistFailWindowHours   int     `json:"blacklist_fail_window_hours"`
	ExemptEnabled              bool    `json:"exempt_enabled"`
	ExemptDirectPoolEnabled    bool    `json:"exempt_direct_pool_enabled"`
	ExemptLatencyFilterEnabled bool    `json:"exempt_latency_filter_enabled"`
	ExemptMaxLatencyMS         int     `json:"exempt_max_latency_ms"`
	ExemptProbeMode            string  `json:"exempt_probe_mode"`
	ExemptLatencyConcurrency   int     `json:"exempt_latency_concurrency"`
	ExemptRecoveryEvictEnabled bool    `json:"exempt_recovery_evict_enabled"`
	ExemptRecoveryWindowHours  int     `json:"exempt_recovery_window_hours"`
	ExemptRecoveryMaxRatio     float64 `json:"exempt_recovery_max_ratio"`
	ExemptRecoveryMinSamples     int     `json:"exempt_recovery_min_samples"`
	ExemptMaxPoolSize            int     `json:"exempt_max_pool_size"`
	ExemptStandbyRefreshInterval string  `json:"exempt_standby_refresh_interval"`

	BlacklistRetestEnabled       bool `json:"blacklist_retest_enabled"`
	BlacklistRetestIntervalHours int  `json:"blacklist_retest_interval_hours"`
	BlacklistRetestConcurrency   int  `json:"blacklist_retest_concurrency"`
	BlacklistRetestTimeoutSecs   int  `json:"blacklist_retest_timeout_secs"`

	ProxyHedgeEnabled        bool    `json:"proxy_hedge_enabled"`
	ProxyHedgeDelayMS        int     `json:"proxy_hedge_delay_ms"`
	ProxyHedgeWidth          int     `json:"proxy_hedge_width"`
	ProxyJitterPenaltyWeight float64 `json:"proxy_jitter_penalty_weight"`

	BlacklistCount int      `json:"blacklist_count"`
	ForceTestCount int      `json:"force_test_count"`
	ExemptCount    int      `json:"exempt_count"`
	IPBlacklist    []string `json:"ip_blacklist,omitempty"`
	ForceTestList  []string `json:"force_test_list,omitempty"`
	ExemptList     []string `json:"exempt_list,omitempty"`

	DNSEnabled             bool     `json:"dns_enabled"`
	DNSZoneID              string   `json:"dns_zone_id"`
	DNSRecordName          string   `json:"dns_record_name"`
	DNSRecordType          string   `json:"dns_record_type"`
	DNSSyncCount           int      `json:"dns_sync_count"`
	DNSTTL                 int      `json:"dns_ttl"`
	DNSTokenEnv            string   `json:"dns_token_env"`
	DNSMarker              string   `json:"dns_marker"`
	DNSLatencySyncEnabled  bool     `json:"dns_latency_sync_enabled"`
	DNSLatencySyncInterval string   `json:"dns_latency_sync_interval"`
	DNSSynced              bool     `json:"dns_synced"`
	DNSSyncedIPs           []string `json:"dns_synced_ips,omitempty"`
	DNSLastError           string   `json:"dns_last_error,omitempty"`
}

// RemoteConfigPatch holds editable fields accepted from the management server via WS-RPC.
// Strictly excludes node_hub credentials/region, web, management, shodan, and cloudflare_dns.
type RemoteConfigPatch struct {
	Enabled          *bool     `json:"enabled,omitempty"`
	Listen           *string   `json:"listen,omitempty"`
	TargetPort       *int      `json:"target_port,omitempty"`
	IPSources        *[]string `json:"ip_sources,omitempty"`
	SelectedProfiles *[]string `json:"selected_profiles,omitempty"`
	Colos            *[]string `json:"colos,omitempty"`
	ExcludeColos     *[]string `json:"exclude_colos,omitempty"`

	MaxLatencyMS               *int     `json:"max_latency_ms,omitempty"`
	HealthLatencyMultiplier    *float64 `json:"health_latency_multiplier,omitempty"`
	AvailabilityCheckEnabled   *bool   `json:"availability_check_enabled,omitempty"`
	CheckURL                   *string `json:"check_url,omitempty"`
	ExpectedStatus             *int    `json:"expected_status,omitempty"`
	ProbeMode                  *string `json:"probe_mode,omitempty"`
	ScanProbeMode              *string `json:"scan_probe_mode,omitempty"`
	HealthProbeMode            *string `json:"health_probe_mode,omitempty"`
	RecoveryProbeMode          *string `json:"recovery_probe_mode,omitempty"`
	ScanProbeConcurrency       *int    `json:"scan_probe_concurrency,omitempty"`
	HealthConcurrencyEnabled   *bool   `json:"health_concurrency_enabled,omitempty"`
	HealthConcurrency          *int    `json:"health_concurrency,omitempty"`
	RecoveryConcurrencyEnabled *bool   `json:"recovery_concurrency_enabled,omitempty"`
	RecoveryConcurrency        *int    `json:"recovery_concurrency,omitempty"`
	LatencyMonitorIntervalSecs *int    `json:"latency_monitor_interval_secs,omitempty"`
	IPSampleMode               *string `json:"ip_sample_mode,omitempty"`
	SampleSubnetBits           *int    `json:"sample_subnet_bits,omitempty"`
	SubnetSampleCount          *int    `json:"subnet_sample_count,omitempty"`
	ScanUnlimitedCandidates    *bool   `json:"scan_unlimited_candidates,omitempty"`
	ScanTCPTimeoutMS           *int    `json:"scan_tcp_timeout_ms,omitempty"`
	ScanFullProbe              *bool   `json:"scan_full_probe,omitempty"`
	MaxIPsPerSubnet            *int    `json:"max_ips_per_subnet,omitempty"`
	MaxCandidates              *int    `json:"max_candidates,omitempty"`
	DialTimeoutMS              *int    `json:"dial_timeout_ms,omitempty"`
	ValidIPCount               *int    `json:"valid_ip_count,omitempty"`
	PoolSize                   *int    `json:"pool_size,omitempty"`
	MinHealthyCount            *int    `json:"min_healthy_count,omitempty"`
	Concurrency                *int    `json:"concurrency,omitempty"`
	ScanIntervalEn             *bool   `json:"scan_interval_enabled,omitempty"`
	ScanInterval               *string `json:"scan_interval,omitempty"`
	HealthInterval             *string `json:"health_interval,omitempty"`
	HealthFailures             *int    `json:"health_failures,omitempty"`
	RecoveryCooldown           *string `json:"recovery_cooldown,omitempty"`
	RecoverySuccesses          *int    `json:"recovery_successes,omitempty"`

	SpeedTestEnabled *bool    `json:"speed_test_enabled,omitempty"`
	SpeedMode        *string  `json:"speed_mode,omitempty"`
	SpeedURL         *string  `json:"speed_url,omitempty"`
	SpeedToken       *string  `json:"speed_token,omitempty"`
	ClearSpeedToken  bool     `json:"clear_speed_token,omitempty"`
	SpeedMaxBytes    *int64   `json:"speed_max_bytes,omitempty"`
	SpeedStreams     *int     `json:"speed_streams,omitempty"`
	SpeedWarmupMS    *int     `json:"speed_warmup_ms,omitempty"`
	SpeedWarmupSecs  *float64 `json:"speed_warmup_secs,omitempty"`
	SpeedEarlyStop   *bool    `json:"speed_early_stop,omitempty"`
	SpeedMinMBps     *float64 `json:"speed_min_mbps,omitempty"`
	SpeedTimeoutMS   *int     `json:"speed_timeout_ms,omitempty"`
	SpeedTimeoutSecs *int     `json:"speed_timeout_secs,omitempty"`
	SpeedMaxCand     *int     `json:"speed_max_candidates,omitempty"`
	SpeedConcurrency *int     `json:"speed_concurrency,omitempty"`

	PostPoolEnabled            *bool    `json:"post_pool_enabled,omitempty"`
	PostPoolMinMBps            *float64 `json:"post_pool_min_mbps,omitempty"`
	PostPoolTimeoutMS          *int     `json:"post_pool_timeout_ms,omitempty"`
	PostPoolTimeoutSecs        *int     `json:"post_pool_timeout_secs,omitempty"`
	AutoBlacklist              *bool    `json:"auto_blacklist,omitempty"`
	BlacklistFailThreshold     *int     `json:"blacklist_fail_threshold,omitempty"`
	BlacklistFailWindowHours   *int     `json:"blacklist_fail_window_hours,omitempty"`
	ExemptEnabled              *bool    `json:"exempt_enabled,omitempty"`
	ExemptDirectPoolEnabled    *bool    `json:"exempt_direct_pool_enabled,omitempty"`
	ExemptLatencyFilterEnabled *bool    `json:"exempt_latency_filter_enabled,omitempty"`
	ExemptMaxLatencyMS         *int     `json:"exempt_max_latency_ms,omitempty"`
	ExemptProbeMode            *string  `json:"exempt_probe_mode,omitempty"`
	ExemptLatencyConcurrency   *int     `json:"exempt_latency_concurrency,omitempty"`
	ExemptRecoveryEvictEnabled *bool    `json:"exempt_recovery_evict_enabled,omitempty"`
	ExemptRecoveryWindowHours  *int     `json:"exempt_recovery_window_hours,omitempty"`
	ExemptRecoveryMaxRatio     *float64 `json:"exempt_recovery_max_ratio,omitempty"`
	ExemptRecoveryMinSamples     *int     `json:"exempt_recovery_min_samples,omitempty"`
	ExemptMaxPoolSize            *int     `json:"exempt_max_pool_size,omitempty"`
	ExemptStandbyRefreshInterval *string  `json:"exempt_standby_refresh_interval,omitempty"`

	BlacklistRetestEnabled       *bool `json:"blacklist_retest_enabled,omitempty"`
	BlacklistRetestIntervalHours *int  `json:"blacklist_retest_interval_hours,omitempty"`
	BlacklistRetestConcurrency   *int  `json:"blacklist_retest_concurrency,omitempty"`
	BlacklistRetestTimeoutSecs   *int  `json:"blacklist_retest_timeout_secs,omitempty"`

	ProxyHedgeEnabled        *bool    `json:"proxy_hedge_enabled,omitempty"`
	ProxyHedgeDelayMS        *int     `json:"proxy_hedge_delay_ms,omitempty"`
	ProxyHedgeWidth          *int     `json:"proxy_hedge_width,omitempty"`
	ProxyJitterPenaltyWeight *float64 `json:"proxy_jitter_penalty_weight,omitempty"`

	IPBlacklist   *[]string `json:"ip_blacklist,omitempty"`
	ForceTestList *[]string `json:"force_test_list,omitempty"`
	ExemptList    *[]string `json:"exempt_list,omitempty"`

	DNSEnabled             *bool   `json:"dns_enabled,omitempty"`
	DNSZoneID              *string `json:"dns_zone_id,omitempty"`
	DNSRecordName          *string `json:"dns_record_name,omitempty"`
	DNSRecordType          *string `json:"dns_record_type,omitempty"`
	DNSSyncCount           *int    `json:"dns_sync_count,omitempty"`
	DNSTTL                 *int    `json:"dns_ttl,omitempty"`
	DNSTokenEnv            *string `json:"dns_token_env,omitempty"`
	DNSMarker              *string `json:"dns_marker,omitempty"`
	DNSLatencySyncEnabled  *bool   `json:"dns_latency_sync_enabled,omitempty"`
	DNSLatencySyncInterval *string `json:"dns_latency_sync_interval,omitempty"`
}

func buildRemoteConfigView(cfg config.Config) RemoteConfigView {
	return buildRemoteConfigViewOpts(cfg, false)
}

func buildRemoteConfigViewOpts(cfg config.Config, includeSyncedLists bool) RemoteConfigView {
	ch := hubproto.NormalizeProvider(cfg.Provider)
	regionSet := cfg.NodeHub.Region.IsSet()
	syncLists := cfg.NodeHub.SyncLists
	view := RemoteConfigView{
		SchemaVersion:    5,
		Channel:          ch,
		Enabled:          cfg.ChannelEnabled(ch),
		Listen:           cfg.Listen,
		TargetPort:       cfg.TargetPort,
		IPSources:        append([]string(nil), cfg.IPSources...),
		SelectedProfiles: append([]string(nil), cfg.NodeHub.SelectedProfiles...),
		HubSyncLists:     syncLists,
		RegionSet:        regionSet,
		Colos:            append([]string(nil), cfg.Colos...),
		ExcludeColos:     append([]string(nil), cfg.ExcludeColos...),

		MaxLatencyMS:               int(cfg.MaxLatency.Value() / time.Millisecond),
		HealthLatencyMultiplier:    cfg.HealthLatencyMultiplier,
		AvailabilityCheckEnabled:   cfg.AvailabilityCheckEnabled,
		CheckURL:                   cfg.CheckURL,
		ExpectedStatus:             cfg.ExpectedStatus,
		ProbeMode:                  cfg.ProbeMode,
		ScanProbeMode:              cfg.ScanProbeMode,
		HealthProbeMode:            cfg.HealthProbeMode,
		RecoveryProbeMode:          cfg.RecoveryProbeMode,
		ScanProbeConcurrency:       cfg.ScanProbeConcurrency,
		HealthConcurrencyEnabled:   cfg.HealthConcurrencyEnabled,
		HealthConcurrency:          cfg.HealthConcurrency,
		RecoveryConcurrencyEnabled: cfg.RecoveryConcurrencyEnabled,
		RecoveryConcurrency:        cfg.RecoveryConcurrency,
		LatencyMonitorIntervalSecs: int(cfg.LatencyMonitorInterval.Value() / time.Second),
		IPSampleMode:               config.NormalizeSampleMode(cfg.IPSampleMode, cfg.Provider),
		SampleSubnetBits: func() int {
			if cfg.IPVersion == 6 {
				if cfg.SampleSubnetBits >= 32 && cfg.SampleSubnetBits <= 64 {
					return cfg.SampleSubnetBits
				}
				return 48
			}
			if cfg.SampleSubnetBits >= 16 && cfg.SampleSubnetBits <= 32 {
				return cfg.SampleSubnetBits
			}
			return 24
		}(),
		SubnetSampleCount: func() int {
			if cfg.SubnetSampleCount >= 1 && cfg.SubnetSampleCount <= 16 {
				return cfg.SubnetSampleCount
			}
			return 1
		}(),
		ScanUnlimitedCandidates:    cfg.ScanUnlimitedCandidates,
		ScanTCPTimeoutMS:           cfg.ScanTCPTimeoutMS,
		ScanFullProbe:              cfg.ScanFullProbe,
		MaxIPsPerSubnet:            cfg.MaxIPsPerSubnet,
		MaxCandidates:              cfg.MaxCandidates,
		DialTimeoutMS:              int(cfg.DialTimeout.Value() / time.Millisecond),
		ValidIPCount:               cfg.ValidIPCount,
		PoolSize:                   cfg.PoolSize,
		MinHealthyCount:            cfg.MinHealthyCount,
		Concurrency:                cfg.Concurrency,
		ScanIntervalEn:             cfg.ScanIntervalEnabled,
		ScanInterval:               cfg.ScanInterval.Value().String(),
		HealthInterval:             cfg.HealthInterval.Value().String(),
		HealthFailures:             cfg.HealthFailures,
		RecoveryCooldown:           cfg.RecoveryCooldown.Value().String(),
		RecoverySuccesses:          cfg.RecoverySuccesses,

		SpeedTestEnabled: cfg.SpeedTest.Enabled,
		SpeedMode:        cfg.SpeedTest.Mode,
		SpeedURL:         cfg.SpeedTest.URL,
		SpeedTokenSet:    cfg.SpeedTest.Token != "",
		SpeedMaxBytes:    cfg.SpeedTest.MaxBytes,
		SpeedStreams:     cfg.SpeedTest.Streams,
		SpeedWarmupMS:    int(cfg.SpeedTest.Warmup.Value() / time.Millisecond),
		SpeedWarmupSecs:  cfg.SpeedTest.Warmup.Value().Seconds(),
		SpeedEarlyStop:   cfg.SpeedTest.EarlyStop,
		SpeedMinMBps:     cfg.SpeedTest.MinMBps,
		SpeedTimeoutMS:   int(cfg.SpeedTest.Timeout.Value() / time.Millisecond),
		SpeedTimeoutSecs: int(cfg.SpeedTest.Timeout.Value() / time.Second),
		SpeedMaxCand:     cfg.SpeedTest.MaxCandidates,
		SpeedConcurrency: cfg.SpeedTest.Concurrency,

		PostPoolEnabled:            cfg.PostPoolSpeedTest.Enabled,
		PostPoolMinMBps:            cfg.PostPoolSpeedTest.MinMBps,
		PostPoolTimeoutMS:          int(cfg.PostPoolSpeedTest.Timeout.Value() / time.Millisecond),
		PostPoolTimeoutSecs:        int(cfg.PostPoolSpeedTest.Timeout.Value() / time.Second),
		AutoBlacklist:              cfg.PostPoolSpeedTest.AutoBlacklist,
		BlacklistFailThreshold:     cfg.PostPoolSpeedTest.BlacklistFailThreshold,
		BlacklistFailWindowHours:   int(cfg.PostPoolSpeedTest.BlacklistFailWindow.Value() / time.Hour),
		ExemptEnabled:              cfg.PostPoolSpeedTest.ExemptEnabled,
		ExemptDirectPoolEnabled:    cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled,
		ExemptLatencyFilterEnabled: cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled,
		ExemptMaxLatencyMS:         int(cfg.PostPoolSpeedTest.ExemptMaxLatency.Value() / time.Millisecond),
		ExemptProbeMode:            cfg.PostPoolSpeedTest.ExemptProbeMode,
		ExemptLatencyConcurrency:   cfg.PostPoolSpeedTest.ExemptLatencyConcurrency,
		ExemptRecoveryEvictEnabled: cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled,
		ExemptRecoveryWindowHours:  int(cfg.PostPoolSpeedTest.ExemptRecoveryWindow.Value() / time.Hour),
		ExemptRecoveryMaxRatio:     cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio,
		ExemptRecoveryMinSamples:     cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples,
		ExemptMaxPoolSize:            cfg.PostPoolSpeedTest.ExemptMaxPoolSize,
		ExemptStandbyRefreshInterval: func() string {
			iv := cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value()
			if iv <= 0 {
				return "0s"
			}
			return iv.String()
		}(),

		BlacklistRetestEnabled:       cfg.BlacklistSpeedTest.Enabled,
		BlacklistRetestIntervalHours: int(cfg.BlacklistSpeedTest.Interval.Value() / time.Hour),
		BlacklistRetestConcurrency:   cfg.BlacklistSpeedTest.Concurrency,
		BlacklistRetestTimeoutSecs:   int(cfg.BlacklistSpeedTest.Timeout.Value() / time.Second),

		ProxyHedgeEnabled:        cfg.Proxy.HedgeEnabled,
		ProxyHedgeDelayMS:        cfg.Proxy.HedgeDelayMS,
		ProxyHedgeWidth:          cfg.Proxy.HedgeWidth,
		ProxyJitterPenaltyWeight: cfg.Proxy.JitterPenaltyWeight,

		BlacklistCount: len(cfg.IPBlacklist),
		ForceTestCount: len(cfg.PostPoolSpeedTest.ForceTestList),
		ExemptCount:    len(cfg.PostPoolSpeedTest.ExemptList),

		DNSEnabled:             cfg.DNS.Enabled,
		DNSZoneID:              cfg.DNS.ZoneID,
		DNSRecordName:          cfg.DNS.RecordName,
		DNSRecordType:          cfg.DNS.RecordType,
		DNSSyncCount:           cfg.DNS.SyncCount,
		DNSTTL:                 cfg.DNS.TTL,
		DNSTokenEnv:            cfg.DNS.TokenEnv,
		DNSMarker:              cfg.DNS.Marker,
		DNSLatencySyncEnabled:  cfg.DNS.LatencySyncEnabled,
		DNSLatencySyncInterval: cfg.DNS.LatencySyncInterval.Value().String(),
	}
	if includeSyncedLists || !syncLists || !regionSet {
		view.IPBlacklist = append([]string(nil), cfg.IPBlacklist...)
		view.ForceTestList = append([]string(nil), cfg.PostPoolSpeedTest.ForceTestList...)
		view.ExemptList = append([]string(nil), cfg.PostPoolSpeedTest.ExemptList...)
	}
	return view
}

func redactConfigForRemote(cfg config.Config) config.Config {
	c := cfg
	if c.NodeHub.NodeToken != "" {
		c.NodeHub.NodeToken = redactedSecretPlaceholder
	}
	if c.Web.PasswordSHA256 != "" {
		c.Web.PasswordSHA256 = redactedSecretPlaceholder
	}
	if c.Management.PasswordSHA256 != "" {
		c.Management.PasswordSHA256 = redactedSecretPlaceholder
	}
	if c.SpeedTest.Token != "" {
		c.SpeedTest.Token = redactedSecretPlaceholder
	}
	if c.Channels != nil {
		cloned := make(map[string]*config.ChannelConfig, len(c.Channels))
		for k, v := range c.Channels {
			if v == nil {
				continue
			}
			cp := *v
			if cp.SpeedTest.Token != "" {
				cp.SpeedTest.Token = redactedSecretPlaceholder
			}
			cloned[k] = &cp
		}
		c.Channels = cloned
	}
	return c
}

func (a *App) applyHubRegionConfig(payload hubproto.RegionConfigSyncPayload) error {
	p := payload.Policy
	if p == nil || !p.Enabled {
		return nil
	}
	ch := hubproto.NormalizeProvider(payload.Channel)
	target := a.channel(ch)
	root := a.rootApp()

	target.mu.Lock()
	next := target.cfg
	oldExemptCap := target.cfg.PostPoolSpeedTest.ExemptMaxPoolSize
	oldPoolSize := target.cfg.PoolSize
	if p.MaxLatencyMS != nil {
		next.MaxLatency = config.Duration(time.Duration(*p.MaxLatencyMS) * time.Millisecond)
	}
	if p.HealthLatencyMultiplier != nil {
		next.HealthLatencyMultiplier = *p.HealthLatencyMultiplier
	}
	if p.CheckURL != nil && strings.TrimSpace(*p.CheckURL) != "" {
		next.CheckURL = strings.TrimSpace(*p.CheckURL)
	}
	if p.AvailabilityCheckEnabled != nil {
		next.AvailabilityCheckEnabled = *p.AvailabilityCheckEnabled
	}
	if p.ExpectedStatus != nil {
		next.ExpectedStatus = *p.ExpectedStatus
	}
	if p.Colos != nil {
		next.Colos = dedupTrimList(*p.Colos)
	}
	// Apply legacy ProbeMode FIRST, then let per-phase modes override it.
	if p.ProbeMode != nil && strings.TrimSpace(*p.ProbeMode) != "" {
		m := strings.ToLower(strings.TrimSpace(*p.ProbeMode))
		next.ProbeMode = m
		next.ScanProbeMode = m
		next.HealthProbeMode = m
		next.RecoveryProbeMode = m
	}
	if p.ScanProbeMode != nil && strings.TrimSpace(*p.ScanProbeMode) != "" {
		m := strings.ToLower(strings.TrimSpace(*p.ScanProbeMode))
		next.ScanProbeMode = m
		next.ProbeMode = m
	}
	if p.HealthProbeMode != nil && strings.TrimSpace(*p.HealthProbeMode) != "" {
		next.HealthProbeMode = strings.ToLower(strings.TrimSpace(*p.HealthProbeMode))
	}
	if p.RecoveryProbeMode != nil && strings.TrimSpace(*p.RecoveryProbeMode) != "" {
		next.RecoveryProbeMode = strings.ToLower(strings.TrimSpace(*p.RecoveryProbeMode))
	}
	if p.PoolSize != nil {
		next.PoolSize = *p.PoolSize
	}
	if p.ValidIPCount != nil {
		next.ValidIPCount = *p.ValidIPCount
	}
	if p.MinHealthyCount != nil {
		next.MinHealthyCount = *p.MinHealthyCount
	}
	// Prevent single-sided pool_size / min_healthy_count overrides from failing Validate().
	if p.PoolSize != nil && p.MinHealthyCount == nil && next.MinHealthyCount > next.PoolSize {
		next.MinHealthyCount = next.PoolSize
	}
	if p.MinHealthyCount != nil && p.PoolSize == nil && next.PoolSize < next.MinHealthyCount {
		next.PoolSize = next.MinHealthyCount
	}
	if p.DialTimeoutMS != nil {
		next.DialTimeout = config.Duration(time.Duration(*p.DialTimeoutMS) * time.Millisecond)
	}
	if p.MaxCandidates != nil {
		next.MaxCandidates = *p.MaxCandidates
	}
	if p.LatencyMonitorIntervalSec != nil {
		next.LatencyMonitorInterval = config.Duration(time.Duration(*p.LatencyMonitorIntervalSec) * time.Second)
	}
	if p.ScanIntervalEnabled != nil {
		next.ScanIntervalEnabled = *p.ScanIntervalEnabled
	}
	if p.ScanInterval != nil && strings.TrimSpace(*p.ScanInterval) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*p.ScanInterval))
		if err != nil {
			target.mu.Unlock()
			return fmt.Errorf("无效的定期扫描间隔: %w", err)
		}
		next.ScanInterval = config.Duration(dur)
	}
	if p.HealthInterval != nil && strings.TrimSpace(*p.HealthInterval) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*p.HealthInterval))
		if err != nil {
			target.mu.Unlock()
			return fmt.Errorf("无效的健康检查间隔: %w", err)
		}
		next.HealthInterval = config.Duration(dur)
	}
	if p.HealthFailures != nil {
		next.HealthFailures = *p.HealthFailures
	}
	if p.RecoveryCooldown != nil && strings.TrimSpace(*p.RecoveryCooldown) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*p.RecoveryCooldown))
		if err != nil {
			target.mu.Unlock()
			return fmt.Errorf("无效的冷却时长: %w", err)
		}
		next.RecoveryCooldown = config.Duration(dur)
	}
	if p.RecoverySuccesses != nil {
		next.RecoverySuccesses = *p.RecoverySuccesses
	}
	if p.Concurrency != nil {
		next.Concurrency = *p.Concurrency
	}
	if p.ScanProbeConcurrency != nil {
		next.ScanProbeConcurrency = *p.ScanProbeConcurrency
	}
	if p.HealthConcurrencyEnabled != nil {
		next.HealthConcurrencyEnabled = *p.HealthConcurrencyEnabled
	}
	if p.HealthConcurrency != nil {
		next.HealthConcurrency = *p.HealthConcurrency
	}
	if p.RecoveryConcurrencyEnabled != nil {
		next.RecoveryConcurrencyEnabled = *p.RecoveryConcurrencyEnabled
	}
	if p.RecoveryConcurrency != nil {
		next.RecoveryConcurrency = *p.RecoveryConcurrency
	}
	if p.SpeedTestConcurrency != nil {
		next.SpeedTest.Concurrency = *p.SpeedTestConcurrency
	}
	if p.SpeedTestTimeoutSec != nil {
		next.SpeedTest.Timeout = config.Duration(time.Duration(*p.SpeedTestTimeoutSec) * time.Second)
	}
	if p.SpeedTestMaxCandidates != nil {
		next.SpeedTest.MaxCandidates = *p.SpeedTestMaxCandidates
	}
	if p.PostPoolTimeoutSec != nil {
		next.PostPoolSpeedTest.Timeout = config.Duration(time.Duration(*p.PostPoolTimeoutSec) * time.Second)
	}
	if p.ExemptDirectPoolEnabled != nil {
		next.PostPoolSpeedTest.ExemptDirectPoolEnabled = *p.ExemptDirectPoolEnabled
	}
	if p.ExemptLatencyFilterEnabled != nil {
		next.PostPoolSpeedTest.ExemptLatencyFilterEnabled = *p.ExemptLatencyFilterEnabled
	}
	if p.ExemptProbeMode != nil && strings.TrimSpace(*p.ExemptProbeMode) != "" {
		next.PostPoolSpeedTest.ExemptProbeMode = strings.ToLower(strings.TrimSpace(*p.ExemptProbeMode))
	}
	if p.ExemptLatencyConcurrency != nil {
		next.PostPoolSpeedTest.ExemptLatencyConcurrency = *p.ExemptLatencyConcurrency
	}
	if p.ExemptRecoveryEvictEnabled != nil {
		next.PostPoolSpeedTest.ExemptRecoveryEvictEnabled = *p.ExemptRecoveryEvictEnabled
	}
	if p.ExemptRecoveryWindowHours != nil {
		next.PostPoolSpeedTest.ExemptRecoveryWindow = config.Duration(time.Duration(*p.ExemptRecoveryWindowHours) * time.Hour)
	}
	if p.ExemptRecoveryMaxRatio != nil {
		next.PostPoolSpeedTest.ExemptRecoveryMaxRatio = *p.ExemptRecoveryMaxRatio
	}
	if p.ExemptRecoveryMinSamples != nil {
		next.PostPoolSpeedTest.ExemptRecoveryMinSamples = *p.ExemptRecoveryMinSamples
	}
	if p.BlacklistRetestConcurrency != nil {
		next.BlacklistSpeedTest.Concurrency = *p.BlacklistRetestConcurrency
	}
	if p.BlacklistRetestTimeoutSec != nil {
		next.BlacklistSpeedTest.Timeout = config.Duration(time.Duration(*p.BlacklistRetestTimeoutSec) * time.Second)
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
	if p.SpeedMaxBytes != nil {
		next.SpeedTest.MaxBytes = *p.SpeedMaxBytes
	}
	if p.ExcludeColos != nil {
		next.ExcludeColos = dedupTrimList(*p.ExcludeColos)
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
	if p.ProxyHedgeEnabled != nil {
		next.Proxy.HedgeEnabled = *p.ProxyHedgeEnabled
	}
	if p.ProxyHedgeDelayMS != nil {
		next.Proxy.HedgeDelayMS = *p.ProxyHedgeDelayMS
	}
	if p.ProxyHedgeWidth != nil {
		next.Proxy.HedgeWidth = *p.ProxyHedgeWidth
	}
	if p.ProxyJitterPenaltyWeight != nil {
		next.Proxy.JitterPenaltyWeight = *p.ProxyJitterPenaltyWeight
	}
	if p.IPSampleMode != nil {
		next.IPSampleMode = strings.ToLower(strings.TrimSpace(*p.IPSampleMode))
	}
	if p.SampleSubnetBits != nil {
		next.SampleSubnetBits = *p.SampleSubnetBits
	}
	if p.SubnetSampleCount != nil {
		next.SubnetSampleCount = *p.SubnetSampleCount
	}
	if p.ScanUnlimitedCandidates != nil {
		next.ScanUnlimitedCandidates = *p.ScanUnlimitedCandidates
	}
	if p.ScanTCPTimeoutMS != nil {
		next.ScanTCPTimeoutMS = *p.ScanTCPTimeoutMS
	}
	if p.ScanFullProbe != nil {
		next.ScanFullProbe = *p.ScanFullProbe
	}
	if p.MaxIPsPerSubnet != nil {
		next.MaxIPsPerSubnet = *p.MaxIPsPerSubnet
	}
	if p.ExemptMaxPoolSize != nil {
		next.PostPoolSpeedTest.ExemptMaxPoolSize = *p.ExemptMaxPoolSize
	}
	if p.ExemptStandbyRefreshInterval != nil {
		raw := strings.TrimSpace(*p.ExemptStandbyRefreshInterval)
		if raw == "" || raw == "0" || raw == "0s" {
			next.PostPoolSpeedTest.ExemptStandbyRefreshInterval = 0
		} else {
			dur, err := time.ParseDuration(raw)
			if err != nil {
				target.mu.Unlock()
				return fmt.Errorf("无效的免测热备轮巡间隔: %w", err)
			}
			next.PostPoolSpeedTest.ExemptStandbyRefreshInterval = config.Duration(dur)
		}
	}
	target.mu.Unlock()

	if err := next.Validate(); err != nil {
		return fmt.Errorf("地区统一配置校验未通过: %w", err)
	}
	if err := root.persistChannelConfigToDisk(ch, next); err != nil {
		return fmt.Errorf("写入配置失败: %w", err)
	}
	target.mu.Lock()
	// Re-preserve any concurrent token/list changes that shouldn't be clobbered.
	next.IPBlacklist = target.cfg.IPBlacklist
	next.PostPoolSpeedTest.ExemptList = target.cfg.PostPoolSpeedTest.ExemptList
	next.PostPoolSpeedTest.ForceTestList = target.cfg.PostPoolSpeedTest.ForceTestList
	next.NodeHub.NodeToken = target.cfg.NodeHub.NodeToken
	target.cfg = next
	target.replaceScannerLocked(next)
	if target.proxy != nil {
		target.proxy.UpdateOptions(proxyOptionsFromConfig(next))
	}
	target.mu.Unlock()
	if next.PostPoolSpeedTest.ExemptMaxPoolSize != oldExemptCap || next.PoolSize != oldPoolSize {
		target.recomposeForwardPool("region_policy_pool_cap")
	}
	target.signalMaintainConfigChanged()
	target.broadcastState()
	target.logger.Info("已应用管理端地区统一节点配置", "channel", ch, "region", payload.RegionKey, "version", p.Version, "managed", p.ManagedFieldNames())
	return nil
}

func (a *App) applyRemoteConfigPatch(ctx context.Context, patch RemoteConfigPatch) error {
	return a.applyChannelConfigPatch(ctx, patch, false)
}

func (a *App) applyChannelConfigPatch(ctx context.Context, patch RemoteConfigPatch, allowSyncedLists bool) error {
	a.mu.Lock()
	next := a.cfg
	oldExemptCap := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize
	oldPoolSize := a.cfg.PoolSize
	oldBL := append([]string(nil), a.cfg.IPBlacklist...)
	oldFT := append([]string(nil), a.cfg.PostPoolSpeedTest.ForceTestList...)
	oldEX := append([]string(nil), a.cfg.PostPoolSpeedTest.ExemptList...)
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
	selectedChanged := false
	var newSelected []string
	if patch.SelectedProfiles != nil {
		newSelected = dedupTrimList(*patch.SelectedProfiles)
		next.NodeHub.SelectedProfiles = newSelected
		selectedChanged = true
	}

	if patch.MaxLatencyMS != nil {
		next.MaxLatency = config.Duration(time.Duration(*patch.MaxLatencyMS) * time.Millisecond)
	}
	if patch.HealthLatencyMultiplier != nil {
		next.HealthLatencyMultiplier = *patch.HealthLatencyMultiplier
	}
	if patch.AvailabilityCheckEnabled != nil {
		next.AvailabilityCheckEnabled = *patch.AvailabilityCheckEnabled
	}
	if patch.CheckURL != nil && strings.TrimSpace(*patch.CheckURL) != "" {
		next.CheckURL = strings.TrimSpace(*patch.CheckURL)
	}
	if patch.ExpectedStatus != nil {
		next.ExpectedStatus = *patch.ExpectedStatus
	}
	hasSpecificProbe := patch.ScanProbeMode != nil || patch.HealthProbeMode != nil || patch.RecoveryProbeMode != nil
	if patch.ProbeMode != nil && strings.TrimSpace(*patch.ProbeMode) != "" && !hasSpecificProbe {
		m := strings.ToLower(strings.TrimSpace(*patch.ProbeMode))
		next.ProbeMode = m
		next.ScanProbeMode = m
		next.HealthProbeMode = m
		next.RecoveryProbeMode = m
	}
	if patch.ScanProbeMode != nil && strings.TrimSpace(*patch.ScanProbeMode) != "" {
		m := strings.ToLower(strings.TrimSpace(*patch.ScanProbeMode))
		next.ScanProbeMode = m
		next.ProbeMode = m
	}
	if patch.HealthProbeMode != nil && strings.TrimSpace(*patch.HealthProbeMode) != "" {
		next.HealthProbeMode = strings.ToLower(strings.TrimSpace(*patch.HealthProbeMode))
	}
	if patch.RecoveryProbeMode != nil && strings.TrimSpace(*patch.RecoveryProbeMode) != "" {
		next.RecoveryProbeMode = strings.ToLower(strings.TrimSpace(*patch.RecoveryProbeMode))
	}
	if patch.ScanProbeConcurrency != nil {
		next.ScanProbeConcurrency = *patch.ScanProbeConcurrency
	}
	if patch.HealthConcurrencyEnabled != nil {
		next.HealthConcurrencyEnabled = *patch.HealthConcurrencyEnabled
	}
	if patch.HealthConcurrency != nil {
		next.HealthConcurrency = *patch.HealthConcurrency
	}
	if patch.RecoveryConcurrencyEnabled != nil {
		next.RecoveryConcurrencyEnabled = *patch.RecoveryConcurrencyEnabled
	}
	if patch.RecoveryConcurrency != nil {
		next.RecoveryConcurrency = *patch.RecoveryConcurrency
	}
	if patch.LatencyMonitorIntervalSecs != nil {
		next.LatencyMonitorInterval = config.Duration(time.Duration(*patch.LatencyMonitorIntervalSecs) * time.Second)
	}
	if patch.IPSampleMode != nil {
		next.IPSampleMode = strings.ToLower(strings.TrimSpace(*patch.IPSampleMode))
	}
	if patch.SampleSubnetBits != nil {
		next.SampleSubnetBits = *patch.SampleSubnetBits
	}
	if patch.SubnetSampleCount != nil {
		next.SubnetSampleCount = *patch.SubnetSampleCount
	}
	if patch.ScanUnlimitedCandidates != nil {
		next.ScanUnlimitedCandidates = *patch.ScanUnlimitedCandidates
	}
	if patch.ScanTCPTimeoutMS != nil {
		next.ScanTCPTimeoutMS = *patch.ScanTCPTimeoutMS
	}
	if patch.ScanFullProbe != nil {
		next.ScanFullProbe = *patch.ScanFullProbe
	}
	if patch.MaxIPsPerSubnet != nil {
		next.MaxIPsPerSubnet = *patch.MaxIPsPerSubnet
	}
	if patch.MaxCandidates != nil {
		next.MaxCandidates = *patch.MaxCandidates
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
	if patch.HealthInterval != nil && strings.TrimSpace(*patch.HealthInterval) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*patch.HealthInterval))
		if err != nil {
			return fmt.Errorf("无效的健康检查间隔: %w", err)
		}
		if dur < 5*time.Second || dur > time.Hour {
			return fmt.Errorf("健康检查间隔必须在 5s–1h 之间")
		}
		next.HealthInterval = config.Duration(dur)
	}
	if patch.HealthFailures != nil {
		if *patch.HealthFailures < 1 || *patch.HealthFailures > 20 {
			return fmt.Errorf("连续失败进冷却次数必须在 1–20 之间")
		}
		next.HealthFailures = *patch.HealthFailures
	}
	if patch.RecoveryCooldown != nil && strings.TrimSpace(*patch.RecoveryCooldown) != "" {
		dur, err := time.ParseDuration(strings.TrimSpace(*patch.RecoveryCooldown))
		if err != nil {
			return fmt.Errorf("无效的冷却时长: %w", err)
		}
		if dur < 10*time.Second || dur > 24*time.Hour {
			return fmt.Errorf("冷却时长必须在 10s–24h 之间")
		}
		next.RecoveryCooldown = config.Duration(dur)
	}
	if patch.RecoverySuccesses != nil {
		if *patch.RecoverySuccesses < 1 || *patch.RecoverySuccesses > 10 {
			return fmt.Errorf("恢复连续成功次数必须在 1–10 之间")
		}
		next.RecoverySuccesses = *patch.RecoverySuccesses
	}
	if patch.SpeedTestEnabled != nil {
		next.SpeedTest.Enabled = *patch.SpeedTestEnabled
	}
	if patch.SpeedMode != nil && strings.TrimSpace(*patch.SpeedMode) != "" {
		next.SpeedTest.Mode = strings.ToLower(strings.TrimSpace(*patch.SpeedMode))
	}
	if patch.SpeedURL != nil {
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
	if patch.SpeedWarmupSecs != nil {
		next.SpeedTest.Warmup = config.Duration(time.Duration(*patch.SpeedWarmupSecs * float64(time.Second)))
	} else if patch.SpeedWarmupMS != nil {
		next.SpeedTest.Warmup = config.Duration(time.Duration(*patch.SpeedWarmupMS) * time.Millisecond)
	}
	if patch.SpeedEarlyStop != nil {
		next.SpeedTest.EarlyStop = *patch.SpeedEarlyStop
	}
	if patch.SpeedMinMBps != nil {
		next.SpeedTest.MinMBps = *patch.SpeedMinMBps
	}
	if patch.SpeedTimeoutSecs != nil {
		next.SpeedTest.Timeout = config.Duration(time.Duration(*patch.SpeedTimeoutSecs) * time.Second)
	} else if patch.SpeedTimeoutMS != nil {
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
	if patch.PostPoolTimeoutSecs != nil {
		next.PostPoolSpeedTest.Timeout = config.Duration(time.Duration(*patch.PostPoolTimeoutSecs) * time.Second)
	} else if patch.PostPoolTimeoutMS != nil {
		next.PostPoolSpeedTest.Timeout = config.Duration(time.Duration(*patch.PostPoolTimeoutMS) * time.Millisecond)
	}
	if patch.AutoBlacklist != nil {
		next.PostPoolSpeedTest.AutoBlacklist = *patch.AutoBlacklist
	}
	if patch.BlacklistFailThreshold != nil {
		next.PostPoolSpeedTest.BlacklistFailThreshold = *patch.BlacklistFailThreshold
	}
	if patch.BlacklistFailWindowHours != nil {
		if *patch.BlacklistFailWindowHours == 0 {
			next.PostPoolSpeedTest.BlacklistFailWindow = 0
		} else {
			next.PostPoolSpeedTest.BlacklistFailWindow = config.Duration(time.Duration(*patch.BlacklistFailWindowHours) * time.Hour)
		}
	}
	if patch.ExemptEnabled != nil {
		next.PostPoolSpeedTest.ExemptEnabled = *patch.ExemptEnabled
	}
	if patch.ExemptDirectPoolEnabled != nil {
		next.PostPoolSpeedTest.ExemptDirectPoolEnabled = *patch.ExemptDirectPoolEnabled
	}
	if patch.ExemptLatencyFilterEnabled != nil {
		next.PostPoolSpeedTest.ExemptLatencyFilterEnabled = *patch.ExemptLatencyFilterEnabled
	}
	if patch.ExemptMaxLatencyMS != nil {
		next.PostPoolSpeedTest.ExemptMaxLatency = config.Duration(time.Duration(*patch.ExemptMaxLatencyMS) * time.Millisecond)
	}
	if patch.ExemptProbeMode != nil && strings.TrimSpace(*patch.ExemptProbeMode) != "" {
		next.PostPoolSpeedTest.ExemptProbeMode = strings.ToLower(strings.TrimSpace(*patch.ExemptProbeMode))
	}
	if patch.ExemptLatencyConcurrency != nil {
		next.PostPoolSpeedTest.ExemptLatencyConcurrency = *patch.ExemptLatencyConcurrency
	}
	if patch.ExemptRecoveryEvictEnabled != nil {
		next.PostPoolSpeedTest.ExemptRecoveryEvictEnabled = *patch.ExemptRecoveryEvictEnabled
	}
	if patch.ExemptRecoveryWindowHours != nil {
		next.PostPoolSpeedTest.ExemptRecoveryWindow = config.Duration(time.Duration(*patch.ExemptRecoveryWindowHours) * time.Hour)
	}
	if patch.ExemptRecoveryMaxRatio != nil {
		next.PostPoolSpeedTest.ExemptRecoveryMaxRatio = *patch.ExemptRecoveryMaxRatio
	}
	if patch.ExemptRecoveryMinSamples != nil {
		next.PostPoolSpeedTest.ExemptRecoveryMinSamples = *patch.ExemptRecoveryMinSamples
	}
	if patch.ExemptMaxPoolSize != nil {
		next.PostPoolSpeedTest.ExemptMaxPoolSize = *patch.ExemptMaxPoolSize
	}
	if patch.ExemptStandbyRefreshInterval != nil {
		raw := strings.TrimSpace(*patch.ExemptStandbyRefreshInterval)
		if raw == "" || raw == "0" || raw == "0s" {
			next.PostPoolSpeedTest.ExemptStandbyRefreshInterval = 0
		} else {
			dur, err := time.ParseDuration(raw)
			if err != nil {
				return fmt.Errorf("无效的免测热备轮巡间隔: %w", err)
			}
			next.PostPoolSpeedTest.ExemptStandbyRefreshInterval = config.Duration(dur)
		}
	}
	if patch.BlacklistRetestEnabled != nil {
		next.BlacklistSpeedTest.Enabled = *patch.BlacklistRetestEnabled
	}
	if patch.BlacklistRetestIntervalHours != nil {
		next.BlacklistSpeedTest.Interval = config.Duration(time.Duration(*patch.BlacklistRetestIntervalHours) * time.Hour)
	}
	if patch.BlacklistRetestConcurrency != nil {
		next.BlacklistSpeedTest.Concurrency = *patch.BlacklistRetestConcurrency
	}
	if patch.BlacklistRetestTimeoutSecs != nil {
		next.BlacklistSpeedTest.Timeout = config.Duration(time.Duration(*patch.BlacklistRetestTimeoutSecs) * time.Second)
	}
	if patch.ProxyHedgeEnabled != nil {
		next.Proxy.HedgeEnabled = *patch.ProxyHedgeEnabled
	}
	if patch.ProxyHedgeDelayMS != nil {
		next.Proxy.HedgeDelayMS = *patch.ProxyHedgeDelayMS
	}
	if patch.ProxyHedgeWidth != nil {
		next.Proxy.HedgeWidth = *patch.ProxyHedgeWidth
	}
	if patch.ProxyJitterPenaltyWeight != nil {
		next.Proxy.JitterPenaltyWeight = *patch.ProxyJitterPenaltyWeight
	}
	listenChanged := false
	if patch.Listen != nil && strings.TrimSpace(*patch.Listen) != "" {
		nl := strings.TrimSpace(*patch.Listen)
		if nl != next.Listen {
			next.Listen = nl
			listenChanged = true
		}
	}
	if patch.TargetPort != nil && *patch.TargetPort != next.TargetPort {
		next.TargetPort = *patch.TargetPort
		listenChanged = true
	}
	if patch.Colos != nil {
		next.Colos = dedupTrimList(*patch.Colos)
	}
	if patch.ExcludeColos != nil {
		next.ExcludeColos = dedupTrimList(*patch.ExcludeColos)
	}
	if patch.SpeedMaxBytes != nil {
		next.SpeedTest.MaxBytes = *patch.SpeedMaxBytes
	}
	if patch.DNSEnabled != nil {
		next.DNS.Enabled = *patch.DNSEnabled
	}
	if patch.DNSZoneID != nil {
		next.DNS.ZoneID = strings.TrimSpace(*patch.DNSZoneID)
	}
	if patch.DNSRecordName != nil {
		next.DNS.RecordName = strings.TrimSpace(*patch.DNSRecordName)
	}
	if patch.DNSRecordType != nil {
		next.DNS.RecordType = strings.TrimSpace(*patch.DNSRecordType)
	}
	if patch.DNSSyncCount != nil {
		next.DNS.SyncCount = *patch.DNSSyncCount
	}
	if patch.DNSTTL != nil {
		next.DNS.TTL = *patch.DNSTTL
	}
	if patch.DNSTokenEnv != nil {
		next.DNS.TokenEnv = strings.TrimSpace(*patch.DNSTokenEnv)
	}
	if patch.DNSMarker != nil {
		next.DNS.Marker = strings.TrimSpace(*patch.DNSMarker)
	}
	if patch.DNSLatencySyncEnabled != nil {
		next.DNS.LatencySyncEnabled = *patch.DNSLatencySyncEnabled
	}
	if patch.DNSLatencySyncInterval != nil && strings.TrimSpace(*patch.DNSLatencySyncInterval) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(*patch.DNSLatencySyncInterval))
		if err != nil {
			return fmt.Errorf("cloudflare_dns.latency_sync_interval 格式无效: %w", err)
		}
		next.DNS.LatencySyncInterval = config.Duration(d)
	}

	// Edit 3-lists directly on standalone nodes, or from local Web UI when allowSyncedLists is true.
	listsEdited := false
	standalone := !next.NodeHub.SyncLists || !next.NodeHub.Region.IsSet()
	if (standalone || allowSyncedLists) && (patch.IPBlacklist != nil || patch.ExemptList != nil || patch.ForceTestList != nil) {
		bl := append([]string(nil), oldBL...)
		ex := append([]string(nil), oldEX...)
		ft := append([]string(nil), oldFT...)
		if patch.IPBlacklist != nil {
			bl = dedupTrimList(*patch.IPBlacklist)
		}
		if patch.ExemptList != nil {
			ex = dedupTrimList(*patch.ExemptList)
		}
		if patch.ForceTestList != nil {
			ft = dedupTrimList(*patch.ForceTestList)
		}
		addedExempt := addedListEntries(ex, oldEX)
		if len(addedExempt) > 0 {
			bl = removeListEntries(bl, addedExempt)
			ft = removeListEntries(ft, addedExempt)
		}
		addedForce := addedListEntries(ft, oldFT)
		if len(addedForce) > 0 {
			bl = removeListEntries(bl, addedForce)
			ex = removeListEntries(ex, addedForce)
		}
		addedBL := addedListEntries(bl, oldBL)
		if len(addedBL) > 0 {
			ft = removeListEntries(ft, addedBL)
			ex = removeListEntries(ex, addedBL)
		}
		next.IPBlacklist = bl
		next.PostPoolSpeedTest.ExemptList = ex
		next.PostPoolSpeedTest.ForceTestList = ft
		listsEdited = true
	}

	ch := a.channelIDName()
	root := a.rootApp()
	if err := next.Validate(); err != nil {
		return err
	}
	// Atomically validate and persist channel view + enabled flag together BEFORE mutating runtime.
	root.configFileMu.Lock()
	root.mu.Lock()
	master := root.cfg
	cfgPath := root.configPath
	root.mu.Unlock()
	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			master = diskCfg
		}
	}
	master.SetChannelFromView(ch, next)
	if patch.Enabled != nil {
		master.SetChannelEnabled(ch, *patch.Enabled)
	}
	if err := master.Validate(); err != nil {
		root.configFileMu.Unlock()
		return err
	}
	if cfgPath != "" {
		if err := config.Save(cfgPath, master); err != nil {
			root.configFileMu.Unlock()
			return err
		}
	}
	root.mu.Lock()
	if master.NodeHub.NodeToken == "" && root.cfg.NodeHub.NodeToken != "" {
		master.NodeHub.NodeToken = root.cfg.NodeHub.NodeToken
	}
	root.cfg = master
	parentCtx := root.processCtx
	if parentCtx == nil {
		parentCtx = root.runCtx
	}
	root.mu.Unlock()
	root.configFileMu.Unlock()

	a.mu.Lock()
	if !listsEdited {
		next.IPBlacklist = a.cfg.IPBlacklist
		next.PostPoolSpeedTest.ExemptList = a.cfg.PostPoolSpeedTest.ExemptList
		next.PostPoolSpeedTest.ForceTestList = a.cfg.PostPoolSpeedTest.ForceTestList
	}
	next.NodeHub.NodeToken = a.cfg.NodeHub.NodeToken
	if !a.isSecondary {
		next.Channels = a.cfg.Channels
		next.CloudflareEnabled = a.cfg.CloudflareEnabled
	}
	a.cfg = next
	a.replaceScannerLocked(next)
	a.replaceDNSLocked(next)
	if a.proxy != nil {
		a.proxy.UpdateOptions(proxyOptionsFromConfig(next))
	}
	a.mu.Unlock()

	if patch.Enabled != nil {
		if *patch.Enabled {
			if parentCtx != nil && parentCtx.Err() == nil {
				if err := a.startChannelRuntime(parentCtx, 0); err != nil {
					return err
				}
			}
			// If it was already running and listen changed, restart proxy.
			if listenChanged {
				_ = a.restartChannelProxy()
			}
		} else {
			a.stopChannelRuntime("disabled")
		}
	} else if listenChanged {
		_ = a.restartChannelProxy()
	}
	if a.hubClient != nil {
		if selectedChanged {
			root.mu.Lock()
			union := hubclient.AllSelectedProfiles(root.cfg)
			root.mu.Unlock()
			a.hubClient.PruneUnselectedCaches(union)
		}
		a.hubClient.NotifyProfileUpdate()
		if selectedChanged && len(newSelected) > 0 {
			a.hubClient.RequestIPSources(newSelected)
		}
		if listsEdited && allowSyncedLists && !standalone {
			addBL, remBL := diffStringSlices(oldBL, next.IPBlacklist)
			addFT, remFT := diffStringSlices(oldFT, next.PostPoolSpeedTest.ForceTestList)
			addEX, remEX := diffStringSlices(oldEX, next.PostPoolSpeedTest.ExemptList)
			a.reportListsPayload(hubproto.ListsReportPayload{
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
	if listsEdited {
		if ctx == nil {
			ctx = context.Background()
		}
		a.refreshPinnedPool(ctx, "remote_config")
		_, _ = a.applyBlacklistNow()
	} else if (next.PostPoolSpeedTest.ExemptMaxPoolSize != oldExemptCap || next.PoolSize != oldPoolSize) && (patch.Enabled == nil || *patch.Enabled) {
		a.recomposeForwardPool("remote_config_pool_cap")
	}
	a.signalMaintainConfigChanged()
	a.broadcastState()
	if a.logger != nil {
		if allowSyncedLists {
			a.logger.Info("已通过节点 Web 面板更新通道配置")
		} else {
			a.logger.Info("已通过管理端远程更新节点配置")
		}
	}
	return nil
}

func (a *App) applyRemoteConfigFile(ctx context.Context, rawJSON string) (string, error) {
	content := strings.TrimSpace(rawJSON)
	if content == "" {
		return "", errors.New("配置文件内容为空")
	}
	var syntaxCheck any
	if err := json.Unmarshal([]byte(content), &syntaxCheck); err != nil {
		return "", fmt.Errorf("JSON 格式错误: %w", err)
	}

	a.mu.Lock()
	cur := a.cfg
	oldBL := append([]string(nil), a.cfg.IPBlacklist...)
	oldFT := append([]string(nil), a.cfg.PostPoolSpeedTest.ForceTestList...)
	oldEX := append([]string(nil), a.cfg.PostPoolSpeedTest.ExemptList...)
	a.mu.Unlock()

	if a.configPath != "" {
		if loaded, err := config.Load(a.configPath); err == nil {
			cur = loaded
		}
	}

	parsed := config.Defaults()
	if err := json.Unmarshal([]byte(content), &parsed); err != nil {
		return "", fmt.Errorf("配置结构解析失败: %w", err)
	}

	// Safety guardrails: NEVER allow raw JSON edit to modify node_hub or clobber redacted secrets.
	parsed.NodeHub = cur.NodeHub
	if parsed.Web.PasswordSHA256 == redactedSecretPlaceholder {
		parsed.Web.PasswordSHA256 = cur.Web.PasswordSHA256
	}
	if parsed.Management.PasswordSHA256 == redactedSecretPlaceholder {
		parsed.Management.PasswordSHA256 = cur.Management.PasswordSHA256
	}
	if parsed.SpeedTest.Token == redactedSecretPlaceholder {
		parsed.SpeedTest.Token = cur.SpeedTest.Token
	}
	for k, cc := range parsed.Channels {
		if cc != nil && cc.SpeedTest.Token == redactedSecretPlaceholder {
			if oldCC := cur.Channels[k]; oldCC != nil {
				cc.SpeedTest.Token = oldCC.SpeedTest.Token
			}
		}
	}
	parsed.EnsureChannels()

	if err := parsed.Validate(); err != nil {
		return "", fmt.Errorf("配置校验未通过: %w", err)
	}
	root := a.rootApp()
	root.configFileMu.Lock()
	if root.configPath != "" {
		if err := config.Save(root.configPath, parsed); err != nil {
			root.configFileMu.Unlock()
			return "", fmt.Errorf("写入配置失败: %w", err)
		}
	}
	root.mu.Lock()
	parsed.NodeHub.NodeToken = root.cfg.NodeHub.NodeToken
	root.cfg = parsed
	root.replaceScannerLocked(parsed)
	root.replaceDNSLocked(parsed)
	if root.proxy != nil {
		root.proxy.UpdateOptions(proxyOptionsFromConfig(parsed))
	}
	root.mu.Unlock()
	root.configFileMu.Unlock()

	for _, ch := range hubproto.SecondaryProviders {
		child := root.channel(ch)
		if child != nil && child != root {
			view := parsed.ChannelView(ch)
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

	if a.hubClient != nil {
		a.hubClient.NotifyProfileUpdate()
		addBL, remBL := diffStringSlices(oldBL, parsed.IPBlacklist)
		addFT, remFT := diffStringSlices(oldFT, parsed.PostPoolSpeedTest.ForceTestList)
		addEX, remEX := diffStringSlices(oldEX, parsed.PostPoolSpeedTest.ExemptList)
		if len(addBL)+len(remBL)+len(addFT)+len(remFT)+len(addEX)+len(remEX) > 0 {
			a.hubClient.ReportPayload(hubproto.ListsReportPayload{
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
	if ctx == nil {
		ctx = context.Background()
	}
	a.refreshPinnedPool(ctx, "remote_config_file")
	_, _ = a.applyBlacklistNow()
	a.broadcastState()
	a.logger.Info("已通过管理端远程保存原始配置文件")

	norm, err := json.MarshalIndent(redactConfigForRemote(parsed), "", "  ")
	if err != nil {
		return "", nil
	}
	return string(norm), nil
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

	ch := hubproto.NormalizeProvider(req.Channel)
	target := a.channel(ch)

	switch req.Method {
	case "get_config":
		target.mu.Lock()
		cfg := target.cfg
		st := target.state.DNS
		target.mu.Unlock()
		root := a.rootApp()
		root.mu.Lock()
		en := root.cfg.ChannelEnabled(ch)
		root.mu.Unlock()
		view := buildRemoteConfigView(cfg)
		view.Enabled = en
		view.DNSSynced = st.Synced
		view.DNSSyncedIPs = append([]string(nil), st.SyncedIPs...)
		view.DNSLastError = st.LastError
		return replyOK(view)

	case "set_config":
		var patch RemoteConfigPatch
		if err := json.Unmarshal(req.Params, &patch); err != nil {
			return replyErr(fmt.Errorf("解析远程配置参数失败: %w", err))
		}
		if err := target.applyRemoteConfigPatch(ctx, patch); err != nil {
			return replyErr(err)
		}
		target.mu.Lock()
		cfg := target.cfg
		st := target.state.DNS
		target.mu.Unlock()
		root := a.rootApp()
		root.mu.Lock()
		en := root.cfg.ChannelEnabled(ch)
		root.mu.Unlock()
		view := buildRemoteConfigView(cfg)
		view.Enabled = en
		view.DNSSynced = st.Synced
		view.DNSSyncedIPs = append([]string(nil), st.SyncedIPs...)
		view.DNSLastError = st.LastError
		return replyOK(map[string]any{
			"message": "配置已保存并生效",
			"config":  view,
		})

	case "get_config_file":
		a.mu.Lock()
		cfg := a.cfg
		a.mu.Unlock()
		if a.configPath != "" {
			if loaded, err := config.Load(a.configPath); err == nil {
				cfg = loaded
			}
		}
		raw, err := json.MarshalIndent(redactConfigForRemote(cfg), "", "  ")
		if err != nil {
			return replyErr(err)
		}
		return replyOK(map[string]any{
			"config_json": string(raw),
			"config_path": a.configPath,
		})

	case "set_config_file":
		var params struct {
			ConfigJSON string `json:"config_json"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil {
			return replyErr(fmt.Errorf("解析参数失败: %w", err))
		}
		norm, err := a.applyRemoteConfigFile(ctx, params.ConfigJSON)
		if err != nil {
			return replyErr(err)
		}
		return replyOK(map[string]any{
			"message":     "配置文件已验证并保存生效（监听端口、Web/Shodan 开关等需重启节点进程生效；node_hub 对接配置已自动受保护保留）",
			"config_json": norm,
		})

	case "get_runtime":
		var params struct {
			LogChannel string `json:"log_channel"`
		}
		_ = json.Unmarshal(req.Params, &params)
		logCh := strings.ToLower(strings.TrimSpace(params.LogChannel))
		snap := target.buildRuntimeSnapshot(ctx, logCh != "system")
		if logCh == "system" {
			if a.logHub != nil {
				lines := a.logHub.Snapshot("system")
				if len(lines) > 150 {
					lines = lines[len(lines)-150:]
				}
				snap["logs"] = lines
			} else {
				snap["logs"] = []string{}
			}
			snap["log_channel"] = "system"
		}
		snap["channels"] = a.channelsSummarySlice()
		return replyOK(snap)

	case "test_speed_url":
		var params struct {
			URL string `json:"url"`
		}
		_ = json.Unmarshal(req.Params, &params)
		return replyOK(target.testChannelSpeedURL(ctx, params.URL))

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
				if err := target.rescan(sctx, "remote_hub"); err != nil && !errors.Is(err, errScanInProgress) && !errors.Is(err, errScanPaused) {
					target.logger.Warn("管理端远程触发扫描失败", "channel", ch, "error", err)
				}
			}()
			return replyOK(map[string]string{"message": fmt.Sprintf("已触发 %s 通道重新扫描", hubproto.ProviderDisplayName(ch))})
		case "sync_dns":
			if err := target.syncDNSNow(ctx); err != nil {
				return replyErr(err)
			}
			target.mu.Lock()
			dnsSt := target.state.DNS
			target.mu.Unlock()
			return replyOK(map[string]any{"message": fmt.Sprintf("%s 通道 DNS 同步已完成", hubproto.ProviderDisplayName(ch)), "dns": dnsSt})
		case "toggle_pause":
			paused := target.ToggleScanPause()
			target.broadcastState()
			msg := "已恢复节点定时扫描"
			if paused {
				msg = "已暂停节点扫描（TCP 转发和健康检查继续运行）"
			}
			return replyOK(map[string]any{"message": msg, "scan_paused": paused})
		case "toggle_proxy":
			target.mu.Lock()
			px := target.proxy
			target.mu.Unlock()
			if px == nil {
				return replyErr(errors.New("转发服务未初始化"))
			}
			en := px.Toggle()
			target.broadcastState()
			msg := "已暂停节点 TCP 转发"
			if en {
				msg = "已恢复节点 TCP 转发"
			}
			return replyOK(map[string]any{"message": msg, "proxy_enabled": en})
		case "clear_lists":
			if err := target.clearManagedIPLists(ctx); err != nil {
				return replyErr(err)
			}
			if a.hubClient != nil {
				a.hubClient.ClearChannelSyncBaseline(ch)
			}
			target.broadcastState()
			return replyOK(map[string]any{"message": fmt.Sprintf("已清空 %s 通道本机三个名单", hubproto.ProviderDisplayName(ch))})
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

func (a *App) buildRuntimeSnapshot(ctx context.Context, includeLogs bool) map[string]any {
	ch := a.channelIDName()
	root := a.rootApp()
	root.mu.Lock()
	enabled := root.cfg.ChannelEnabled(ch)
	root.mu.Unlock()
	a.mu.Lock()
	st := a.state
	targets := append([]TargetState(nil), st.Targets...)
	recovery := append([]TargetState(nil), st.Recovery...)
	paused := a.scanPaused
	hedgeEnabled := a.cfg.Proxy.HedgeEnabled
	px := a.proxy
	a.mu.Unlock()
	proxyEnabled := true
	snap := map[string]any{
		"channel":             ch,
		"enabled":             enabled,
		"status":              st.Status,
		"primary_ip":          st.PrimaryIP,
		"listen":              st.Listen,
		"max_latency":         st.MaxLatency,
		"scan_paused":         paused,
		"proxy_enabled":       proxyEnabled,
		"proxy_hedge_enabled": hedgeEnabled,
		"targets_total":       len(targets),
		"targets":             targets,
		"recovery_count":      len(recovery),
		"recovery":            recovery,
		"scan":                st.Scan,
		"post_pool_speed":     st.PostPoolSpeed,
		"pinned_pool":         st.PinnedPool,
		"dns":                 st.DNS,
		"updated_at":          st.UpdatedAt,
		"channels":            a.channelsSummarySlice(),
	}
	if px != nil {
		snap["proxy_enabled"] = px.Enabled()
		snap["proxy_stats"] = px.Stats()
	}
	if includeLogs {
		if a.logHub != nil {
			lines := a.logHub.Snapshot(a.channelIDName())
			if len(lines) > 150 {
				lines = lines[len(lines)-150:]
			}
			snap["logs"] = lines
		} else {
			snap["logs"] = readRecentNodeLogs(ctx, 100)
		}
	}
	return snap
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
