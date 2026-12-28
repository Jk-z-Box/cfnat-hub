package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

// ChannelConfig holds per-CDN configuration for secondary channels (cloudfront, gcore).
// The primary cloudflare channel continues to live at the top level of Config for 100%
// backward compatibility with v1.11.0 configs and scripts.
type ChannelConfig struct {
	Enabled                    bool                     `json:"enabled"`
	Listen                     string                   `json:"listen"`
	IPVersion                  int                      `json:"ip_version"`
	IPSources                  []string                 `json:"ip_sources"`
	SelectedProfiles           []string                 `json:"selected_profiles,omitempty"`
	IPBlacklist                []string                 `json:"ip_blacklist"`
	RandomIPs                  bool                     `json:"random_ips"`
	IPSampleMode               string                   `json:"ip_sample_mode,omitempty"`
	SampleSubnetBits           int                      `json:"sample_subnet_bits,omitempty"`
	SubnetSampleCount          int                      `json:"subnet_sample_count,omitempty"`
	ScanUnlimitedCandidates    bool                     `json:"scan_unlimited_candidates,omitempty"`
	ScanTCPTimeoutMS           int                      `json:"scan_tcp_timeout_ms,omitempty"`
	ScanFullProbe              bool                     `json:"scan_full_probe,omitempty"`
	MaxIPsPerSubnet            int                      `json:"max_ips_per_subnet,omitempty"`
	MaxCandidates              int                      `json:"max_candidates"`
	ValidIPCount               int                      `json:"valid_ip_count"`
	PoolSize                   int                      `json:"pool_size"`
	MinHealthyCount            int                      `json:"min_healthy_count"`
	Concurrency                int                      `json:"concurrency"`
	ScanProbeConcurrency       int                      `json:"scan_probe_concurrency"`
	HealthConcurrencyEnabled   bool                     `json:"health_concurrency_enabled"`
	HealthConcurrency          int                      `json:"health_concurrency"`
	HealthLatencyMultiplier    float64                  `json:"health_latency_multiplier"`
	RecoveryConcurrencyEnabled bool                     `json:"recovery_concurrency_enabled"`
	RecoveryConcurrency        int                      `json:"recovery_concurrency"`
	TargetPort                 int                      `json:"target_port"`
	TLS                        bool                     `json:"tls"`
	TLSServerName              string                   `json:"tls_server_name"`
	InsecureSkipVerify         bool                     `json:"insecure_skip_verify"`
	AvailabilityCheckEnabled   bool                     `json:"availability_check_enabled"`
	CheckURL                   string                   `json:"check_url"`
	ExpectedStatus             int                      `json:"expected_status"`
	ProbeMode                  string                   `json:"probe_mode"`
	ScanProbeMode              string                   `json:"scan_probe_mode"`
	HealthProbeMode            string                   `json:"health_probe_mode"`
	RecoveryProbeMode          string                   `json:"recovery_probe_mode"`
	MaxLatency                 Duration                 `json:"max_latency"`
	DialTimeout                Duration                 `json:"dial_timeout"`
	Colos                      []string                 `json:"colos"`
	ExcludeColos               []string                 `json:"exclude_colos"`
	ScanIntervalEnabled        bool                     `json:"scan_interval_enabled"`
	ScanInterval               Duration                 `json:"scan_interval"`
	LatencyMonitorInterval     Duration                 `json:"latency_monitor_interval"`
	HealthInterval             Duration                 `json:"health_interval"`
	HealthFailures             int                      `json:"health_failures"`
	RecoveryCooldown           Duration                 `json:"recovery_cooldown"`
	RecoverySuccesses          int                      `json:"recovery_successes"`
	DNS                        DNSConfig                `json:"cloudflare_dns"`
	SpeedTest                  SpeedTestConfig          `json:"speed_test"`
	PostPoolSpeedTest          PostPoolSpeedTestConfig  `json:"post_pool_speed_test"`
	BlacklistSpeedTest         BlacklistSpeedTestConfig `json:"blacklist_speed_test"`
	Proxy                      ProxyConfig              `json:"proxy"`
}

const (
	DefaultCloudFrontIPSource   = "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips"
	DefaultCloudFrontV6IPSource = "2600:9000:2000::/36"
	DefaultCloudFrontCheckURL   = "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip"
	DefaultGcoreIPSource        = "https://api.gcore.com/cdn/public-ip-list"
	DefaultGcoreCheckURL        = "https://assets.gcore.pro/assets/icons/shield-lock.svg"
)

// DefaultCloudFrontV6IPSources lists the empirically active global CloudFront IPv6 prefixes.
// Scanning 2600:9000:2000::/36 (4,096 /48s) finishes in ~15s and captures NRT/KIX/TPE/SFO/FRA
// without exhausting Linux nf_conntrack with ~25k unannounced IPv6 /48s from ip-ranges.json.
var DefaultCloudFrontV6IPSources = []string{
	"2600:9000:2000::/36",
	"2600:f0f0:602::/47",
	"2600:f0f0:9::/48",
}

// DefaultCloudFrontExcludeColos lists mainland China CloudFront PoP codes excluded by default.
var DefaultCloudFrontExcludeColos = []string{"BJS", "PEK", "SHA", "PVG", "SZX", "CAN", "ZHY"}

var (
	coloStdRe   = regexp.MustCompile(`^[A-Z]{3}$`)
	coloGcoreRe = regexp.MustCompile(`^[A-Z]{2,4}[0-9]{0,2}$`)
)

// NormalizeSampleMode resolves the effective IP sampling mode for a CDN provider.
func NormalizeSampleMode(mode, provider string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "per_subnet":
		return "per_subnet"
	case "all":
		return "all"
	case "prefix_balanced":
		return "prefix_balanced"
	}
	if hubproto.IsCloudFrontProvider(provider) {
		return "per_subnet"
	}
	return "prefix_balanced"
}

// IsValidColoForProvider checks whether a normalized uppercase PoP code is valid for provider.
func IsValidColoForProvider(provider, colo string) bool {
	colo = strings.ToUpper(strings.TrimSpace(colo))
	if hubproto.NormalizeProvider(provider) == hubproto.ProviderGcore {
		return coloGcoreRe.MatchString(colo)
	}
	return coloStdRe.MatchString(colo)
}

// DefaultCloudFrontChannel returns the default disabled configuration for AWS CloudFront.
func DefaultCloudFrontChannel() *ChannelConfig {
	return &ChannelConfig{
		Enabled:                    false,
		Listen:                     "0.0.0.0:1235",
		IPVersion:                  4,
		IPSources:                  []string{DefaultCloudFrontIPSource},
		SelectedProfiles:           []string{},
		IPBlacklist:                []string{},
		RandomIPs:                  true,
		IPSampleMode:               "per_subnet",
		SampleSubnetBits:           24,
		SubnetSampleCount:          1,
		MaxCandidates:              2000,
		ValidIPCount:               20,
		PoolSize:                   10,
		MinHealthyCount:            5,
		Concurrency:                100,
		ScanProbeConcurrency:       20,
		HealthConcurrencyEnabled:   true,
		HealthConcurrency:          20,
		HealthLatencyMultiplier:    1.5,
		RecoveryConcurrencyEnabled: true,
		RecoveryConcurrency:        10,
		TargetPort:                 443,
		TLS:                        true,
		AvailabilityCheckEnabled:   true,
		CheckURL:                   DefaultCloudFrontCheckURL,
		ExpectedStatus:             200,
		ProbeMode:                  "http",
		ScanProbeMode:              "http",
		HealthProbeMode:            "http",
		RecoveryProbeMode:          "http",
		MaxLatency:                 Duration(800 * time.Millisecond),
		DialTimeout:                Duration(3 * time.Second),
		Colos:                      []string{},
		ExcludeColos:               append([]string(nil), DefaultCloudFrontExcludeColos...),
		ScanIntervalEnabled:        true,
		ScanInterval:               Duration(6 * time.Hour),
		LatencyMonitorInterval:     Duration(2 * time.Second),
		HealthInterval:             Duration(60 * time.Second),
		HealthFailures:             3,
		RecoveryCooldown:           Duration(5 * time.Minute),
		RecoverySuccesses:          2,
		DNS: DNSConfig{
			RecordType: "auto", SyncCount: 1, TTL: 1, TokenEnv: "CF_API_TOKEN",
			Marker: "managed-by:cfnat-linux:cloudfront", LatencySyncEnabled: false, LatencySyncInterval: Duration(5 * time.Minute),
		},
		SpeedTest: SpeedTestConfig{
			Enabled: false, Mode: "http", URL: DefaultCloudFrontCheckURL,
			MaxBytes: 20 << 20, Streams: 1, Warmup: Duration(1500 * time.Millisecond), EarlyStop: true,
			MinMBps: 5, Timeout: Duration(8 * time.Second), MaxCandidates: 30, Concurrency: 2,
		},
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled: true, MinMBps: 5, Timeout: Duration(5 * time.Second), AutoBlacklist: false,
			BlacklistFailThreshold: 2, BlacklistFailWindow: Duration(24 * time.Hour),
			ExemptEnabled: true, ExemptList: []string{}, ForceTestList: []string{},
			ExemptDirectPoolEnabled: true, ExemptLatencyFilterEnabled: true, ExemptMaxLatency: Duration(800 * time.Millisecond),
			ExemptProbeMode: "tcp", ExemptLatencyConcurrency: 20,
			ExemptRecoveryEvictEnabled: true, ExemptRecoveryWindow: Duration(24 * time.Hour),
			ExemptRecoveryMaxRatio: 0.6, ExemptRecoveryMinSamples: 20,
			ExemptMaxPoolSize: 0, ExemptStandbyRefreshInterval: Duration(15 * time.Minute),
		},
		BlacklistSpeedTest: BlacklistSpeedTestConfig{
			Enabled: false, Interval: Duration(24 * time.Hour), Timeout: Duration(5 * time.Second), Concurrency: 2,
		},
		Proxy: ProxyConfig{
			HedgeEnabled:        true,
			HedgeDelayMS:        0,
			HedgeWidth:          3,
			JitterPenaltyWeight: 1.5,
		},
	}
}

// DefaultGcoreChannel returns the default disabled configuration for Gcore CDN.
func DefaultGcoreChannel() *ChannelConfig {
	return &ChannelConfig{
		Enabled:                    false,
		Listen:                     "0.0.0.0:1236",
		IPVersion:                  4,
		IPSources:                  []string{DefaultGcoreIPSource},
		SelectedProfiles:           []string{},
		IPBlacklist:                []string{},
		RandomIPs:                  true,
		SampleSubnetBits:           24,
		SubnetSampleCount:          1,
		MaxCandidates:              1500,
		ValidIPCount:               20,
		PoolSize:                   10,
		MinHealthyCount:            5,
		Concurrency:                100,
		ScanProbeConcurrency:       20,
		HealthConcurrencyEnabled:   true,
		HealthConcurrency:          20,
		HealthLatencyMultiplier:    1.5,
		RecoveryConcurrencyEnabled: true,
		RecoveryConcurrency:        10,
		TargetPort:                 443,
		TLS:                        true,
		AvailabilityCheckEnabled:   true,
		CheckURL:                   DefaultGcoreCheckURL,
		ExpectedStatus:             200,
		ProbeMode:                  "http",
		ScanProbeMode:              "http",
		HealthProbeMode:            "http",
		RecoveryProbeMode:          "http",
		MaxLatency:                 Duration(800 * time.Millisecond),
		DialTimeout:                Duration(3 * time.Second),
		Colos:                      []string{},
		ExcludeColos:               []string{},
		ScanIntervalEnabled:        true,
		ScanInterval:               Duration(6 * time.Hour),
		LatencyMonitorInterval:     Duration(2 * time.Second),
		HealthInterval:             Duration(60 * time.Second),
		HealthFailures:             3,
		RecoveryCooldown:           Duration(5 * time.Minute),
		RecoverySuccesses:          2,
		DNS: DNSConfig{
			RecordType: "auto", SyncCount: 1, TTL: 1, TokenEnv: "CF_API_TOKEN",
			Marker: "managed-by:cfnat-linux:gcore", LatencySyncEnabled: false, LatencySyncInterval: Duration(5 * time.Minute),
		},
		SpeedTest: SpeedTestConfig{
			Enabled: false, Mode: "http", URL: "",
			MaxBytes: 15 << 20, Streams: 1, Warmup: Duration(1000 * time.Millisecond), EarlyStop: true,
			MinMBps: 3, Timeout: Duration(5 * time.Second), MaxCandidates: 20, Concurrency: 2,
		},
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled: false, MinMBps: 2, Timeout: Duration(4 * time.Second), AutoBlacklist: false,
			BlacklistFailThreshold: 2, BlacklistFailWindow: Duration(24 * time.Hour),
			ExemptEnabled: true, ExemptList: []string{}, ForceTestList: []string{},
			ExemptDirectPoolEnabled: true, ExemptLatencyFilterEnabled: true, ExemptMaxLatency: Duration(800 * time.Millisecond),
			ExemptProbeMode: "tcp", ExemptLatencyConcurrency: 20,
			ExemptRecoveryEvictEnabled: true, ExemptRecoveryWindow: Duration(24 * time.Hour),
			ExemptRecoveryMaxRatio: 0.6, ExemptRecoveryMinSamples: 20,
			ExemptMaxPoolSize: 0, ExemptStandbyRefreshInterval: Duration(15 * time.Minute),
		},
		BlacklistSpeedTest: BlacklistSpeedTestConfig{
			Enabled: false, Interval: Duration(24 * time.Hour), Timeout: Duration(4 * time.Second), Concurrency: 2,
		},
		Proxy: ProxyConfig{
			HedgeEnabled:        true,
			HedgeDelayMS:        0,
			HedgeWidth:          3,
			JitterPenaltyWeight: 1.5,
		},
	}
}

// DefaultCloudFrontV6Channel returns the default disabled configuration for AWS CloudFront IPv6.
func DefaultCloudFrontV6Channel() *ChannelConfig {
	return &ChannelConfig{
		Enabled:                    false,
		Listen:                     "0.0.0.0:1237",
		IPVersion:                  6,
		IPSources:                  append([]string(nil), DefaultCloudFrontV6IPSources...),
		SelectedProfiles:           []string{},
		IPBlacklist:                []string{},
		RandomIPs:                  true,
		IPSampleMode:               "per_subnet",
		SampleSubnetBits:           48,
		SubnetSampleCount:          1,
		ScanUnlimitedCandidates:    true,
		ScanTCPTimeoutMS:           800,
		ScanFullProbe:              false,
		MaxIPsPerSubnet:            1,
		MaxCandidates:              2000,
		ValidIPCount:               25,
		PoolSize:                   15,
		MinHealthyCount:            5,
		Concurrency:                200,
		ScanProbeConcurrency:       25,
		HealthConcurrencyEnabled:   true,
		HealthConcurrency:          20,
		HealthLatencyMultiplier:    1.5,
		RecoveryConcurrencyEnabled: true,
		RecoveryConcurrency:        10,
		TargetPort:                 443,
		TLS:                        true,
		AvailabilityCheckEnabled:   true,
		CheckURL:                   DefaultCloudFrontCheckURL,
		ExpectedStatus:             200,
		ProbeMode:                  "http",
		ScanProbeMode:              "http",
		HealthProbeMode:            "http",
		RecoveryProbeMode:          "http",
		MaxLatency:                 Duration(300 * time.Millisecond),
		DialTimeout:                Duration(3 * time.Second),
		Colos:                      []string{},
		ExcludeColos:               append([]string(nil), DefaultCloudFrontExcludeColos...),
		ScanIntervalEnabled:        true,
		ScanInterval:               Duration(6 * time.Hour),
		LatencyMonitorInterval:     Duration(2 * time.Second),
		HealthInterval:             Duration(60 * time.Second),
		HealthFailures:             3,
		RecoveryCooldown:           Duration(5 * time.Minute),
		RecoverySuccesses:          2,
		DNS: DNSConfig{
			RecordType: "auto", SyncCount: 1, TTL: 1, TokenEnv: "CF_API_TOKEN",
			Marker: "managed-by:cfnat-linux:cloudfront_v6", LatencySyncEnabled: false, LatencySyncInterval: Duration(5 * time.Minute),
		},
		SpeedTest: SpeedTestConfig{
			Enabled: false, Mode: "http", URL: DefaultCloudFrontCheckURL,
			MaxBytes: 20 << 20, Streams: 1, Warmup: Duration(1500 * time.Millisecond), EarlyStop: true,
			MinMBps: 5, Timeout: Duration(8 * time.Second), MaxCandidates: 30, Concurrency: 2,
		},
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled: true, MinMBps: 5, Timeout: Duration(5 * time.Second), AutoBlacklist: false,
			BlacklistFailThreshold: 2, BlacklistFailWindow: Duration(24 * time.Hour),
			ExemptEnabled: true, ExemptList: []string{}, ForceTestList: []string{},
			ExemptDirectPoolEnabled: true, ExemptLatencyFilterEnabled: true, ExemptMaxLatency: Duration(300 * time.Millisecond),
			ExemptProbeMode: "tcp", ExemptLatencyConcurrency: 20,
			ExemptRecoveryEvictEnabled: true, ExemptRecoveryWindow: Duration(24 * time.Hour),
			ExemptRecoveryMaxRatio: 0.6, ExemptRecoveryMinSamples: 20,
			ExemptMaxPoolSize: 15, ExemptStandbyRefreshInterval: Duration(15 * time.Minute),
		},
		BlacklistSpeedTest: BlacklistSpeedTestConfig{
			Enabled: false, Interval: Duration(24 * time.Hour), Timeout: Duration(5 * time.Second), Concurrency: 2,
		},
		Proxy: ProxyConfig{
			HedgeEnabled:        true,
			HedgeDelayMS:        0,
			HedgeWidth:          3,
			JitterPenaltyWeight: 1.5,
		},
	}
}

// DefaultChannelConfig returns the default ChannelConfig for a secondary provider.
func DefaultChannelConfig(ch string) *ChannelConfig {
	switch hubproto.NormalizeProvider(ch) {
	case hubproto.ProviderCloudFront:
		return DefaultCloudFrontChannel()
	case hubproto.ProviderCloudFrontV6:
		return DefaultCloudFrontV6Channel()
	case hubproto.ProviderGcore:
		return DefaultGcoreChannel()
	default:
		return nil
	}
}

// ChannelEnabled reports whether the given channel is enabled.
// Cloudflare defaults to true when CloudflareEnabled is nil.
func (c Config) ChannelEnabled(ch string) bool {
	p := hubproto.NormalizeProvider(ch)
	if p == hubproto.ProviderCloudflare {
		return c.CloudflareEnabled == nil || *c.CloudflareEnabled
	}
	if c.Channels == nil {
		return false
	}
	cc := c.Channels[p]
	return cc != nil && cc.Enabled
}

// SetChannelEnabled updates the enabled flag for a channel.
func (c *Config) SetChannelEnabled(ch string, enabled bool) {
	p := hubproto.NormalizeProvider(ch)
	if p == hubproto.ProviderCloudflare {
		v := enabled
		c.CloudflareEnabled = &v
		return
	}
	if c.Channels == nil {
		c.Channels = map[string]*ChannelConfig{}
	}
	cc := c.Channels[p]
	if cc == nil {
		cc = DefaultChannelConfig(p)
		c.Channels[p] = cc
	}
	cc.Enabled = enabled
}

// ChannelStateFile derives the per-channel runtime state file path.
func ChannelStateFile(baseStateFile, ch string) string {
	p := hubproto.NormalizeProvider(ch)
	if p == hubproto.ProviderCloudflare {
		return baseStateFile
	}
	dir := filepath.Dir(baseStateFile)
	base := filepath.Base(baseStateFile)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	if ext == "" {
		ext = ".json"
	}
	if stem == "" {
		stem = "state"
	}
	return filepath.Join(dir, fmt.Sprintf("%s-%s%s", stem, p, ext))
}

func cloneStringSlice(in []string) []string {
	if in == nil {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func cloneChannelConfig(src *ChannelConfig) *ChannelConfig {
	if src == nil {
		return nil
	}
	cp := *src
	cp.IPSources = cloneStringSlice(src.IPSources)
	cp.SelectedProfiles = cloneStringSlice(src.SelectedProfiles)
	cp.IPBlacklist = cloneStringSlice(src.IPBlacklist)
	cp.Colos = cloneStringSlice(src.Colos)
	cp.ExcludeColos = cloneStringSlice(src.ExcludeColos)
	cp.PostPoolSpeedTest.ExemptList = cloneStringSlice(src.PostPoolSpeedTest.ExemptList)
	cp.PostPoolSpeedTest.ForceTestList = cloneStringSlice(src.PostPoolSpeedTest.ForceTestList)
	return &cp
}

// EnsureChannels guarantees secondary channel entries exist with defaults filled.
func (c *Config) EnsureChannels() {
	if c.Channels == nil {
		c.Channels = map[string]*ChannelConfig{}
	}
	if c.Channels[hubproto.ProviderCloudFront] == nil {
		c.Channels[hubproto.ProviderCloudFront] = DefaultCloudFrontChannel()
	}
	if c.Channels[hubproto.ProviderCloudFrontV6] == nil {
		c.Channels[hubproto.ProviderCloudFrontV6] = DefaultCloudFrontV6Channel()
	}
	if c.Channels[hubproto.ProviderGcore] == nil {
		c.Channels[hubproto.ProviderGcore] = DefaultGcoreChannel()
	}
	// Backfill zero-value fields on partial channel entries without clobbering user choices.
	for _, p := range hubproto.SecondaryProviders {
		def := DefaultChannelConfig(p)
		cc := c.Channels[p]
		if cc == nil || def == nil {
			continue
		}
		// Partial stub (e.g. {"enabled": true} written manually): inherit full defaults preserving Enabled.
		if cc.IPSources == nil && strings.TrimSpace(cc.Listen) == "" && cc.MaxCandidates == 0 && cc.PoolSize == 0 && cc.IPVersion == 0 {
			en := cc.Enabled
			cp := cloneChannelConfig(def)
			cp.Enabled = en
			c.Channels[p] = cp
			continue
		}
		if strings.TrimSpace(cc.Listen) == "" {
			cc.Listen = def.Listen
		}
		if cc.IPVersion == 0 {
			cc.IPVersion = def.IPVersion
		}
		if cc.IPSources == nil {
			cc.IPSources = cloneStringSlice(def.IPSources)
		}
		if cc.SelectedProfiles == nil {
			cc.SelectedProfiles = []string{}
		}
		if cc.IPBlacklist == nil {
			cc.IPBlacklist = []string{}
		}
		if cc.Colos == nil {
			cc.Colos = []string{}
		}
		if cc.ExcludeColos == nil {
			cc.ExcludeColos = cloneStringSlice(def.ExcludeColos)
		}
		if cc.MaxCandidates == 0 {
			cc.MaxCandidates = def.MaxCandidates
		}
		if cc.IPSampleMode == "" && hubproto.IsCloudFrontProvider(p) {
			cc.IPSampleMode = def.IPSampleMode
		}
		if cc.SampleSubnetBits == 0 {
			cc.SampleSubnetBits = def.SampleSubnetBits
		}
		if cc.SubnetSampleCount == 0 {
			cc.SubnetSampleCount = def.SubnetSampleCount
		}
		if cc.ValidIPCount == 0 {
			cc.ValidIPCount = def.ValidIPCount
		}
		if cc.PoolSize == 0 {
			cc.PoolSize = def.PoolSize
		}
		if cc.MinHealthyCount == 0 {
			cc.MinHealthyCount = def.MinHealthyCount
		}
		if cc.Concurrency == 0 {
			cc.Concurrency = def.Concurrency
		}
		if cc.ScanProbeConcurrency == 0 {
			cc.ScanProbeConcurrency = def.ScanProbeConcurrency
		}
		if cc.HealthConcurrency == 0 {
			cc.HealthConcurrency = def.HealthConcurrency
		}
		if cc.HealthLatencyMultiplier == 0 {
			cc.HealthLatencyMultiplier = def.HealthLatencyMultiplier
		}
		if cc.RecoveryConcurrency == 0 {
			cc.RecoveryConcurrency = def.RecoveryConcurrency
		}
		if cc.TargetPort == 0 {
			cc.TargetPort = def.TargetPort
		}
		if strings.TrimSpace(cc.CheckURL) == "" {
			cc.CheckURL = def.CheckURL
		}
		if cc.ExpectedStatus == 0 {
			cc.ExpectedStatus = def.ExpectedStatus
		}
		if cc.ProbeMode == "" {
			cc.ProbeMode = def.ProbeMode
		}
		if cc.ScanProbeMode == "" {
			cc.ScanProbeMode = cc.ProbeMode
		}
		if cc.HealthProbeMode == "" {
			cc.HealthProbeMode = cc.ProbeMode
		}
		if cc.RecoveryProbeMode == "" {
			cc.RecoveryProbeMode = cc.HealthProbeMode
		}
		if cc.MaxLatency == 0 {
			cc.MaxLatency = def.MaxLatency
		}
		if cc.DialTimeout == 0 {
			cc.DialTimeout = def.DialTimeout
		}
		if cc.ScanInterval == 0 {
			cc.ScanInterval = def.ScanInterval
		}
		if cc.LatencyMonitorInterval == 0 {
			cc.LatencyMonitorInterval = def.LatencyMonitorInterval
		}
		if cc.HealthInterval == 0 {
			cc.HealthInterval = def.HealthInterval
		}
		if cc.HealthFailures == 0 {
			cc.HealthFailures = def.HealthFailures
		}
		if cc.RecoveryCooldown == 0 {
			cc.RecoveryCooldown = def.RecoveryCooldown
		}
		if cc.RecoverySuccesses == 0 {
			cc.RecoverySuccesses = def.RecoverySuccesses
		}
		if cc.DNS.RecordType == "" {
			cc.DNS.RecordType = "auto"
		}
		if cc.DNS.SyncCount == 0 {
			cc.DNS.SyncCount = 1
		}
		if cc.DNS.TTL == 0 {
			cc.DNS.TTL = 1
		}
		if cc.DNS.TokenEnv == "" {
			cc.DNS.TokenEnv = "CF_API_TOKEN"
		}
		if strings.TrimSpace(cc.DNS.Marker) == "" {
			cc.DNS.Marker = def.DNS.Marker
		}
		if cc.DNS.LatencySyncInterval == 0 {
			cc.DNS.LatencySyncInterval = def.DNS.LatencySyncInterval
		}
		if cc.SpeedTest.Mode == "" {
			cc.SpeedTest.Mode = def.SpeedTest.Mode
		}
		if cc.SpeedTest.Streams == 0 {
			cc.SpeedTest.Streams = def.SpeedTest.Streams
		}
		if cc.SpeedTest.Timeout == 0 {
			cc.SpeedTest.Timeout = def.SpeedTest.Timeout
		}
		if cc.SpeedTest.MaxCandidates == 0 {
			cc.SpeedTest.MaxCandidates = def.SpeedTest.MaxCandidates
		}
		if cc.SpeedTest.Concurrency == 0 {
			cc.SpeedTest.Concurrency = def.SpeedTest.Concurrency
		}
		if cc.SpeedTest.MinMBps == 0 {
			cc.SpeedTest.MinMBps = def.SpeedTest.MinMBps
		}
		if cc.PostPoolSpeedTest.MinMBps == 0 {
			cc.PostPoolSpeedTest.MinMBps = def.PostPoolSpeedTest.MinMBps
		}
		if cc.PostPoolSpeedTest.Timeout == 0 {
			cc.PostPoolSpeedTest.Timeout = def.PostPoolSpeedTest.Timeout
		}
		if cc.PostPoolSpeedTest.BlacklistFailThreshold == 0 {
			cc.PostPoolSpeedTest.BlacklistFailThreshold = def.PostPoolSpeedTest.BlacklistFailThreshold
		}
		if cc.PostPoolSpeedTest.BlacklistFailWindow == 0 {
			cc.PostPoolSpeedTest.BlacklistFailWindow = def.PostPoolSpeedTest.BlacklistFailWindow
		}
		if cc.PostPoolSpeedTest.ExemptList == nil {
			cc.PostPoolSpeedTest.ExemptList = []string{}
		}
		if cc.PostPoolSpeedTest.ForceTestList == nil {
			cc.PostPoolSpeedTest.ForceTestList = []string{}
		}
		if cc.PostPoolSpeedTest.ExemptMaxLatency == 0 {
			cc.PostPoolSpeedTest.ExemptMaxLatency = def.PostPoolSpeedTest.ExemptMaxLatency
		}
		if cc.PostPoolSpeedTest.ExemptProbeMode == "" {
			cc.PostPoolSpeedTest.ExemptProbeMode = def.PostPoolSpeedTest.ExemptProbeMode
		}
		if cc.PostPoolSpeedTest.ExemptLatencyConcurrency == 0 {
			cc.PostPoolSpeedTest.ExemptLatencyConcurrency = def.PostPoolSpeedTest.ExemptLatencyConcurrency
		}
		if cc.PostPoolSpeedTest.ExemptRecoveryWindow == 0 {
			cc.PostPoolSpeedTest.ExemptRecoveryWindow = def.PostPoolSpeedTest.ExemptRecoveryWindow
		}
		if cc.PostPoolSpeedTest.ExemptRecoveryMaxRatio == 0 {
			cc.PostPoolSpeedTest.ExemptRecoveryMaxRatio = def.PostPoolSpeedTest.ExemptRecoveryMaxRatio
		}
		if cc.PostPoolSpeedTest.ExemptRecoveryMinSamples == 0 {
			cc.PostPoolSpeedTest.ExemptRecoveryMinSamples = def.PostPoolSpeedTest.ExemptRecoveryMinSamples
		}
		if cc.BlacklistSpeedTest.Interval == 0 {
			cc.BlacklistSpeedTest.Interval = def.BlacklistSpeedTest.Interval
		}
		if cc.BlacklistSpeedTest.Timeout == 0 {
			cc.BlacklistSpeedTest.Timeout = def.BlacklistSpeedTest.Timeout
		}
		if cc.BlacklistSpeedTest.Concurrency == 0 {
			cc.BlacklistSpeedTest.Concurrency = def.BlacklistSpeedTest.Concurrency
		}
		if cc.Proxy.HedgeWidth == 0 {
			cc.Proxy.HedgeWidth = def.Proxy.HedgeWidth
		}
	}
}

// ChannelView materializes a standalone Config representing channel ch.
// All global fields (Web, Management, Update, Shodan, NodeHub connection) are preserved;
// channel-specific fields (Listen, IPSources, CheckURL, DNS, SpeedTest, etc.) are overlaid.
func (c Config) ChannelView(ch string) Config {
	p := hubproto.NormalizeProvider(ch)
	view := c
	view.Provider = p
	view.Channels = nil
	view.IPSources = cloneStringSlice(c.IPSources)
	view.IPBlacklist = cloneStringSlice(c.IPBlacklist)
	view.Colos = cloneStringSlice(c.Colos)
	view.ExcludeColos = cloneStringSlice(c.ExcludeColos)
	view.PostPoolSpeedTest.ExemptList = cloneStringSlice(c.PostPoolSpeedTest.ExemptList)
	view.PostPoolSpeedTest.ForceTestList = cloneStringSlice(c.PostPoolSpeedTest.ForceTestList)
	view.NodeHub.SelectedProfiles = cloneStringSlice(c.NodeHub.SelectedProfiles)
	view.StateFile = ChannelStateFile(c.StateFile, p)

	if p == hubproto.ProviderCloudflare {
		return view
	}
	var cc *ChannelConfig
	if c.Channels != nil {
		cc = c.Channels[p]
	}
	if cc == nil {
		cc = DefaultChannelConfig(p)
	}
	view.Listen = cc.Listen
	view.IPVersion = cc.IPVersion
	view.IPSources = cloneStringSlice(cc.IPSources)
	view.NodeHub.SelectedProfiles = cloneStringSlice(cc.SelectedProfiles)
	view.IPBlacklist = cloneStringSlice(cc.IPBlacklist)
	view.RandomIPs = cc.RandomIPs
	view.IPSampleMode = cc.IPSampleMode
	view.SampleSubnetBits = cc.SampleSubnetBits
	view.SubnetSampleCount = cc.SubnetSampleCount
	view.ScanUnlimitedCandidates = cc.ScanUnlimitedCandidates
	view.ScanTCPTimeoutMS = cc.ScanTCPTimeoutMS
	view.ScanFullProbe = cc.ScanFullProbe
	view.MaxIPsPerSubnet = cc.MaxIPsPerSubnet
	view.MaxCandidates = cc.MaxCandidates
	view.ValidIPCount = cc.ValidIPCount
	view.PoolSize = cc.PoolSize
	view.MinHealthyCount = cc.MinHealthyCount
	view.Concurrency = cc.Concurrency
	view.ScanProbeConcurrency = cc.ScanProbeConcurrency
	view.HealthConcurrencyEnabled = cc.HealthConcurrencyEnabled
	view.HealthConcurrency = cc.HealthConcurrency
	view.HealthLatencyMultiplier = cc.HealthLatencyMultiplier
	view.RecoveryConcurrencyEnabled = cc.RecoveryConcurrencyEnabled
	view.RecoveryConcurrency = cc.RecoveryConcurrency
	view.TargetPort = cc.TargetPort
	view.TLS = cc.TLS
	view.TLSServerName = cc.TLSServerName
	view.InsecureSkipVerify = cc.InsecureSkipVerify
	view.AvailabilityCheckEnabled = cc.AvailabilityCheckEnabled
	view.CheckURL = cc.CheckURL
	view.ExpectedStatus = cc.ExpectedStatus
	view.ProbeMode = cc.ProbeMode
	view.ScanProbeMode = cc.ScanProbeMode
	view.HealthProbeMode = cc.HealthProbeMode
	view.RecoveryProbeMode = cc.RecoveryProbeMode
	view.MaxLatency = cc.MaxLatency
	view.DialTimeout = cc.DialTimeout
	view.Colos = cloneStringSlice(cc.Colos)
	view.ExcludeColos = cloneStringSlice(cc.ExcludeColos)
	view.ScanIntervalEnabled = cc.ScanIntervalEnabled
	view.ScanInterval = cc.ScanInterval
	view.LatencyMonitorInterval = cc.LatencyMonitorInterval
	view.HealthInterval = cc.HealthInterval
	view.HealthFailures = cc.HealthFailures
	view.RecoveryCooldown = cc.RecoveryCooldown
	view.RecoverySuccesses = cc.RecoverySuccesses
	view.DNS = cc.DNS
	view.SpeedTest = cc.SpeedTest
	view.PostPoolSpeedTest = cc.PostPoolSpeedTest
	view.PostPoolSpeedTest.ExemptList = cloneStringSlice(cc.PostPoolSpeedTest.ExemptList)
	view.PostPoolSpeedTest.ForceTestList = cloneStringSlice(cc.PostPoolSpeedTest.ForceTestList)
	view.BlacklistSpeedTest = cc.BlacklistSpeedTest
	view.Proxy = cc.Proxy
	return view
}

// SetChannelFromView writes channel-scoped fields from view back into c.
func (c *Config) SetChannelFromView(ch string, view Config) {
	p := hubproto.NormalizeProvider(ch)
	if p == hubproto.ProviderCloudflare {
		c.Listen = view.Listen
		c.IPVersion = view.IPVersion
		c.IPSources = cloneStringSlice(view.IPSources)
		c.NodeHub.SelectedProfiles = cloneStringSlice(view.NodeHub.SelectedProfiles)
		c.IPBlacklist = cloneStringSlice(view.IPBlacklist)
		c.RandomIPs = view.RandomIPs
		c.IPSampleMode = view.IPSampleMode
		c.SampleSubnetBits = view.SampleSubnetBits
		c.SubnetSampleCount = view.SubnetSampleCount
		c.ScanUnlimitedCandidates = view.ScanUnlimitedCandidates
		c.ScanTCPTimeoutMS = view.ScanTCPTimeoutMS
		c.ScanFullProbe = view.ScanFullProbe
		c.MaxIPsPerSubnet = view.MaxIPsPerSubnet
		c.MaxCandidates = view.MaxCandidates
		c.ValidIPCount = view.ValidIPCount
		c.PoolSize = view.PoolSize
		c.MinHealthyCount = view.MinHealthyCount
		c.Concurrency = view.Concurrency
		c.ScanProbeConcurrency = view.ScanProbeConcurrency
		c.HealthConcurrencyEnabled = view.HealthConcurrencyEnabled
		c.HealthConcurrency = view.HealthConcurrency
		c.HealthLatencyMultiplier = view.HealthLatencyMultiplier
		c.RecoveryConcurrencyEnabled = view.RecoveryConcurrencyEnabled
		c.RecoveryConcurrency = view.RecoveryConcurrency
		c.TargetPort = view.TargetPort
		c.TLS = view.TLS
		c.TLSServerName = view.TLSServerName
		c.InsecureSkipVerify = view.InsecureSkipVerify
		c.AvailabilityCheckEnabled = view.AvailabilityCheckEnabled
		c.CheckURL = view.CheckURL
		c.ExpectedStatus = view.ExpectedStatus
		c.ProbeMode = view.ProbeMode
		c.ScanProbeMode = view.ScanProbeMode
		c.HealthProbeMode = view.HealthProbeMode
		c.RecoveryProbeMode = view.RecoveryProbeMode
		c.MaxLatency = view.MaxLatency
		c.DialTimeout = view.DialTimeout
		c.Colos = cloneStringSlice(view.Colos)
		c.ExcludeColos = cloneStringSlice(view.ExcludeColos)
		c.ScanIntervalEnabled = view.ScanIntervalEnabled
		c.ScanInterval = view.ScanInterval
		c.LatencyMonitorInterval = view.LatencyMonitorInterval
		c.HealthInterval = view.HealthInterval
		c.HealthFailures = view.HealthFailures
		c.RecoveryCooldown = view.RecoveryCooldown
		c.RecoverySuccesses = view.RecoverySuccesses
		c.DNS = view.DNS
		c.SpeedTest = view.SpeedTest
		c.PostPoolSpeedTest = view.PostPoolSpeedTest
		c.PostPoolSpeedTest.ExemptList = cloneStringSlice(view.PostPoolSpeedTest.ExemptList)
		c.PostPoolSpeedTest.ForceTestList = cloneStringSlice(view.PostPoolSpeedTest.ForceTestList)
		c.BlacklistSpeedTest = view.BlacklistSpeedTest
		c.Proxy = view.Proxy
		return
	}
	c.EnsureChannels()
	enabled := c.ChannelEnabled(p)
	c.Channels[p] = &ChannelConfig{
		Enabled:                    enabled,
		Listen:                     view.Listen,
		IPVersion:                  view.IPVersion,
		IPSources:                  cloneStringSlice(view.IPSources),
		SelectedProfiles:           cloneStringSlice(view.NodeHub.SelectedProfiles),
		IPBlacklist:                cloneStringSlice(view.IPBlacklist),
		RandomIPs:                  view.RandomIPs,
		IPSampleMode:               view.IPSampleMode,
		SampleSubnetBits:           view.SampleSubnetBits,
		SubnetSampleCount:          view.SubnetSampleCount,
		ScanUnlimitedCandidates:    view.ScanUnlimitedCandidates,
		ScanTCPTimeoutMS:           view.ScanTCPTimeoutMS,
		ScanFullProbe:              view.ScanFullProbe,
		MaxIPsPerSubnet:            view.MaxIPsPerSubnet,
		MaxCandidates:              view.MaxCandidates,
		ValidIPCount:               view.ValidIPCount,
		PoolSize:                   view.PoolSize,
		MinHealthyCount:            view.MinHealthyCount,
		Concurrency:                view.Concurrency,
		ScanProbeConcurrency:       view.ScanProbeConcurrency,
		HealthConcurrencyEnabled:   view.HealthConcurrencyEnabled,
		HealthConcurrency:          view.HealthConcurrency,
		HealthLatencyMultiplier:    view.HealthLatencyMultiplier,
		RecoveryConcurrencyEnabled: view.RecoveryConcurrencyEnabled,
		RecoveryConcurrency:        view.RecoveryConcurrency,
		TargetPort:                 view.TargetPort,
		TLS:                        view.TLS,
		TLSServerName:              view.TLSServerName,
		InsecureSkipVerify:         view.InsecureSkipVerify,
		AvailabilityCheckEnabled:   view.AvailabilityCheckEnabled,
		CheckURL:                   view.CheckURL,
		ExpectedStatus:             view.ExpectedStatus,
		ProbeMode:                  view.ProbeMode,
		ScanProbeMode:              view.ScanProbeMode,
		HealthProbeMode:            view.HealthProbeMode,
		RecoveryProbeMode:          view.RecoveryProbeMode,
		MaxLatency:                 view.MaxLatency,
		DialTimeout:                view.DialTimeout,
		Colos:                      cloneStringSlice(view.Colos),
		ExcludeColos:               cloneStringSlice(view.ExcludeColos),
		ScanIntervalEnabled:        view.ScanIntervalEnabled,
		ScanInterval:               view.ScanInterval,
		LatencyMonitorInterval:     view.LatencyMonitorInterval,
		HealthInterval:             view.HealthInterval,
		HealthFailures:             view.HealthFailures,
		RecoveryCooldown:           view.RecoveryCooldown,
		RecoverySuccesses:          view.RecoverySuccesses,
		DNS:                        view.DNS,
		SpeedTest:                  view.SpeedTest,
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled:                    view.PostPoolSpeedTest.Enabled,
			MinMBps:                    view.PostPoolSpeedTest.MinMBps,
			Timeout:                    view.PostPoolSpeedTest.Timeout,
			AutoBlacklist:              view.PostPoolSpeedTest.AutoBlacklist,
			BlacklistFailThreshold:     view.PostPoolSpeedTest.BlacklistFailThreshold,
			BlacklistFailWindow:        view.PostPoolSpeedTest.BlacklistFailWindow,
			ExemptEnabled:              view.PostPoolSpeedTest.ExemptEnabled,
			ExemptList:                 cloneStringSlice(view.PostPoolSpeedTest.ExemptList),
			ForceTestList:              cloneStringSlice(view.PostPoolSpeedTest.ForceTestList),
			ExemptDirectPoolEnabled:    view.PostPoolSpeedTest.ExemptDirectPoolEnabled,
			ExemptLatencyFilterEnabled: view.PostPoolSpeedTest.ExemptLatencyFilterEnabled,
			ExemptMaxLatency:           view.PostPoolSpeedTest.ExemptMaxLatency,
			ExemptProbeMode:            view.PostPoolSpeedTest.ExemptProbeMode,
			ExemptLatencyConcurrency:   view.PostPoolSpeedTest.ExemptLatencyConcurrency,
			ExemptRecoveryEvictEnabled: view.PostPoolSpeedTest.ExemptRecoveryEvictEnabled,
			ExemptRecoveryWindow:       view.PostPoolSpeedTest.ExemptRecoveryWindow,
			ExemptRecoveryMaxRatio:       view.PostPoolSpeedTest.ExemptRecoveryMaxRatio,
			ExemptRecoveryMinSamples:     view.PostPoolSpeedTest.ExemptRecoveryMinSamples,
			ExemptMaxPoolSize:            view.PostPoolSpeedTest.ExemptMaxPoolSize,
			ExemptStandbyRefreshInterval: view.PostPoolSpeedTest.ExemptStandbyRefreshInterval,
		},
		BlacklistSpeedTest: view.BlacklistSpeedTest,
		Proxy:              view.Proxy,
	}
}

// EffectiveDNSRecordType resolves "auto" to "A" or "AAAA" based on ipVersion.
func EffectiveDNSRecordType(recordType string, ipVersion int) string {
	want := "A"
	if ipVersion == 6 {
		want = "AAAA"
	}
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	if rt == "" || rt == "AUTO" {
		return want
	}
	return rt
}

func validateChannelConfig(ch string, view *Config) error {
	prefix := ""
	if ch != hubproto.ProviderCloudflare {
		prefix = fmt.Sprintf("[%s] ", ch)
	}
	if view.Listen == "" {
		return fmt.Errorf("%slisten 不能为空", prefix)
	}
	_, listenPort, err := net.SplitHostPort(view.Listen)
	if err != nil {
		return fmt.Errorf("%slisten 格式无效，应类似 0.0.0.0:1234 或 [::]:1234: %w", prefix, err)
	}
	port, err := strconv.Atoi(listenPort)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("%slisten 端口必须在 1-65535 范围内", prefix)
	}
	if view.IPVersion != 4 && view.IPVersion != 6 {
		return fmt.Errorf("%sip_version 只能是 4 或 6", prefix)
	}
	for _, item := range view.IPBlacklist {
		if _, err := netipOrPrefix(item); err != nil {
			return fmt.Errorf("%sip_blacklist 包含无效 IP 或 CIDR: %q", prefix, item)
		}
	}
	for _, item := range view.PostPoolSpeedTest.ExemptList {
		if _, err := netipOrPrefix(item); err != nil {
			return fmt.Errorf("%spost_pool_speed_test.exempt_list 包含无效 IP 或 CIDR: %q", prefix, item)
		}
	}
	for _, item := range view.PostPoolSpeedTest.ForceTestList {
		if _, err := netipOrPrefix(item); err != nil {
			return fmt.Errorf("%spost_pool_speed_test.force_test_list 包含无效 IP 或 CIDR: %q", prefix, item)
		}
	}
	if view.MaxCandidates < 1 || view.Concurrency < 1 || view.ScanProbeConcurrency < 1 || view.HealthConcurrency < 1 || view.RecoveryConcurrency < 1 || view.ValidIPCount < 1 || view.PoolSize < 1 || view.MinHealthyCount < 1 {
		return fmt.Errorf("%s候选数、并发数、复筛并发、健康检查并发、冷却恢复并发、有效 IP 数、池大小和最小健康 IP 数必须大于 0", prefix)
	}
	if m := strings.ToLower(strings.TrimSpace(view.IPSampleMode)); m != "" && m != "per_subnet" && m != "all" && m != "prefix_balanced" {
		return fmt.Errorf("%sip_sample_mode 只能是 per_subnet、all 或 prefix_balanced", prefix)
	}
	if view.SampleSubnetBits != 0 {
		if view.IPVersion == 6 {
			if view.SampleSubnetBits < 32 || view.SampleSubnetBits > 64 {
				return fmt.Errorf("%ssample_subnet_bits 在 IPv6 模式下必须在 32 到 64 之间", prefix)
			}
		} else {
			if view.SampleSubnetBits < 16 || view.SampleSubnetBits > 32 {
				return fmt.Errorf("%ssample_subnet_bits 必须在 16 到 32 之间", prefix)
			}
		}
	}
	if view.SubnetSampleCount != 0 && (view.SubnetSampleCount < 1 || view.SubnetSampleCount > 16) {
		return fmt.Errorf("%ssubnet_sample_count 必须在 1 到 16 之间", prefix)
	}
	if view.ScanTCPTimeoutMS != 0 && (view.ScanTCPTimeoutMS < 200 || view.ScanTCPTimeoutMS > 10000) {
		return fmt.Errorf("%sscan_tcp_timeout_ms 必须为 0（跟随 dial_timeout）或在 200 到 10000 之间", prefix)
	}
	if view.MaxIPsPerSubnet < 0 || view.MaxIPsPerSubnet > 16 {
		return fmt.Errorf("%smax_ips_per_subnet 必须在 0 到 16 之间", prefix)
	}
	if view.PostPoolSpeedTest.ExemptMaxPoolSize < 0 || view.PostPoolSpeedTest.ExemptMaxPoolSize > 1000 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_max_pool_size 必须在 0 到 1000 之间", prefix)
	}
	if iv := view.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value(); iv < 0 || (iv > 0 && (iv < time.Minute || iv > 24*time.Hour)) {
		return fmt.Errorf("%spost_pool_speed_test.exempt_standby_refresh_interval 必须为 0s（关闭）或在 1m 到 24h 之间", prefix)
	}
	if view.HealthLatencyMultiplier == 0 {
		view.HealthLatencyMultiplier = 1.5
	}
	if view.HealthLatencyMultiplier < 1.0 || view.HealthLatencyMultiplier > 3.0 {
		return fmt.Errorf("%shealth_latency_multiplier 必须在 1.0 到 3.0 之间", prefix)
	}
	if view.Proxy.HedgeWidth == 0 {
		view.Proxy.HedgeWidth = 3
	}
	if view.Proxy.HedgeDelayMS != 0 && (view.Proxy.HedgeDelayMS < 50 || view.Proxy.HedgeDelayMS > 1000) {
		return fmt.Errorf("%sproxy.hedge_delay_ms 必须为 0（自适应）或在 50 到 1000 之间", prefix)
	}
	if view.Proxy.HedgeWidth < 2 || view.Proxy.HedgeWidth > 4 {
		return fmt.Errorf("%sproxy.hedge_width 必须在 2 到 4 之间", prefix)
	}
	if view.Proxy.JitterPenaltyWeight < 0 || view.Proxy.JitterPenaltyWeight > 3.0 {
		return fmt.Errorf("%sproxy.jitter_penalty_weight 必须在 0.0 到 3.0 之间", prefix)
	}
	if view.PoolSize > view.ValidIPCount {
		return fmt.Errorf("%spool_size 不能大于 valid_ip_count", prefix)
	}
	if view.MinHealthyCount > view.PoolSize {
		return fmt.Errorf("%smin_healthy_count 不能大于 pool_size", prefix)
	}
	if view.TargetPort < 1 || view.TargetPort > 65535 {
		return fmt.Errorf("%starget_port 超出范围", prefix)
	}
	if err := validateProbeModeField(prefix+"probe_mode", view.ProbeMode); err != nil {
		return err
	}
	if err := validateProbeModeField(prefix+"scan_probe_mode", view.ScanProbeMode); err != nil {
		return err
	}
	if err := validateProbeModeField(prefix+"health_probe_mode", view.HealthProbeMode); err != nil {
		return err
	}
	if err := validateProbeModeField(prefix+"recovery_probe_mode", view.RecoveryProbeMode); err != nil {
		return err
	}
	if err := validateProbeModeField(prefix+"post_pool_speed_test.exempt_probe_mode", view.PostPoolSpeedTest.ExemptProbeMode); err != nil {
		return err
	}
	if view.RecoverySuccesses < 1 {
		return fmt.Errorf("%srecovery_successes 必须大于 0", prefix)
	}
	if view.MaxLatency.Value() <= 0 || view.DialTimeout.Value() <= 0 || view.ScanInterval.Value() <= 0 || view.HealthInterval.Value() <= 0 || view.LatencyMonitorInterval.Value() <= 0 || view.RecoveryCooldown.Value() <= 0 {
		return fmt.Errorf("%s超时时间必须大于 0", prefix)
	}
	view.SpeedTest.Mode = strings.ToLower(strings.TrimSpace(view.SpeedTest.Mode))
	if view.SpeedTest.Mode == "" {
		view.SpeedTest.Mode = "http"
	}
	if view.SpeedTest.Mode != "http" && view.SpeedTest.Mode != "ws" {
		return fmt.Errorf("%sspeed_test.mode 只能是 http 或 ws", prefix)
	}
	if view.SpeedTest.Streams == 0 {
		view.SpeedTest.Streams = 1
	}
	if view.SpeedTest.Streams < 1 || view.SpeedTest.Streams > 4 {
		return fmt.Errorf("%sspeed_test.streams 必须在 1-4 范围内", prefix)
	}
	if view.SpeedTest.Warmup.Value() < 0 || view.SpeedTest.Warmup.Value() > 10*time.Second {
		return fmt.Errorf("%sspeed_test.warmup 必须在 0s-10s 范围内", prefix)
	}
	if view.SpeedTest.MaxBytes < 0 || view.SpeedTest.MaxBytes > 512<<20 {
		return fmt.Errorf("%sspeed_test.max_bytes 必须在 0 到 512MB 之间", prefix)
	}
	if view.SpeedTest.URL != "" || view.SpeedTest.Enabled || view.PostPoolSpeedTest.Enabled || view.BlacklistSpeedTest.Enabled {
		su, err := url.Parse(view.SpeedTest.URL)
		if err != nil || su.Hostname() == "" || (su.Scheme != "http" && su.Scheme != "https" && su.Scheme != "ws" && su.Scheme != "wss") {
			return fmt.Errorf("%sspeed_test.url 无效，必须是 http/https/ws/wss URL: %q", prefix, view.SpeedTest.URL)
		}
		if view.SpeedTest.Mode == "ws" && (view.SpeedTest.Enabled || view.PostPoolSpeedTest.Enabled || view.BlacklistSpeedTest.Enabled) && strings.EqualFold(su.Hostname(), "speed.cloudflare.com") {
			return fmt.Errorf("%sWebSocket 测速模式不支持默认的 speed.cloudflare.com，请填写自建 Worker 地址（如 wss://你的域名/ws）", prefix)
		}
	}
	if view.SpeedTest.Enabled {
		if view.SpeedTest.MinMBps <= 0 {
			return fmt.Errorf("%s启用测速筛选时 speed_test.min_mbps 必须大于 0", prefix)
		}
		if view.SpeedTest.Timeout.Value() <= 0 {
			return fmt.Errorf("%sspeed_test.timeout 必须大于 0", prefix)
		}
		if view.SpeedTest.MaxCandidates < 1 {
			return fmt.Errorf("%sspeed_test.max_candidates 必须大于 0", prefix)
		}
		if view.SpeedTest.Concurrency < 1 {
			return fmt.Errorf("%sspeed_test.concurrency 必须大于 0", prefix)
		}
	}
	if view.PostPoolSpeedTest.BlacklistFailThreshold == 0 {
		view.PostPoolSpeedTest.BlacklistFailThreshold = 2
	}
	if view.PostPoolSpeedTest.BlacklistFailThreshold < 1 || view.PostPoolSpeedTest.BlacklistFailThreshold > 5 {
		return fmt.Errorf("%spost_pool_speed_test.blacklist_fail_threshold 必须在 1-5 范围内", prefix)
	}
	if view.PostPoolSpeedTest.BlacklistFailWindow.Value() < 0 || view.PostPoolSpeedTest.BlacklistFailWindow.Value() > 720*time.Hour {
		return fmt.Errorf("%spost_pool_speed_test.blacklist_fail_window 必须在 0-720h 范围内", prefix)
	}
	if view.PostPoolSpeedTest.Enabled {
		if view.PostPoolSpeedTest.MinMBps <= 0 {
			return fmt.Errorf("%s启用入池后测速筛选时 post_pool_speed_test.min_mbps 必须大于 0", prefix)
		}
		if view.PostPoolSpeedTest.Timeout.Value() <= 0 {
			return fmt.Errorf("%spost_pool_speed_test.timeout 必须大于 0", prefix)
		}
	}
	if view.PostPoolSpeedTest.ExemptRecoveryWindow.Value() <= 0 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_recovery_window 必须大于 0", prefix)
	}
	if view.PostPoolSpeedTest.ExemptMaxLatency.Value() <= 0 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_max_latency 必须大于 0", prefix)
	}
	if view.PostPoolSpeedTest.ExemptLatencyConcurrency < 1 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_latency_concurrency 必须大于 0", prefix)
	}
	if view.PostPoolSpeedTest.ExemptRecoveryMaxRatio <= 0 || view.PostPoolSpeedTest.ExemptRecoveryMaxRatio > 1 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_recovery_max_ratio 必须大于 0 且小于等于 1", prefix)
	}
	if view.PostPoolSpeedTest.ExemptRecoveryMinSamples < 1 {
		return fmt.Errorf("%spost_pool_speed_test.exempt_recovery_min_samples 必须大于 0", prefix)
	}
	if view.BlacklistSpeedTest.Enabled {
		if view.BlacklistSpeedTest.Interval.Value() <= 0 {
			return fmt.Errorf("%sblacklist_speed_test.interval 必须大于 0", prefix)
		}
		if view.BlacklistSpeedTest.Interval.Value()%time.Hour != 0 {
			return fmt.Errorf("%sblacklist_speed_test.interval 必须以小时为单位，例如 1h、24h", prefix)
		}
		if view.BlacklistSpeedTest.Timeout.Value() <= 0 {
			return fmt.Errorf("%sblacklist_speed_test.timeout 必须大于 0", prefix)
		}
		if view.BlacklistSpeedTest.Concurrency < 1 {
			return fmt.Errorf("%sblacklist_speed_test.concurrency 必须大于 0", prefix)
		}
		if view.PostPoolSpeedTest.MinMBps <= 0 {
			return fmt.Errorf("%s启用黑名单 IP 定时测速时 post_pool_speed_test.min_mbps 必须大于 0", prefix)
		}
	}
	if view.DNS.LatencySyncInterval.Value() <= 0 {
		return fmt.Errorf("%scloudflare_dns.latency_sync_interval 必须大于 0", prefix)
	}
	u, err := url.Parse(view.CheckURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%scheck_url 无效: %q", prefix, view.CheckURL)
	}
	if view.ExpectedStatus < 100 || view.ExpectedStatus > 599 {
		return fmt.Errorf("%sexpected_status 必须在 100 到 599 之间", prefix)
	}
	if view.TLS && u.Scheme != "https" {
		return fmt.Errorf("%stls=true 时 check_url 必须使用 https", prefix)
	}
	for i := range view.Colos {
		view.Colos[i] = strings.ToUpper(strings.TrimSpace(view.Colos[i]))
		if view.Colos[i] != "" && !IsValidColoForProvider(ch, view.Colos[i]) {
			return fmt.Errorf("%scolos 包含无效地区码: %q", prefix, view.Colos[i])
		}
	}
	view.Colos = normalizeList(view.Colos)
	for i := range view.ExcludeColos {
		view.ExcludeColos[i] = strings.ToUpper(strings.TrimSpace(view.ExcludeColos[i]))
		if view.ExcludeColos[i] != "" && !IsValidColoForProvider(ch, view.ExcludeColos[i]) {
			return fmt.Errorf("%sexclude_colos 包含无效地区码: %q", prefix, view.ExcludeColos[i])
		}
	}
	view.ExcludeColos = normalizeList(view.ExcludeColos)

	if view.DNS.ZoneID != "" && !regexp.MustCompile(`^[A-Fa-f0-9]{32}$`).MatchString(view.DNS.ZoneID) {
		return fmt.Errorf("%scloudflare_dns.zone_id 必须是 32 位十六进制字符串", prefix)
	}
	if view.DNS.RecordName != "" && !validRecordName(view.DNS.RecordName) {
		return fmt.Errorf("%scloudflare_dns.record_name 不是有效的完整域名", prefix)
	}
	if view.DNS.Enabled {
		if view.DNS.ZoneID == "" || view.DNS.RecordName == "" {
			return fmt.Errorf("%s启用 Cloudflare DNS 时 zone_id 和 record_name 不能为空", prefix)
		}
		if view.DNS.SyncCount < 1 || view.DNS.SyncCount > view.PoolSize {
			return fmt.Errorf("%scloudflare_dns.sync_count 必须在 1 到 pool_size 之间", prefix)
		}
		if view.DNS.TTL != 1 && view.DNS.TTL < 60 {
			return fmt.Errorf("%scloudflare_dns.ttl 必须为 1（自动）或至少 60 秒", prefix)
		}
		if view.DNS.Proxied {
			return fmt.Errorf("%s优选 IP 记录必须设置 proxied=false，否则解析结果会被 Cloudflare Anycast 隐藏", prefix)
		}
		if strings.TrimSpace(view.DNS.Marker) == "" {
			return fmt.Errorf("%scloudflare_dns.marker 不能为空，以免误删非托管记录", prefix)
		}
		if view.DNS.LatencySyncEnabled && view.DNS.LatencySyncInterval.Value() <= 0 {
			return fmt.Errorf("%scloudflare_dns.latency_sync_interval 必须大于 0", prefix)
		}
		want := map[int]string{4: "A", 6: "AAAA"}[view.IPVersion]
		if view.DNS.RecordType == "" || strings.EqualFold(view.DNS.RecordType, "auto") {
			view.DNS.RecordType = want
		}
		if strings.ToUpper(view.DNS.RecordType) != want {
			return fmt.Errorf("%sIP v%d 必须使用 %s 记录", prefix, view.IPVersion, want)
		}
		view.DNS.RecordType = want
		if view.DNS.TokenEnv == "" {
			view.DNS.TokenEnv = "CF_API_TOKEN"
		}
	}
	return nil
}

func validateMultiChannelConstraints(c *Config) error {
	// 1. Validate listen port collisions across enabled channels and web.listen.
	usedPorts := map[string]string{}
	if c.Web.Enabled {
		if _, p, err := net.SplitHostPort(c.Web.Listen); err == nil {
			usedPorts[p] = "web"
		}
	}
	for _, ch := range hubproto.AllProviders {
		if !c.ChannelEnabled(ch) {
			continue
		}
		view := c.ChannelView(ch)
		_, p, err := net.SplitHostPort(view.Listen)
		if err != nil {
			continue
		}
		if owner, dup := usedPorts[p]; dup {
			return fmt.Errorf("通道 %s 监听端口 %s 与 %s 冲突", ch, p, owner)
		}
		usedPorts[p] = ch
	}

	// 2. Validate per-channel Cloudflare DNS record uniqueness across enabled DNS syncs.
	type dnsKey struct {
		zoneID     string
		recordName string
		recordType string
	}
	usedDNS := map[dnsKey]string{}
	for _, ch := range hubproto.AllProviders {
		view := c.ChannelView(ch)
		if !view.DNS.Enabled {
			continue
		}
		key := dnsKey{
			zoneID:     strings.ToLower(strings.TrimSpace(view.DNS.ZoneID)),
			recordName: strings.ToLower(strings.TrimSpace(view.DNS.RecordName)),
			recordType: EffectiveDNSRecordType(view.DNS.RecordType, view.IPVersion),
		}
		if owner, dup := usedDNS[key]; dup {
			return fmt.Errorf("通道 %s 与 %s 的 Cloudflare DNS 同步记录冲突（相同域名 %s %s），请使用不同子域名", owner, ch, key.recordName, key.recordType)
		}
		usedDNS[key] = ch
	}
	return nil
}

// ChannelConfigViewError checks and applies key/value updates targeting a specific channel.
func SetChannelKey(path, ch, key, value string) error {
	cfg, err := Load(path)
	if err != nil {
		return err
	}
	p := hubproto.NormalizeProvider(ch)
	if key == "enabled" {
		b, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("enabled 只能是 true 或 false")
		}
		cfg.SetChannelEnabled(p, b)
		return Save(path, cfg)
	}
	view := cfg.ChannelView(p)
	if err := applyKey(&view, key, value); err != nil {
		return err
	}
	view.normalizeExclusiveListsForWinner(key)
	cfg.SetChannelFromView(p, view)
	return Save(path, cfg)
}

// ApplyChannelUpdates applies multiple key/value updates for channel ch atomically.
func ApplyChannelUpdates(path, ch string, updates []KeyValue) error {
	cfg, err := Load(path)
	if err != nil {
		return err
	}
	p := hubproto.NormalizeProvider(ch)
	view := cfg.ChannelView(p)
	for _, kv := range updates {
		if kv.Key == "enabled" {
			b, err := strconv.ParseBool(kv.Value)
			if err != nil {
				return fmt.Errorf("enabled = %s: 只能是 true 或 false", kv.Value)
			}
			cfg.SetChannelEnabled(p, b)
			continue
		}
		if err := applyKey(&view, kv.Key, kv.Value); err != nil {
			return fmt.Errorf("%s = %s: %w", kv.Key, kv.Value, err)
		}
	}
	view.normalizeExclusiveLists()
	cfg.SetChannelFromView(p, view)
	return Save(path, cfg)
}
