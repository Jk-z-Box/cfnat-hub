package config

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

type Duration time.Duration

func (d Duration) Value() time.Duration { return time.Duration(d) }

func (d *Duration) UnmarshalJSON(data []byte) error {
	var value string
	if err := json.Unmarshal(data, &value); err != nil {
		return errors.New("持续时间必须是字符串，例如 300ms、60s、6h")
	}
	parsed, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	*d = Duration(parsed)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

type DNSConfig struct {
	Enabled             bool     `json:"enabled"`
	ZoneID              string   `json:"zone_id"`
	RecordName          string   `json:"record_name"`
	RecordType          string   `json:"record_type"`
	SyncCount           int      `json:"sync_count"`
	TTL                 int      `json:"ttl"`
	Proxied             bool     `json:"proxied"`
	TokenEnv            string   `json:"token_env"`
	Marker              string   `json:"marker"`
	LatencySyncEnabled  bool     `json:"latency_sync_enabled"`
	LatencySyncInterval Duration `json:"latency_sync_interval"`
}

type SpeedTestConfig struct {
	Enabled       bool     `json:"enabled"`
	Mode          string   `json:"mode,omitempty"`
	URL           string   `json:"url"`
	Token         string   `json:"token,omitempty"`
	MaxBytes      int64    `json:"max_bytes,omitempty"`
	Streams       int      `json:"streams,omitempty"`
	Warmup        Duration `json:"warmup"`
	EarlyStop     bool     `json:"early_stop"`
	MinMBps       float64  `json:"min_mbps"`
	Timeout       Duration `json:"timeout"`
	MaxCandidates int      `json:"max_candidates"`
	Concurrency   int      `json:"concurrency"`
}

type PostPoolSpeedTestConfig struct {
	Enabled                    bool     `json:"enabled"`
	MinMBps                    float64  `json:"min_mbps"`
	Timeout                    Duration `json:"timeout"`
	AutoBlacklist              bool     `json:"auto_blacklist"`
	BlacklistFailThreshold     int      `json:"blacklist_fail_threshold,omitempty"`
	BlacklistFailWindow        Duration `json:"blacklist_fail_window"`
	ExemptEnabled              bool     `json:"exempt_enabled"`
	ExemptList                 []string `json:"exempt_list"`
	ForceTestList              []string `json:"force_test_list"`
	ExemptDirectPoolEnabled    bool     `json:"exempt_direct_pool_enabled"`
	ExemptLatencyFilterEnabled bool     `json:"exempt_latency_filter_enabled"`
	ExemptMaxLatency           Duration `json:"exempt_max_latency"`
	ExemptProbeMode            string   `json:"exempt_probe_mode"`
	ExemptLatencyConcurrency   int      `json:"exempt_latency_concurrency"`
	ExemptRecoveryEvictEnabled bool     `json:"exempt_recovery_evict_enabled"`
	ExemptRecoveryWindow       Duration `json:"exempt_recovery_window"`
	ExemptRecoveryMaxRatio       float64  `json:"exempt_recovery_max_ratio"`
	ExemptRecoveryMinSamples     int      `json:"exempt_recovery_min_samples"`
	ExemptMaxPoolSize            int      `json:"exempt_max_pool_size,omitempty"`
	ExemptStandbyRefreshInterval Duration `json:"exempt_standby_refresh_interval,omitempty"`
}

type BlacklistSpeedTestConfig struct {
	Enabled     bool     `json:"enabled"`
	Interval    Duration `json:"interval"`
	Timeout     Duration `json:"timeout"`
	Concurrency int      `json:"concurrency"`
}

type ManagementConfig struct {
	PasswordEnabled bool   `json:"password_enabled"`
	PasswordSHA256  string `json:"password_sha256"`
}

type UpdateConfig struct {
	CheckEnabled      bool     `json:"check_enabled"`
	CheckInterval     Duration `json:"check_interval"`
	AutoUpdateEnabled bool     `json:"auto_update_enabled"`
	Repository        string   `json:"repository"`
}

type WebConfig struct {
	Enabled        bool   `json:"enabled"`
	Listen         string `json:"listen"`
	Username       string `json:"username"`
	PasswordSHA256 string `json:"password_sha256"`
}

type ShodanConfig struct {
	Enabled bool   `json:"enabled"`
	DataDir string `json:"data_dir"`
}

type ProxyConfig struct {
	HedgeEnabled        bool    `json:"hedge_enabled"`
	HedgeDelayMS        int     `json:"hedge_delay_ms"`
	HedgeWidth          int     `json:"hedge_width"`
	JitterPenaltyWeight float64 `json:"jitter_penalty_weight"`
}

type NodeHubConfig struct {
	Enabled          bool          `json:"enabled"`
	NodeID           string        `json:"node_id"`
	DeviceName       string        `json:"device_name"`
	Region           region.Region `json:"region"`
	ConnectionMode   string        `json:"connection_mode"` // "port" | "cdn"
	ServerHost       string        `json:"server_host"`
	ServerPort       int           `json:"server_port"`
	UseTLS           bool          `json:"use_tls"`
	WSPath           string        `json:"ws_path"`
	NodeToken        string        `json:"node_token,omitempty"`
	SyncLists        bool          `json:"sync_lists"`
	SyncBlacklist    bool          `json:"sync_blacklist"`
	SyncExempt       bool          `json:"sync_exempt"`
	SelectedProfiles []string      `json:"selected_profiles"`
}

func RandomNodeID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func RandomDeviceName() string {
	b := make([]byte, 3)
	_, _ = rand.Read(b)
	return "cfnat-" + hex.EncodeToString(b)
}

type Config struct {
	ConfigVersion              int                       `json:"config_version"`
	Provider                   string                    `json:"provider,omitempty"`
	CloudflareEnabled          *bool                     `json:"cloudflare_enabled,omitempty"`
	Listen                     string                    `json:"listen"`
	IPVersion                  int                       `json:"ip_version"`
	IPSources                  []string                  `json:"ip_sources"`
	IPBlacklist                []string                  `json:"ip_blacklist"`
	RandomIPs                  bool                      `json:"random_ips"`
	IPSampleMode               string                    `json:"ip_sample_mode,omitempty"`
	SampleSubnetBits           int                       `json:"sample_subnet_bits,omitempty"`
	SubnetSampleCount          int                       `json:"subnet_sample_count,omitempty"`
	ScanUnlimitedCandidates    bool                      `json:"scan_unlimited_candidates,omitempty"`
	ScanTCPTimeoutMS           int                       `json:"scan_tcp_timeout_ms,omitempty"`
	ScanFullProbe              bool                      `json:"scan_full_probe,omitempty"`
	MaxIPsPerSubnet            int                       `json:"max_ips_per_subnet,omitempty"`
	MaxCandidates              int                       `json:"max_candidates"`
	ValidIPCount               int                       `json:"valid_ip_count"`
	PoolSize                   int                       `json:"pool_size"`
	MinHealthyCount            int                       `json:"min_healthy_count"`
	Concurrency                int                       `json:"concurrency"`
	ScanProbeConcurrency       int                       `json:"scan_probe_concurrency"`
	HealthConcurrencyEnabled   bool                      `json:"health_concurrency_enabled"`
	HealthConcurrency          int                       `json:"health_concurrency"`
	HealthLatencyMultiplier    float64                   `json:"health_latency_multiplier"`
	RecoveryConcurrencyEnabled bool                      `json:"recovery_concurrency_enabled"`
	RecoveryConcurrency        int                       `json:"recovery_concurrency"`
	TargetPort                 int                       `json:"target_port"`
	TLS                        bool                      `json:"tls"`
	TLSServerName              string                    `json:"tls_server_name"`
	InsecureSkipVerify         bool                      `json:"insecure_skip_verify"`
	AvailabilityCheckEnabled   bool                      `json:"availability_check_enabled"`
	CheckURL                   string                    `json:"check_url"`
	ExpectedStatus             int                       `json:"expected_status"`
	ProbeMode                  string                    `json:"probe_mode"`
	ScanProbeMode              string                    `json:"scan_probe_mode"`
	HealthProbeMode            string                    `json:"health_probe_mode"`
	RecoveryProbeMode          string                    `json:"recovery_probe_mode"`
	MaxLatency                 Duration                  `json:"max_latency"`
	DialTimeout                Duration                  `json:"dial_timeout"`
	Colos                      []string                  `json:"colos"`
	ExcludeColos               []string                  `json:"exclude_colos,omitempty"`
	ScanIntervalEnabled        bool                      `json:"scan_interval_enabled"`
	ScanInterval               Duration                  `json:"scan_interval"`
	LatencyMonitorInterval     Duration                  `json:"latency_monitor_interval"`
	HealthInterval             Duration                  `json:"health_interval"`
	HealthFailures             int                       `json:"health_failures"`
	RecoveryCooldown           Duration                  `json:"recovery_cooldown"`
	RecoverySuccesses          int                       `json:"recovery_successes"`
	StateFile                  string                    `json:"state_file"`
	SourceCacheDir             string                    `json:"source_cache_dir"`
	LogLevel                   string                    `json:"log_level"`
	DNS                        DNSConfig                 `json:"cloudflare_dns"`
	SpeedTest                  SpeedTestConfig           `json:"speed_test"`
	PostPoolSpeedTest          PostPoolSpeedTestConfig   `json:"post_pool_speed_test"`
	BlacklistSpeedTest         BlacklistSpeedTestConfig  `json:"blacklist_speed_test"`
	Management                 ManagementConfig          `json:"management"`
	Update                     UpdateConfig              `json:"update"`
	Web                        WebConfig                 `json:"web"`
	Shodan                     ShodanConfig              `json:"shodan"`
	NodeHub                    NodeHubConfig             `json:"node_hub"`
	Proxy                      ProxyConfig               `json:"proxy"`
	Channels                   map[string]*ChannelConfig `json:"channels,omitempty"`
}

func Defaults() Config {
	return Config{
		ConfigVersion:              31,
		Listen:                     "0.0.0.0:1234",
		IPVersion:                  4,
		IPSources:                  []string{"https://www.cloudflare.com/ips-v4"},
		IPBlacklist:                []string{},
		RandomIPs:                  true,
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
		CheckURL:                   "https://cloudflare.com/cdn-cgi/trace",
		ExpectedStatus:             200,
		ProbeMode:                  "http",
		ScanProbeMode:              "http",
		HealthProbeMode:            "http",
		RecoveryProbeMode:          "http",
		MaxLatency:                 Duration(800 * time.Millisecond),
		DialTimeout:                Duration(3 * time.Second),
		ScanIntervalEnabled:        true,
		ScanInterval:               Duration(6 * time.Hour),
		LatencyMonitorInterval:     Duration(2 * time.Second),
		HealthInterval:             Duration(60 * time.Second),
		HealthFailures:             3,
		RecoveryCooldown:           Duration(5 * time.Minute),
		RecoverySuccesses:          2,
		StateFile:                  "/var/lib/cfnat/state.json",
		SourceCacheDir:             "/var/lib/cfnat/ip-cache",
		LogLevel:                   "info",
		DNS: DNSConfig{
			RecordType: "auto", SyncCount: 1, TTL: 1, TokenEnv: "CF_API_TOKEN",
			Marker: "managed-by:cfnat-linux", LatencySyncEnabled: false, LatencySyncInterval: Duration(5 * time.Minute),
		},
		SpeedTest: SpeedTestConfig{
			Enabled: false, Mode: "http", URL: "https://speed.cloudflare.com/__down?bytes=50000000",
			Streams: 1, Warmup: Duration(1500 * time.Millisecond), EarlyStop: true,
			MinMBps: 5, Timeout: Duration(10 * time.Second), MaxCandidates: 50, Concurrency: 3,
		},
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled: false, MinMBps: 1, Timeout: Duration(5 * time.Second), AutoBlacklist: false,
			BlacklistFailThreshold: 2, BlacklistFailWindow: Duration(24 * time.Hour),
			ExemptEnabled: true, ExemptList: []string{}, ForceTestList: []string{},
			ExemptDirectPoolEnabled: true, ExemptLatencyFilterEnabled: true, ExemptMaxLatency: Duration(800 * time.Millisecond),
			ExemptProbeMode: "tcp", ExemptLatencyConcurrency: 20,
			ExemptRecoveryEvictEnabled: true, ExemptRecoveryWindow: Duration(24 * time.Hour),
			ExemptRecoveryMaxRatio: 0.6, ExemptRecoveryMinSamples: 20,
			ExemptMaxPoolSize: 0, ExemptStandbyRefreshInterval: Duration(15 * time.Minute),
		},
		BlacklistSpeedTest: BlacklistSpeedTestConfig{
			Enabled: false, Interval: Duration(24 * time.Hour), Timeout: Duration(5 * time.Second), Concurrency: 3,
		},
		Management: ManagementConfig{PasswordEnabled: false},
		Update: UpdateConfig{
			CheckEnabled: true, CheckInterval: Duration(6 * time.Hour), AutoUpdateEnabled: false,
			Repository: "Jk-z-Box/cfnat-hub",
		},
		Web:    WebConfig{Enabled: true, Listen: "0.0.0.0:8787", Username: "admin", PasswordSHA256: "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918"},
		Shodan: ShodanConfig{Enabled: false, DataDir: "/var/lib/cfnat/shodan"},
		NodeHub: NodeHubConfig{
			Enabled:          false,
			ConnectionMode:   "port",
			ServerPort:       8787,
			WSPath:           hubproto.DefaultWSPath,
			SyncLists:        true,
			SyncBlacklist:    true,
			SyncExempt:       true,
			SelectedProfiles: []string{},
		},
		Proxy: ProxyConfig{
			HedgeEnabled:        true,
			HedgeDelayMS:        0,
			HedgeWidth:          3,
			JitterPenaltyWeight: 1.5,
		},
		ExcludeColos: []string{},
		Channels: map[string]*ChannelConfig{
			hubproto.ProviderCloudFront: DefaultCloudFrontChannel(),
			hubproto.ProviderGcore:      DefaultGcoreChannel(),
		},
	}
}

func Load(path string) (Config, error) {
	cfg := Defaults()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, err
	}
	cfg.normalizeExclusiveLists()
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	cfg.normalizeProbeModes()
	return cfg, nil
}

// Migrate upgrades only defaults known to be broken. User-selected endpoints are preserved.
func Migrate(path string) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return false, err
	}
	changed := false
	if raw["check_url"] == "https://cloudflaremirrors.com/debian/" {
		raw["check_url"] = "https://cloudflare.com/cdn-cgi/trace"
		changed = true
		if raw["tls_server_name"] == "cloudflaremirrors.com" {
			raw["tls_server_name"] = ""
		}
	}
	if _, ok := raw["availability_check_enabled"]; !ok {
		raw["availability_check_enabled"] = true
		changed = true
	}
	if _, ok := raw["source_cache_dir"]; !ok {
		raw["source_cache_dir"] = "/var/lib/cfnat/ip-cache"
		changed = true
	}
	if _, ok := raw["ip_blacklist"]; !ok {
		raw["ip_blacklist"] = []any{}
		changed = true
	}
	if _, ok := raw["min_healthy_count"]; !ok {
		raw["min_healthy_count"] = 5
		changed = true
	}
	if _, ok := raw["latency_monitor_interval"]; !ok {
		raw["latency_monitor_interval"] = "2s"
		changed = true
	}
	if _, ok := raw["probe_mode"]; !ok {
		raw["probe_mode"] = "http"
		changed = true
	}
	probeMode := "http"
	if value, ok := raw["probe_mode"].(string); ok && strings.TrimSpace(value) != "" {
		probeMode = value
	}
	if _, ok := raw["scan_probe_mode"]; !ok {
		raw["scan_probe_mode"] = probeMode
		changed = true
	}
	if _, ok := raw["health_probe_mode"]; !ok {
		raw["health_probe_mode"] = probeMode
		changed = true
	}
	if _, ok := raw["recovery_probe_mode"]; !ok {
		raw["recovery_probe_mode"] = probeMode
		changed = true
	}
	if _, ok := raw["recovery_cooldown"]; !ok {
		raw["recovery_cooldown"] = "5m"
		changed = true
	}
	if _, ok := raw["recovery_successes"]; !ok {
		raw["recovery_successes"] = 2
		changed = true
	}
	if _, ok := raw["scan_probe_concurrency"]; !ok {
		raw["scan_probe_concurrency"] = 20
		changed = true
	}
	if _, ok := raw["health_concurrency"]; !ok {
		raw["health_concurrency"] = 20
		changed = true
	}
	if _, ok := raw["health_concurrency_enabled"]; !ok {
		raw["health_concurrency_enabled"] = true
		changed = true
	}
	if _, ok := raw["health_latency_multiplier"]; !ok {
		raw["health_latency_multiplier"] = 1.5
		changed = true
	} else if v, ok := raw["health_latency_multiplier"].(float64); ok && v <= 0 {
		raw["health_latency_multiplier"] = 1.5
		changed = true
	}
	if _, ok := raw["recovery_concurrency"]; !ok {
		raw["recovery_concurrency"] = 10
		changed = true
	}
	if _, ok := raw["recovery_concurrency_enabled"]; !ok {
		raw["recovery_concurrency_enabled"] = true
		changed = true
	}
	if dns, ok := raw["cloudflare_dns"].(map[string]any); ok {
		if _, ok := dns["latency_sync_enabled"]; !ok {
			dns["latency_sync_enabled"] = false
			changed = true
		}
		if _, ok := dns["latency_sync_interval"]; !ok {
			dns["latency_sync_interval"] = "5m"
			changed = true
		}
	}
	if _, ok := raw["speed_test"]; !ok {
		raw["speed_test"] = map[string]any{
			"enabled": false, "mode": "http", "url": "https://speed.cloudflare.com/__down?bytes=50000000",
			"token": "", "streams": 1, "warmup": "1500ms", "early_stop": true,
			"min_mbps": 5, "timeout": "10s", "max_candidates": 50, "concurrency": 3,
		}
		changed = true
	} else if speed, ok := raw["speed_test"].(map[string]any); ok {
		if speed["url"] == "https://speed.cloudflare.com/__down?bytes=200000000" {
			speed["url"] = "https://speed.cloudflare.com/__down?bytes=50000000"
			changed = true
		}
		if _, ok := speed["concurrency"]; !ok {
			speed["concurrency"] = 3
			changed = true
		}
		if _, ok := speed["mode"]; !ok {
			speed["mode"] = "http"
			changed = true
		}
		if _, ok := speed["token"]; !ok {
			speed["token"] = ""
			changed = true
		}
		if _, ok := speed["streams"]; !ok {
			speed["streams"] = 1
			changed = true
		}
		if _, ok := speed["warmup"]; !ok {
			speed["warmup"] = "1500ms"
			changed = true
		}
		if _, ok := speed["early_stop"]; !ok {
			speed["early_stop"] = true
			changed = true
		}
	}
	if _, ok := raw["post_pool_speed_test"]; !ok {
		raw["post_pool_speed_test"] = map[string]any{
			"enabled": false, "min_mbps": 1, "timeout": "5s", "auto_blacklist": false,
			"blacklist_fail_threshold": 2, "blacklist_fail_window": "24h",
			"exempt_enabled": true, "exempt_list": []any{}, "force_test_list": []any{},
			"exempt_direct_pool_enabled": true, "exempt_latency_filter_enabled": true, "exempt_max_latency": "800ms",
			"exempt_probe_mode": "tcp", "exempt_latency_concurrency": 20,
			"exempt_recovery_evict_enabled": true, "exempt_recovery_window": "24h",
			"exempt_recovery_max_ratio": 0.6, "exempt_recovery_min_samples": 20,
		}
		changed = true
	} else if post, ok := raw["post_pool_speed_test"].(map[string]any); ok {
		if _, ok := post["enabled"]; !ok {
			post["enabled"] = false
			changed = true
		}
		if _, ok := post["min_mbps"]; !ok {
			post["min_mbps"] = 1
			changed = true
		}
		if _, ok := post["timeout"]; !ok {
			post["timeout"] = "5s"
			changed = true
		}
		if _, ok := post["auto_blacklist"]; !ok {
			post["auto_blacklist"] = false
			changed = true
		}
		if _, ok := post["blacklist_fail_threshold"]; !ok {
			post["blacklist_fail_threshold"] = 2
			changed = true
		}
		if _, ok := post["blacklist_fail_window"]; !ok {
			post["blacklist_fail_window"] = "24h"
			changed = true
		}
		if _, ok := post["exempt_enabled"]; !ok {
			post["exempt_enabled"] = true
			changed = true
		}
		if _, ok := post["exempt_list"]; !ok {
			post["exempt_list"] = []any{}
			changed = true
		}
		if _, ok := post["force_test_list"]; !ok {
			post["force_test_list"] = []any{}
			changed = true
		}
		if _, ok := post["exempt_direct_pool_enabled"]; !ok {
			post["exempt_direct_pool_enabled"] = true
			changed = true
		}
		if _, ok := post["exempt_latency_filter_enabled"]; !ok {
			post["exempt_latency_filter_enabled"] = true
			changed = true
		}
		if _, ok := post["exempt_max_latency"]; !ok {
			if value, ok := raw["max_latency"].(string); ok && strings.TrimSpace(value) != "" {
				post["exempt_max_latency"] = value
			} else {
				post["exempt_max_latency"] = "800ms"
			}
			changed = true
		}
		if _, ok := post["exempt_probe_mode"]; !ok {
			post["exempt_probe_mode"] = "tcp"
			changed = true
		}
		if _, ok := post["exempt_latency_concurrency"]; !ok {
			post["exempt_latency_concurrency"] = 20
			changed = true
		}
		if _, ok := post["exempt_recovery_evict_enabled"]; !ok {
			post["exempt_recovery_evict_enabled"] = true
			changed = true
		}
		if _, ok := post["exempt_recovery_window"]; !ok {
			post["exempt_recovery_window"] = "24h"
			changed = true
		}
		if _, ok := post["exempt_recovery_max_ratio"]; !ok {
			post["exempt_recovery_max_ratio"] = 0.6
			changed = true
		}
		if _, ok := post["exempt_recovery_min_samples"]; !ok {
			post["exempt_recovery_min_samples"] = 20
			changed = true
		}
	}
	if _, ok := raw["blacklist_speed_test"]; !ok {
		raw["blacklist_speed_test"] = map[string]any{
			"enabled": false, "interval": "24h", "timeout": "5s", "concurrency": 3,
		}
		changed = true
	} else if black, ok := raw["blacklist_speed_test"].(map[string]any); ok {
		if _, ok := black["enabled"]; !ok {
			black["enabled"] = false
			changed = true
		}
		if _, ok := black["interval"]; !ok {
			black["interval"] = "24h"
			changed = true
		} else if interval, ok := black["interval"].(string); ok {
			parsed, err := time.ParseDuration(interval)
			if err != nil || parsed%time.Hour != 0 {
				black["interval"] = "24h"
				changed = true
			}
		}
		if _, ok := black["timeout"]; !ok {
			black["timeout"] = "5s"
			changed = true
		}
		if _, ok := black["concurrency"]; !ok {
			black["concurrency"] = 3
			changed = true
		}
	}
	if _, ok := raw["scan_interval_enabled"]; !ok {
		raw["scan_interval_enabled"] = true
		changed = true
	}
	if _, ok := raw["management"]; !ok {
		raw["management"] = map[string]any{"password_enabled": false, "password_sha256": ""}
		changed = true
	}
	if _, ok := raw["update"]; !ok {
		raw["update"] = map[string]any{
			"check_enabled": true, "check_interval": "6h", "auto_update_enabled": false, "repository": "Jk-z-Box/cfnat-hub",
		}
		changed = true
	} else if update, ok := raw["update"].(map[string]any); ok {
		if _, ok := update["check_enabled"]; !ok {
			update["check_enabled"] = true
			changed = true
		}
		if _, ok := update["check_interval"]; !ok {
			update["check_interval"] = "6h"
			changed = true
		}
		if _, ok := update["auto_update_enabled"]; !ok {
			update["auto_update_enabled"] = false
			changed = true
		}
		if repo, ok := update["repository"].(string); !ok || strings.TrimSpace(repo) == "" || repo == "Jk-z-Box/cfnat-linux" {
			update["repository"] = "Jk-z-Box/cfnat-hub"
			changed = true
		}
	}
	if _, ok := raw["web"]; !ok {
		raw["web"] = map[string]any{"enabled": true, "listen": "0.0.0.0:8787", "username": "admin", "password_sha256": "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918"}
		changed = true
	} else if web, ok := raw["web"].(map[string]any); ok {
		if _, ok := web["username"]; !ok {
			web["username"] = "admin"
			changed = true
		}
		if _, ok := web["password_sha256"]; !ok {
			web["password_sha256"] = "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918"
			changed = true
		}
	}
	if _, ok := raw["shodan"]; !ok {
		raw["shodan"] = map[string]any{"enabled": false, "data_dir": "/var/lib/cfnat/shodan"}
		changed = true
	}
	if _, ok := raw["node_hub"]; !ok {
		raw["node_hub"] = map[string]any{
			"enabled":           false,
			"node_id":           RandomNodeID(),
			"device_name":       RandomDeviceName(),
			"region":            map[string]any{"province": "", "city": "", "district": "", "isp": ""},
			"connection_mode":   "port",
			"server_host":       "",
			"server_port":       8787,
			"use_tls":           false,
			"ws_path":           hubproto.DefaultWSPath,
			"sync_lists":        true,
			"sync_blacklist":    true,
			"sync_exempt":       true,
			"selected_profiles": []any{},
		}
		changed = true
	} else if nh, ok := raw["node_hub"].(map[string]any); ok {
		if v, _ := nh["node_id"].(string); strings.TrimSpace(v) == "" {
			nh["node_id"] = RandomNodeID()
			changed = true
		}
		if v, _ := nh["device_name"].(string); strings.TrimSpace(v) == "" {
			nh["device_name"] = RandomDeviceName()
			changed = true
		}
		if v, _ := nh["connection_mode"].(string); v != "port" && v != "cdn" {
			nh["connection_mode"] = "port"
			changed = true
		}
		if v, _ := nh["server_port"].(float64); v < 1 || v > 65535 {
			nh["server_port"] = 8787
			changed = true
		}
		if v, _ := nh["ws_path"].(string); strings.TrimSpace(v) == "" {
			nh["ws_path"] = hubproto.DefaultWSPath
			changed = true
		}
		if _, ok := nh["sync_blacklist"]; !ok {
			nh["sync_blacklist"] = true
			changed = true
		}
		if _, ok := nh["sync_exempt"]; !ok {
			nh["sync_exempt"] = true
			changed = true
		}
		if _, ok := nh["sync_lists"]; !ok {
			bl, _ := nh["sync_blacklist"].(bool)
			ex, _ := nh["sync_exempt"].(bool)
			nh["sync_lists"] = bl || ex
			nh["sync_blacklist"] = bl || ex
			nh["sync_exempt"] = bl || ex
			changed = true
		}
		if _, ok := nh["selected_profiles"]; !ok {
			nh["selected_profiles"] = []any{}
			changed = true
		}
	}
	if _, ok := raw["proxy"]; !ok {
		raw["proxy"] = map[string]any{
			"hedge_enabled":         true,
			"hedge_delay_ms":        0,
			"hedge_width":           3,
			"jitter_penalty_weight": 1.5,
		}
		changed = true
	} else if px, ok := raw["proxy"].(map[string]any); ok {
		if _, ok := px["hedge_enabled"]; !ok {
			px["hedge_enabled"] = true
			changed = true
		}
		if _, ok := px["hedge_delay_ms"]; !ok {
			px["hedge_delay_ms"] = 0
			changed = true
		}
		if _, ok := px["hedge_width"]; !ok {
			px["hedge_width"] = 3
			changed = true
		}
		if _, ok := px["jitter_penalty_weight"]; !ok {
			px["jitter_penalty_weight"] = 1.5
			changed = true
		}
	}
	if version, _ := raw["config_version"].(float64); int(version) < 31 {
		raw["config_version"] = 31
		changed = true
	}
	if _, ok := raw["exclude_colos"]; !ok {
		raw["exclude_colos"] = []any{}
		changed = true
	}
	if speed, ok := raw["speed_test"].(map[string]any); ok {
		if _, ok := speed["max_bytes"]; !ok {
			speed["max_bytes"] = 0
			changed = true
		}
	}
	if _, ok := raw["channels"]; !ok {
		raw["channels"] = map[string]any{
			hubproto.ProviderCloudFront: DefaultCloudFrontChannel(),
			hubproto.ProviderGcore:      DefaultGcoreChannel(),
		}
		changed = true
	} else if chMap, ok := raw["channels"].(map[string]any); ok {
		if _, ok := chMap[hubproto.ProviderCloudFront]; !ok {
			chMap[hubproto.ProviderCloudFront] = DefaultCloudFrontChannel()
			changed = true
		}
		if _, ok := chMap[hubproto.ProviderGcore]; !ok {
			chMap[hubproto.ProviderGcore] = DefaultGcoreChannel()
			changed = true
		}
	}
	if normalizeRawExclusiveLists(raw) {
		changed = true
	}
	if !changed {
		return false, nil
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return false, err
	}
	info, err := os.Stat(path)
	if err != nil {
		return false, err
	}
	return true, os.WriteFile(path, append(out, '\n'), info.Mode().Perm())
}

type KeyValue struct {
	Key   string
	Value string
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		if errors.Is(err, os.ErrPermission) {
			return os.WriteFile(path, data, perm)
		}
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		if errors.Is(err, os.ErrPermission) {
			return os.WriteFile(path, data, perm)
		}
		return err
	}
	return nil
}

func applyKey(cfg *Config, key, value string) error {
	switch key {
	case "listen":
		cfg.Listen = value
	case "ip_sources":
		sources := []string{}
		for _, line := range strings.Split(value, "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				sources = append(sources, line)
			}
		}
		cfg.IPSources = sources
	case "ip_blacklist":
		cfg.IPBlacklist = splitNonEmptyLines(value)
	case "max_candidates":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("max_candidates 必须是整数")
		}
		cfg.MaxCandidates = parsed
	case "ip_sample_mode":
		m := strings.ToLower(strings.TrimSpace(value))
		if m != "" && m != "per_subnet" && m != "all" && m != "prefix_balanced" {
			return errors.New("ip_sample_mode 只能是 per_subnet、all 或 prefix_balanced")
		}
		cfg.IPSampleMode = m
	case "sample_subnet_bits":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("sample_subnet_bits 必须是整数")
		}
		cfg.SampleSubnetBits = parsed
	case "subnet_sample_count":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("subnet_sample_count 必须是整数")
		}
		cfg.SubnetSampleCount = parsed
	case "scan_unlimited_candidates":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("scan_unlimited_candidates 只能是 true 或 false")
		}
		cfg.ScanUnlimitedCandidates = parsed
	case "scan_tcp_timeout_ms":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("scan_tcp_timeout_ms 必须是整数")
		}
		cfg.ScanTCPTimeoutMS = parsed
	case "scan_full_probe":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("scan_full_probe 只能是 true 或 false")
		}
		cfg.ScanFullProbe = parsed
	case "max_ips_per_subnet":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("max_ips_per_subnet 必须是整数")
		}
		cfg.MaxIPsPerSubnet = parsed
	case "max_latency":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("延迟格式无效，请使用 300ms、1s 等格式")
		}
		cfg.MaxLatency = Duration(parsed)
	case "availability_check_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("availability_check_enabled 只能是 true 或 false")
		}
		cfg.AvailabilityCheckEnabled = parsed
	case "check_url":
		cfg.CheckURL = strings.TrimSpace(value)
	case "expected_status":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("expected_status 必须是整数")
		}
		cfg.ExpectedStatus = parsed
	case "probe_mode":
		cfg.ProbeMode = strings.TrimSpace(value)
		cfg.ScanProbeMode = strings.TrimSpace(value)
		cfg.HealthProbeMode = strings.TrimSpace(value)
		cfg.RecoveryProbeMode = strings.TrimSpace(value)
	case "scan_probe_mode":
		cfg.ScanProbeMode = strings.TrimSpace(value)
	case "scan_probe_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("scan_probe_concurrency 必须是整数")
		}
		cfg.ScanProbeConcurrency = parsed
	case "health_probe_mode":
		cfg.HealthProbeMode = strings.TrimSpace(value)
	case "health_concurrency_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("health_concurrency_enabled 必须是 true 或 false")
		}
		cfg.HealthConcurrencyEnabled = parsed
	case "health_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("health_concurrency 必须是整数")
		}
		cfg.HealthConcurrency = parsed
	case "health_latency_multiplier":
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("health_latency_multiplier 必须是数字")
		}
		cfg.HealthLatencyMultiplier = parsed
	case "recovery_probe_mode":
		cfg.RecoveryProbeMode = strings.TrimSpace(value)
	case "recovery_concurrency_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("recovery_concurrency_enabled 必须是 true 或 false")
		}
		cfg.RecoveryConcurrencyEnabled = parsed
	case "recovery_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("recovery_concurrency 必须是整数")
		}
		cfg.RecoveryConcurrency = parsed
	case "min_healthy_count":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("min_healthy_count 必须是整数")
		}
		cfg.MinHealthyCount = parsed
	case "latency_monitor_interval":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("latency_monitor_interval 格式无效，请使用 2s、500ms 等格式")
		}
		cfg.LatencyMonitorInterval = Duration(parsed)
	case "scan_interval_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("scan_interval_enabled 只能是 true 或 false")
		}
		cfg.ScanIntervalEnabled = parsed
	case "management_password_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("management_password_enabled 只能是 true 或 false")
		}
		cfg.Management.PasswordEnabled = parsed
	case "management_password_sha256":
		cfg.Management.PasswordSHA256 = value
	case "update_check_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("update_check_enabled 只能是 true 或 false")
		}
		cfg.Update.CheckEnabled = parsed
	case "update_auto_update_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("update_auto_update_enabled 只能是 true 或 false")
		}
		cfg.Update.AutoUpdateEnabled = parsed
	case "update_check_interval":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("update_check_interval 格式无效，请使用 6h、24h 等格式")
		}
		cfg.Update.CheckInterval = Duration(parsed)
	case "web_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("web_enabled 只能是 true 或 false")
		}
		cfg.Web.Enabled = parsed
	case "web_listen":
		cfg.Web.Listen = value
	case "web_username":
		cfg.Web.Username = strings.TrimSpace(value)
	case "web_password_sha256":
		cfg.Web.PasswordSHA256 = value
	case "shodan_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("shodan_enabled 只能是 true 或 false")
		}
		cfg.Shodan.Enabled = parsed
	case "colos":
		cfg.Colos = splitColoTokens(value)
	case "exclude_colos":
		cfg.ExcludeColos = splitColoTokens(value)
	case "target_port":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("target_port 必须是整数")
		}
		cfg.TargetPort = parsed
	case "ip_version":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("ip_version 必须是 4 或 6")
		}
		cfg.IPVersion = parsed
	case "tls":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("tls 只能是 true 或 false")
		}
		cfg.TLS = parsed
	case "tls_server_name":
		cfg.TLSServerName = strings.TrimSpace(value)
	case "pool_size":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("pool_size 必须是整数")
		}
		cfg.PoolSize = parsed
	case "valid_ip_count":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("valid_ip_count 必须是整数")
		}
		cfg.ValidIPCount = parsed
	case "concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("concurrency 必须是整数")
		}
		cfg.Concurrency = parsed
	case "zone_id":
		cfg.DNS.ZoneID = strings.TrimSpace(value)
	case "record_name":
		cfg.DNS.RecordName = strings.TrimSpace(value)
	case "dns_record_type":
		cfg.DNS.RecordType = strings.TrimSpace(value)
	case "dns_sync_count":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("dns_sync_count 必须是整数")
		}
		cfg.DNS.SyncCount = parsed
	case "dns_ttl":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("dns_ttl 必须是整数")
		}
		cfg.DNS.TTL = parsed
	case "dns_token_env":
		cfg.DNS.TokenEnv = strings.TrimSpace(value)
	case "dns_marker":
		cfg.DNS.Marker = strings.TrimSpace(value)
	case "dns_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("dns_enabled 只能是 true 或 false")
		}
		cfg.DNS.Enabled = parsed
	case "dns_latency_sync_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("dns_latency_sync_enabled 只能是 true 或 false")
		}
		cfg.DNS.LatencySyncEnabled = parsed
	case "dns_latency_sync_interval":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("dns_latency_sync_interval 格式无效，请使用 5m、1h 等格式")
		}
		cfg.DNS.LatencySyncInterval = Duration(parsed)
	case "speed_test_min_mbps":
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("speed_test_min_mbps 必须是数字")
		}
		cfg.SpeedTest.MinMBps = parsed
	case "speed_test_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("speed_test_enabled 只能是 true 或 false")
		}
		cfg.SpeedTest.Enabled = parsed
	case "speed_test_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("speed_test_concurrency 必须是整数")
		}
		cfg.SpeedTest.Concurrency = parsed
	case "speed_test_mode":
		m := strings.ToLower(strings.TrimSpace(value))
		if m != "http" && m != "ws" {
			return errors.New("speed_test_mode 只能是 http 或 ws")
		}
		cfg.SpeedTest.Mode = m
	case "speed_test_url":
		cfg.SpeedTest.URL = strings.TrimSpace(value)
	case "speed_test_token":
		cfg.SpeedTest.Token = strings.TrimSpace(value)
	case "speed_test_max_bytes":
		parsed, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
		if err != nil {
			return errors.New("speed_test_max_bytes 必须是整数（字节）")
		}
		cfg.SpeedTest.MaxBytes = parsed
	case "speed_test_streams":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("speed_test_streams 必须是整数")
		}
		cfg.SpeedTest.Streams = parsed
	case "speed_test_warmup":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("speed_test_warmup 格式无效，请使用 1500ms、2s 或 0s")
		}
		cfg.SpeedTest.Warmup = Duration(parsed)
	case "speed_test_early_stop":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("speed_test_early_stop 只能是 true 或 false")
		}
		cfg.SpeedTest.EarlyStop = parsed
	case "speed_test_timeout":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("speed_test_timeout 格式无效，请使用 5s、10s 等格式")
		}
		cfg.SpeedTest.Timeout = Duration(parsed)
	case "speed_test_max_candidates":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("speed_test_max_candidates 必须是整数")
		}
		cfg.SpeedTest.MaxCandidates = parsed
	case "post_pool_speed_test_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test_enabled 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.Enabled = parsed
	case "post_pool_speed_test_min_mbps":
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("post_pool_speed_test_min_mbps 必须是数字")
		}
		cfg.PostPoolSpeedTest.MinMBps = parsed
	case "post_pool_speed_test_timeout":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("post_pool_speed_test_timeout 格式无效，请使用 5s、10s 等格式")
		}
		cfg.PostPoolSpeedTest.Timeout = Duration(parsed)
	case "post_pool_speed_test_auto_blacklist":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test_auto_blacklist 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.AutoBlacklist = parsed
	case "post_pool_speed_test_blacklist_fail_threshold":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("post_pool_speed_test_blacklist_fail_threshold 必须是整数")
		}
		cfg.PostPoolSpeedTest.BlacklistFailThreshold = parsed
	case "post_pool_speed_test_blacklist_fail_window":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("post_pool_speed_test_blacklist_fail_window 格式无效，请使用 24h、12h 或 0s")
		}
		cfg.PostPoolSpeedTest.BlacklistFailWindow = Duration(parsed)
	case "post_pool_speed_test_exempt_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_enabled 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.ExemptEnabled = parsed
	case "post_pool_speed_test_exempt_list":
		cfg.PostPoolSpeedTest.ExemptList = splitNonEmptyLines(value)
	case "post_pool_speed_test_force_test_list":
		cfg.PostPoolSpeedTest.ForceTestList = splitNonEmptyLines(value)
	case "post_pool_speed_test_exempt_direct_pool_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_direct_pool_enabled 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled = parsed
	case "post_pool_speed_test_exempt_latency_filter_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_latency_filter_enabled 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled = parsed
	case "post_pool_speed_test_exempt_max_latency":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_max_latency 格式无效，请使用 300ms、1s 等格式")
		}
		cfg.PostPoolSpeedTest.ExemptMaxLatency = Duration(parsed)
	case "post_pool_speed_test_exempt_probe_mode":
		cfg.PostPoolSpeedTest.ExemptProbeMode = strings.TrimSpace(value)
	case "post_pool_speed_test_exempt_latency_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_latency_concurrency 必须是整数")
		}
		cfg.PostPoolSpeedTest.ExemptLatencyConcurrency = parsed
	case "post_pool_speed_test_exempt_recovery_evict_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_recovery_evict_enabled 只能是 true 或 false")
		}
		cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled = parsed
	case "post_pool_speed_test_exempt_recovery_window":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_recovery_window 格式无效，请使用 24h、7d 不支持，请用 168h")
		}
		cfg.PostPoolSpeedTest.ExemptRecoveryWindow = Duration(parsed)
	case "post_pool_speed_test_exempt_recovery_max_ratio":
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_recovery_max_ratio 必须是数字")
		}
		cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio = parsed
	case "post_pool_speed_test_exempt_recovery_min_samples":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_recovery_min_samples 必须是整数")
		}
		cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples = parsed
	case "post_pool_speed_test_exempt_max_pool_size":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("post_pool_speed_test.exempt_max_pool_size 必须是整数")
		}
		cfg.PostPoolSpeedTest.ExemptMaxPoolSize = parsed
	case "post_pool_speed_test_exempt_standby_refresh_interval":
		trimmed := strings.TrimSpace(value)
		if trimmed == "0" || trimmed == "" {
			cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval = 0
		} else {
			parsed, err := time.ParseDuration(trimmed)
			if err != nil {
				return errors.New("post_pool_speed_test.exempt_standby_refresh_interval 格式无效，请使用 15m、1h 或 0s")
			}
			cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval = Duration(parsed)
		}
	case "blacklist_speed_test_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("blacklist_speed_test_enabled 只能是 true 或 false")
		}
		cfg.BlacklistSpeedTest.Enabled = parsed
	case "blacklist_speed_test_interval":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("blacklist_speed_test.interval 格式无效，请使用 1h、24h 等小时格式")
		}
		cfg.BlacklistSpeedTest.Interval = Duration(parsed)
	case "blacklist_speed_test_timeout":
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return errors.New("blacklist_speed_test.timeout 格式无效，请使用 5s、10s 等格式")
		}
		cfg.BlacklistSpeedTest.Timeout = Duration(parsed)
	case "blacklist_speed_test_concurrency":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("blacklist_speed_test.concurrency 必须是整数")
		}
		cfg.BlacklistSpeedTest.Concurrency = parsed
	case "proxy_hedge_enabled":
		parsed, err := strconv.ParseBool(value)
		if err != nil {
			return errors.New("proxy_hedge_enabled 只能是 true 或 false")
		}
		cfg.Proxy.HedgeEnabled = parsed
	case "proxy_hedge_delay_ms":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("proxy_hedge_delay_ms 必须是整数")
		}
		cfg.Proxy.HedgeDelayMS = parsed
	case "proxy_hedge_width":
		parsed, err := strconv.Atoi(value)
		if err != nil {
			return errors.New("proxy_hedge_width 必须是整数")
		}
		cfg.Proxy.HedgeWidth = parsed
	case "proxy_jitter_penalty_weight":
		parsed, err := strconv.ParseFloat(value, 64)
		if err != nil {
			return errors.New("proxy_jitter_penalty_weight 必须是数字")
		}
		cfg.Proxy.JitterPenaltyWeight = parsed
	default:
		return fmt.Errorf("不允许修改的配置项: %s", key)
	}
	return nil
}

func Set(path, key, value string) error {
	cfg, err := Load(path)
	if err != nil {
		return err
	}
	if err := applyKey(&cfg, key, value); err != nil {
		return err
	}
	cfg.normalizeExclusiveListsForWinner(key)
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.normalizeProbeModes()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, info.Mode().Perm())
}

// ApplyUpdates applies multiple key/value updates in deterministic order, validates once,
// and atomically writes the config file. If any update or validation fails, disk is untouched.
func ApplyUpdates(path string, updates []KeyValue) error {
	cfg, err := Load(path)
	if err != nil {
		return err
	}
	for _, kv := range updates {
		if err := applyKey(&cfg, kv.Key, kv.Value); err != nil {
			return fmt.Errorf("%s = %s: %w", kv.Key, kv.Value, err)
		}
	}
	cfg.normalizeExclusiveLists()
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.normalizeProbeModes()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, info.Mode().Perm())
}

// Save validates and writes a full Config struct preserving the existing file's permissions.
func Save(path string, cfg Config) error {
	cfg.normalizeExclusiveLists()
	if err := cfg.Validate(); err != nil {
		return err
	}
	cfg.normalizeProbeModes()
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	perm := os.FileMode(0o640)
	if info, err := os.Stat(path); err == nil {
		perm = info.Mode().Perm()
	}
	return writeFileAtomic(path, data, perm)
}

// HubPendingPath returns the local path persisting offline list reports across restarts.
func HubPendingPath(cfg Config) string {
	base := filepath.Dir(cfg.StateFile)
	if base == "" || base == "." {
		base = "/var/lib/cfnat"
	}
	return filepath.Join(base, "hub-pending.json")
}

// HubSourcesDir returns the local directory caching Shodan IP source files pulled from the hub server.
func HubSourcesDir(cfg Config) string {
	base := filepath.Dir(cfg.SourceCacheDir)
	if base == "" || base == "." {
		base = filepath.Dir(cfg.StateFile)
	}
	if base == "" || base == "." {
		base = "/var/lib/cfnat"
	}
	return filepath.Join(base, "hub-sources")
}

// HubSyncStatePath returns the local path storing last-synced remote lists for loop-free diffing.
func HubSyncStatePath(cfg Config) string {
	base := filepath.Dir(cfg.StateFile)
	if base == "" || base == "." {
		base = "/var/lib/cfnat"
	}
	return filepath.Join(base, "hub-sync-state.json")
}

func splitNonEmptyLines(value string) []string {
	items := []string{}
	for _, line := range strings.Split(value, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			items = append(items, line)
		}
	}
	return items
}

func normalizeRawExclusiveLists(raw map[string]any) bool {
	cfg := Defaults()
	data, err := json.Marshal(raw)
	if err != nil || json.Unmarshal(data, &cfg) != nil {
		return false
	}
	oldBlacklist := append([]string(nil), cfg.IPBlacklist...)
	oldForce := append([]string(nil), cfg.PostPoolSpeedTest.ForceTestList...)
	oldExempt := append([]string(nil), cfg.PostPoolSpeedTest.ExemptList...)
	cfg.normalizeExclusiveLists()
	changed := !equalStringSlices(oldBlacklist, cfg.IPBlacklist) ||
		!equalStringSlices(oldForce, cfg.PostPoolSpeedTest.ForceTestList) ||
		!equalStringSlices(oldExempt, cfg.PostPoolSpeedTest.ExemptList)
	if !changed {
		return false
	}
	raw["ip_blacklist"] = cfg.IPBlacklist
	post, ok := raw["post_pool_speed_test"].(map[string]any)
	if !ok {
		post = map[string]any{}
		raw["post_pool_speed_test"] = post
	}
	post["exempt_list"] = cfg.PostPoolSpeedTest.ExemptList
	post["force_test_list"] = cfg.PostPoolSpeedTest.ForceTestList
	return true
}

func (c *Config) normalizeExclusiveLists() {
	c.IPBlacklist = normalizeList(c.IPBlacklist)
	c.PostPoolSpeedTest.ForceTestList = filterCoveredEntries(normalizeList(c.PostPoolSpeedTest.ForceTestList), c.IPBlacklist)
	higher := append([]string(nil), c.IPBlacklist...)
	higher = append(higher, c.PostPoolSpeedTest.ForceTestList...)
	c.PostPoolSpeedTest.ExemptList = filterCoveredEntries(normalizeList(c.PostPoolSpeedTest.ExemptList), higher)
	for _, cc := range c.Channels {
		if cc == nil {
			continue
		}
		cc.IPBlacklist = normalizeList(cc.IPBlacklist)
		cc.PostPoolSpeedTest.ForceTestList = filterCoveredEntries(normalizeList(cc.PostPoolSpeedTest.ForceTestList), cc.IPBlacklist)
		chHigher := append([]string(nil), cc.IPBlacklist...)
		chHigher = append(chHigher, cc.PostPoolSpeedTest.ForceTestList...)
		cc.PostPoolSpeedTest.ExemptList = filterCoveredEntries(normalizeList(cc.PostPoolSpeedTest.ExemptList), chHigher)
	}
}

func (c *Config) normalizeExclusiveListsForWinner(key string) {
	c.IPBlacklist = normalizeList(c.IPBlacklist)
	c.PostPoolSpeedTest.ForceTestList = normalizeList(c.PostPoolSpeedTest.ForceTestList)
	c.PostPoolSpeedTest.ExemptList = normalizeList(c.PostPoolSpeedTest.ExemptList)
	switch key {
	case "ip_blacklist":
		c.PostPoolSpeedTest.ForceTestList = filterCoveredEntries(c.PostPoolSpeedTest.ForceTestList, c.IPBlacklist)
		c.PostPoolSpeedTest.ExemptList = filterCoveredEntries(c.PostPoolSpeedTest.ExemptList, c.IPBlacklist)
	case "post_pool_speed_test_force_test_list":
		c.IPBlacklist = filterCoveredEntries(c.IPBlacklist, c.PostPoolSpeedTest.ForceTestList)
		c.PostPoolSpeedTest.ExemptList = filterCoveredEntries(c.PostPoolSpeedTest.ExemptList, c.PostPoolSpeedTest.ForceTestList)
	case "post_pool_speed_test_exempt_list":
		c.IPBlacklist = filterCoveredEntries(c.IPBlacklist, c.PostPoolSpeedTest.ExemptList)
		c.PostPoolSpeedTest.ForceTestList = filterCoveredEntries(c.PostPoolSpeedTest.ForceTestList, c.PostPoolSpeedTest.ExemptList)
	default:
		c.normalizeExclusiveLists()
	}
}

func normalizeList(items []string) []string {
	normalized := make([]string, 0, len(items))
	seen := map[string]struct{}{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		key := strings.ToLower(item)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		normalized = append(normalized, item)
	}
	return normalized
}

func filterCoveredEntries(items, higher []string) []string {
	filtered := make([]string, 0, len(items))
	for _, item := range items {
		if entryCoveredBy(item, higher) {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func entryCoveredBy(item string, higher []string) bool {
	for _, high := range higher {
		if entriesOverlapOrCover(strings.TrimSpace(item), strings.TrimSpace(high)) {
			return true
		}
	}
	return false
}

func entriesOverlapOrCover(item, high string) bool {
	if item == "" || high == "" {
		return false
	}
	itemIsPrefix, itemAddr, itemPrefix, itemOK := parseAddrOrPrefix(item)
	highIsPrefix, highAddr, highPrefix, highOK := parseAddrOrPrefix(high)
	if !itemOK || !highOK {
		return strings.EqualFold(item, high)
	}
	if !itemIsPrefix && !highIsPrefix {
		return itemAddr == highAddr
	}
	if !itemIsPrefix && highIsPrefix {
		return highPrefix.Masked().Contains(itemAddr)
	}
	if itemIsPrefix && highIsPrefix {
		hp := highPrefix.Masked()
		ip := itemPrefix.Masked()
		return hp.Bits() <= ip.Bits() && hp.Contains(ip.Addr())
	}
	return false
}

func parseAddrOrPrefix(value string) (bool, netip.Addr, netip.Prefix, bool) {
	if strings.Contains(value, "/") {
		prefix, err := netip.ParsePrefix(value)
		return true, netip.Addr{}, prefix, err == nil
	}
	addr, err := netip.ParseAddr(value)
	return false, addr, netip.Prefix{}, err == nil
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func normalizeProbeMode(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "http", "https":
		return "http"
	case "tcp", "tcping":
		return "tcp"
	case "icmp", "ping":
		return "icmp"
	default:
		return ""
	}
}

func (c *Config) normalizeProbeModes() {
	c.ProbeMode = normalizeProbeMode(c.ProbeMode)
	if strings.TrimSpace(c.ScanProbeMode) == "" {
		c.ScanProbeMode = c.ProbeMode
	}
	if strings.TrimSpace(c.HealthProbeMode) == "" {
		c.HealthProbeMode = c.ProbeMode
	}
	if strings.TrimSpace(c.RecoveryProbeMode) == "" {
		c.RecoveryProbeMode = c.HealthProbeMode
	}
	c.ScanProbeMode = normalizeProbeMode(c.ScanProbeMode)
	c.HealthProbeMode = normalizeProbeMode(c.HealthProbeMode)
	c.RecoveryProbeMode = normalizeProbeMode(c.RecoveryProbeMode)
	c.PostPoolSpeedTest.ExemptProbeMode = normalizeProbeMode(c.PostPoolSpeedTest.ExemptProbeMode)
	for _, ch := range []string{hubproto.ProviderCloudFront, hubproto.ProviderGcore} {
		if c.Channels == nil || c.Channels[ch] == nil {
			continue
		}
		cc := c.Channels[ch]
		cc.ProbeMode = normalizeProbeMode(cc.ProbeMode)
		if strings.TrimSpace(cc.ScanProbeMode) == "" {
			cc.ScanProbeMode = cc.ProbeMode
		}
		if strings.TrimSpace(cc.HealthProbeMode) == "" {
			cc.HealthProbeMode = cc.ProbeMode
		}
		if strings.TrimSpace(cc.RecoveryProbeMode) == "" {
			cc.RecoveryProbeMode = cc.HealthProbeMode
		}
		cc.ScanProbeMode = normalizeProbeMode(cc.ScanProbeMode)
		cc.HealthProbeMode = normalizeProbeMode(cc.HealthProbeMode)
		cc.RecoveryProbeMode = normalizeProbeMode(cc.RecoveryProbeMode)
		cc.PostPoolSpeedTest.ExemptProbeMode = normalizeProbeMode(cc.PostPoolSpeedTest.ExemptProbeMode)
	}
}

func validateProbeModeField(name, value string) error {
	raw := strings.TrimSpace(value)
	mode := normalizeProbeMode(raw)
	if mode == "" || raw == "" && value != "" {
		return fmt.Errorf("%s 只能是 http、tcp/tcping 或 icmp/ping", name)
	}
	return nil
}

func splitColoTokens(value string) []string {
	out := []string{}
	for _, tok := range strings.FieldsFunc(value, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r' || r == '\t' || r == ';'
	}) {
		tok = strings.ToUpper(strings.TrimSpace(tok))
		if tok != "" {
			out = append(out, tok)
		}
	}
	return normalizeList(out)
}

func (c *Config) Validate() error {
	c.Provider = hubproto.NormalizeProvider(c.Provider)
	if err := validateChannelConfig(c.Provider, c); err != nil {
		return err
	}
	if strings.TrimSpace(c.Update.Repository) == "" || !regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`).MatchString(c.Update.Repository) {
		return errors.New("update.repository 必须是 owner/repo 格式")
	}
	if c.Update.CheckInterval.Value() <= 0 {
		return errors.New("update.check_interval 必须大于 0")
	}
	if c.Web.Enabled {
		if _, _, err := net.SplitHostPort(c.Web.Listen); err != nil {
			return fmt.Errorf("web.listen 格式无效，应类似 0.0.0.0:8787 或 [::]:8787: %w", err)
		}
		if strings.TrimSpace(c.Web.Username) == "" {
			return errors.New("web.username 不能为空")
		}
		if !regexp.MustCompile(`^[a-fA-F0-9]{64}$`).MatchString(c.Web.PasswordSHA256) {
			return errors.New("web.password_sha256 必须是 64 位 SHA-256 十六进制字符串")
		}
	}
	if strings.TrimSpace(c.Shodan.DataDir) == "" {
		return errors.New("shodan.data_dir 不能为空")
	}
	c.NodeHub.Region = c.NodeHub.Region.Normalize()
	if c.NodeHub.ConnectionMode == "" {
		c.NodeHub.ConnectionMode = "port"
	}
	if c.NodeHub.WSPath == "" {
		c.NodeHub.WSPath = hubproto.DefaultWSPath
	}
	if c.NodeHub.ServerPort == 0 {
		c.NodeHub.ServerPort = 8787
	}
	if c.NodeHub.ServerHost != "" {
		c.NodeHub.ServerHost = hubproto.CleanHost(c.NodeHub.ServerHost)
	}
	if c.NodeHub.Enabled {
		if c.NodeHub.ConnectionMode != "port" && c.NodeHub.ConnectionMode != "cdn" {
			return errors.New("node_hub.connection_mode 只能是 port 或 cdn")
		}
		if c.NodeHub.ServerHost == "" {
			return errors.New("启用管理端对接时 node_hub.server_host 不能为空")
		}
		if c.NodeHub.ConnectionMode == "port" && (c.NodeHub.ServerPort < 1 || c.NodeHub.ServerPort > 65535) {
			return errors.New("node_hub.server_port 必须在 1-65535 范围内")
		}
	}
	if c.Management.PasswordSHA256 != "" && !regexp.MustCompile(`^[a-fA-F0-9]{64}$`).MatchString(c.Management.PasswordSHA256) {
		return errors.New("management.password_sha256 必须是空值或 64 位 SHA-256 十六进制字符串")
	}
	if c.Management.PasswordEnabled && c.Management.PasswordSHA256 == "" {
		return errors.New("启用管理密码时 management.password_sha256 不能为空")
	}

	// Only validate secondary channels and cross-channel conflicts on top-level master Config.
	if c.Provider == hubproto.ProviderCloudflare && len(c.Channels) > 0 {
		c.EnsureChannels()
		for _, ch := range []string{hubproto.ProviderCloudFront, hubproto.ProviderGcore} {
			view := c.ChannelView(ch)
			if err := validateChannelConfig(ch, &view); err != nil {
				return err
			}
			c.SetChannelFromView(ch, view)
		}
		if err := validateMultiChannelConstraints(c); err != nil {
			return err
		}
	}
	return nil
}

// LegacyValidatePlaceholder kept removed — replaced by validateChannelConfig above.

func validRecordName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || strings.HasPrefix(name, ".") || strings.HasSuffix(name, ".") {
		return false
	}
	labelPattern := regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	for _, label := range strings.Split(name, ".") {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func netipOrPrefix(value string) (bool, error) {
	if strings.Contains(value, "/") {
		_, err := netip.ParsePrefix(value)
		return true, err
	}
	_, err := netip.ParseAddr(value)
	return false, err
}
