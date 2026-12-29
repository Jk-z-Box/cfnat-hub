package hubproto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

const (
	// DefaultWSPath is the WebSocket endpoint path shared between server and nodes.
	DefaultWSPath = "/ws/node"

	// List types for the 3-list mutually exclusive state machine.
	ListBlacklist = "blacklist"
	ListForceTest = "force_test"
	ListExempt    = "exempt"

	// Conflict policies for reconciling blacklist vs force_test vs exempt within the same region.
	PolicyBlacklistFirst = "blacklist_first"
	PolicyLatestWins     = "latest_wins"
	PolicyExemptFirst    = "exempt_first"

	// Message types (Server -> Node).
	TypeChallenge        = "challenge"
	TypeAuthOK           = "auth_ok"
	TypeAuthError        = "auth_error"
	TypeRegionListsSync  = "region_lists_sync"
	TypeRegionConfigSync = "region_config_sync"
	TypeProfilesCatalog  = "profiles_catalog"
	TypeIPSourcesData    = "ip_sources_data"
	TypeNodeControl      = "node_control"
	TypeNodeUpdate       = "node_update"
	TypeNodeRPCRequest   = "node_rpc_request"
	TypeNodeWatchControl = "node_watch_control"

	// Message types (Node -> Server).
	TypeAuth             = "auth"
	TypeProfileUpdate    = "profile_update"
	TypeListsReport      = "lists_report"
	TypeIPSourcesRequest = "ip_sources_request"
	TypeNodeUpdateStatus = "node_update_status"
	TypeRegionConfigAck  = "region_config_ack"
	TypeNodeRPCResponse  = "node_rpc_response"
	TypeNodeRuntimePush  = "node_runtime_push"
	TypeNodeLogPush      = "node_log_push"

	// Capability strings advertised by nodes in AuthPayload.
	CapRemoteConfig = "remote_config"
	CapRegionConfig = "region_config"
	CapLiveStream   = "live_stream"
	CapMultiCDN     = "multi_cdn"
	CapCloudFrontV6 = "cloudfront_v6"

	// CDN provider / channel identifiers.
	ProviderCloudflare   = "cloudflare"
	ProviderCloudFront   = "cloudfront"
	ProviderCloudFrontV6 = "cloudfront_v6"
	ProviderGcore        = "gcore"
	ChannelSystem        = "system"

	// Auth error codes.
	ErrInvalidPasscode = "invalid_passcode"
	ErrRateLimited     = "rate_limited"
	ErrNodeDisabled    = "node_disabled"
	ErrNodeRemoved     = "node_removed"
	ErrInvalidToken    = "invalid_token"
	ErrBadRequest      = "bad_request"
)

// Envelope is the JSON wrapper sent across the WebSocket connection.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func Encode(msgType string, payload any) ([]byte, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Envelope{Type: msgType, Payload: raw})
}

func DecodePayload[T any](env Envelope) (T, error) {
	var out T
	if len(env.Payload) == 0 {
		return out, nil
	}
	err := json.Unmarshal(env.Payload, &out)
	return out, err
}

// ComputeAuthHMAC computes HMAC-SHA256(secret, nonce+":"+nodeID) as lowercase hex.
func ComputeAuthHMAC(secret, nonce, nodeID string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte(nonce))
	mac.Write([]byte(":"))
	mac.Write([]byte(nodeID))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAuthHMAC performs a constant-time comparison against expected HMAC.
func VerifyAuthHMAC(secret, nonce, nodeID, candidateHex string) bool {
	if strings.TrimSpace(secret) == "" || candidateHex == "" {
		return false
	}
	expected := ComputeAuthHMAC(secret, nonce, nodeID)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(candidateHex))))
}

// ComputeDownloadSig computes HMAC-SHA256(token, nodeID+":"+ts+":"+version+":"+arch) as lowercase hex.
func ComputeDownloadSig(token, nodeID, ts, version, arch string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(token)))
	mac.Write([]byte(nodeID))
	mac.Write([]byte(":"))
	mac.Write([]byte(ts))
	mac.Write([]byte(":"))
	mac.Write([]byte(version))
	mac.Write([]byte(":"))
	mac.Write([]byte(arch))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyDownloadSig performs a constant-time comparison against expected HTTP release download HMAC.
func VerifyDownloadSig(token, nodeID, ts, version, arch, candidateHex string) bool {
	if strings.TrimSpace(token) == "" || candidateHex == "" {
		return false
	}
	expected := ComputeDownloadSig(token, nodeID, ts, version, arch)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(candidateHex))))
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NormalizeConflictPolicy ensures only supported conflict policies are used.
func NormalizeConflictPolicy(p string) string {
	switch strings.TrimSpace(p) {
	case PolicyLatestWins:
		return PolicyLatestWins
	case PolicyExemptFirst:
		return PolicyExemptFirst
	default:
		return PolicyBlacklistFirst
	}
}

// CleanHost strips scheme, path, and trailing slashes from a user-entered host or domain.
func CleanHost(raw string) string {
	h := strings.TrimSpace(raw)
	for _, prefix := range []string{"https://", "http://", "wss://", "ws://"} {
		if len(h) >= len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
			h = h[len(prefix):]
		}
	}
	if idx := strings.IndexAny(h, "/?#"); idx >= 0 {
		h = h[:idx]
	}
	return strings.TrimRight(strings.TrimSpace(h), "/")
}

// AllProviders lists all supported CDN providers in display order.
var AllProviders = []string{ProviderCloudflare, ProviderCloudFront, ProviderCloudFrontV6, ProviderGcore}

// SecondaryProviders lists non-primary CDN channels stored under Config.Channels.
var SecondaryProviders = []string{ProviderCloudFront, ProviderCloudFrontV6, ProviderGcore}

// NormalizeProvider maps aliases and empty values to a canonical provider name.
func NormalizeProvider(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "cloudfront_v6", "cloudfront6", "aws_v6", "aws6", "aws_cloudfront_v6", "cft6", "cft_v6":
		return ProviderCloudFrontV6
	case "cloudfront", "aws", "aws_cloudfront", "cft":
		return ProviderCloudFront
	case "gcore", "gcore_cdn", "gcdn":
		return ProviderGcore
	default:
		return ProviderCloudflare
	}
}

// IsValidProvider reports whether p is a recognized canonical or alias provider name.
func IsValidProvider(p string) bool {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "cloudflare", "cf", "cloudfront", "aws", "aws_cloudfront", "cft",
		"cloudfront_v6", "cloudfront6", "aws_v6", "aws6", "aws_cloudfront_v6", "cft6", "cft_v6",
		"gcore", "gcore_cdn", "gcdn":
		return true
	default:
		return false
	}
}

// IsCloudFrontProvider reports whether p is either the IPv4 or IPv6 AWS CloudFront channel.
func IsCloudFrontProvider(p string) bool {
	n := NormalizeProvider(p)
	return n == ProviderCloudFront || n == ProviderCloudFrontV6
}

// IsIPv6Provider reports whether p is an IPv6-only CDN channel.
func IsIPv6Provider(p string) bool {
	return NormalizeProvider(p) == ProviderCloudFrontV6
}

// RegionProviderKey isolates region lists/policies per CDN provider while keeping
// cloudflare keys 100% compatible with legacy v1.11.0 storage keys.
// Uses "::" delimiter so it never collides with region.Key()'s "|" ISP separator.
func RegionProviderKey(regionKey, provider string) string {
	regionKey = strings.TrimSpace(regionKey)
	if base, _ := SplitRegionProviderKey(regionKey); base != "" {
		regionKey = base
	}
	p := NormalizeProvider(provider)
	if p == ProviderCloudflare {
		return regionKey
	}
	return regionKey + "::" + p
}

// SplitRegionProviderKey splits a storage key back into (regionKey, canonicalProvider).
func SplitRegionProviderKey(fullKey string) (string, string) {
	fullKey = strings.TrimSpace(fullKey)
	if idx := strings.LastIndex(fullKey, "::"); idx >= 0 {
		ch := fullKey[idx+2:]
		if IsValidProvider(ch) {
			return fullKey[:idx], NormalizeProvider(ch)
		}
	}
	return fullKey, ProviderCloudflare
}

// ProviderDisplayName returns a human-readable label for a provider.
func ProviderDisplayName(p string) string {
	switch NormalizeProvider(p) {
	case ProviderCloudFrontV6:
		return "AWS CloudFront v6"
	case ProviderCloudFront:
		return "AWS CloudFront"
	case ProviderGcore:
		return "Gcore CDN"
	default:
		return "Cloudflare"
	}
}

// ProfileSummary describes a Shodan or official CDN IP profile shared with nodes.
type ProfileSummary struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	Provider         string `json:"provider,omitempty"`
	UniqueIPsWritten int    `json:"unique_ips_written"`
	LastSuccessAt    string `json:"last_success_at,omitempty"`
	Query            string `json:"query,omitempty"`
}

// ProfileIPData carries the latest IP list contents of a shared Shodan profile.
type ProfileIPData struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	Provider  string `json:"provider,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
	IPsText   string `json:"ips_text"`
	Count     int    `json:"count"`
}

// RegionListsSyncPayload pushes deduplicated 3-list state for a region+channel.
type RegionListsSyncPayload struct {
	Channel          string   `json:"channel,omitempty"`
	RegionKey        string   `json:"region_key"`
	Version          int64    `json:"version"`
	ConflictPolicy   string   `json:"conflict_policy"`
	BlacklistQuorum  int      `json:"blacklist_quorum"`
	Blacklist        []string `json:"blacklist"`
	ForceTest        []string `json:"force_test"`
	Exempt           []string `json:"exempt"`
	Deleted          []string `json:"deleted,omitempty"`
	BlacklistResetAt int64    `json:"blacklist_reset_at,omitempty"`
	ForceTestResetAt int64    `json:"force_test_reset_at,omitempty"`
	ExemptResetAt    int64    `json:"exempt_reset_at,omitempty"`
}

// NodeInfo summarizes server-side metadata for an authenticated node.
type NodeInfo struct {
	NodeID            string        `json:"node_id"`
	DeviceName        string        `json:"device_name"`
	Region            region.Region `json:"region"`
	Enabled           bool          `json:"enabled"`
	AllowUpload       bool          `json:"allow_upload"`
	AllowDownload     bool          `json:"allow_download"`
	AllowIPSources    bool          `json:"allow_ip_sources"`
	AllowRegionConfig bool          `json:"allow_region_config,omitempty"`
}

// RegionNodePolicy defines optional per-region unified node settings.
// Nil pointer fields are unmanaged and do not overwrite node local values.
type RegionNodePolicy struct {
	Enabled   bool      `json:"enabled"`
	Version   int64     `json:"version"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`

	MaxLatencyMS            *int     `json:"max_latency_ms,omitempty"`
	HealthLatencyMultiplier *float64 `json:"health_latency_multiplier,omitempty"`
	CheckURL                *string  `json:"check_url,omitempty"`
	ProbeMode               *string  `json:"probe_mode,omitempty"`

	SpeedTestEnabled *bool    `json:"speed_test_enabled,omitempty"`
	SpeedMode        *string  `json:"speed_mode,omitempty"`
	SpeedURL         *string  `json:"speed_url,omitempty"`
	SpeedToken       *string  `json:"speed_token,omitempty"`
	SpeedTokenSet    bool     `json:"speed_token_set,omitempty"`
	SpeedStreams     *int     `json:"speed_streams,omitempty"`
	SpeedWarmupMS    *int      `json:"speed_warmup_ms,omitempty"`
	SpeedEarlyStop   *bool     `json:"speed_early_stop,omitempty"`
	SpeedMinMBps     *float64  `json:"speed_min_mbps,omitempty"`
	SpeedMaxBytes    *int64    `json:"speed_max_bytes,omitempty"`
	ExcludeColos     *[]string `json:"exclude_colos,omitempty"`

	PostPoolEnabled          *bool    `json:"post_pool_enabled,omitempty"`
	PostPoolMinMBps          *float64 `json:"post_pool_min_mbps,omitempty"`
	AutoBlacklist            *bool    `json:"auto_blacklist,omitempty"`
	BlacklistFailThreshold   *int     `json:"blacklist_fail_threshold,omitempty"`
	BlacklistFailWindowHours *int     `json:"blacklist_fail_window_hours,omitempty"`

	ExemptEnabled      *bool `json:"exempt_enabled,omitempty"`
	ExemptMaxLatencyMS *int  `json:"exempt_max_latency_ms,omitempty"`

	BlacklistRetestEnabled       *bool `json:"blacklist_retest_enabled,omitempty"`
	BlacklistRetestIntervalHours *int  `json:"blacklist_retest_interval_hours,omitempty"`

	ProxyHedgeEnabled        *bool    `json:"proxy_hedge_enabled,omitempty"`
	ProxyHedgeDelayMS        *int     `json:"proxy_hedge_delay_ms,omitempty"`
	ProxyHedgeWidth          *int     `json:"proxy_hedge_width,omitempty"`
	ProxyJitterPenaltyWeight *float64 `json:"proxy_jitter_penalty_weight,omitempty"`

	IPSampleMode                 *string `json:"ip_sample_mode,omitempty"`
	SampleSubnetBits             *int    `json:"sample_subnet_bits,omitempty"`
	SubnetSampleCount            *int    `json:"subnet_sample_count,omitempty"`
	ScanUnlimitedCandidates      *bool   `json:"scan_unlimited_candidates,omitempty"`
	ScanTCPTimeoutMS             *int    `json:"scan_tcp_timeout_ms,omitempty"`
	ScanFullProbe                *bool   `json:"scan_full_probe,omitempty"`
	MaxIPsPerSubnet              *int    `json:"max_ips_per_subnet,omitempty"`
	ExemptMaxPoolSize            *int    `json:"exempt_max_pool_size,omitempty"`
	ExemptStandbyRefreshInterval *string `json:"exempt_standby_refresh_interval,omitempty"`

	// Latency, PoP & availability (+6)
	Colos                    *[]string `json:"colos,omitempty"`
	ScanProbeMode            *string   `json:"scan_probe_mode,omitempty"`
	HealthProbeMode          *string   `json:"health_probe_mode,omitempty"`
	RecoveryProbeMode        *string   `json:"recovery_probe_mode,omitempty"`
	AvailabilityCheckEnabled *bool     `json:"availability_check_enabled,omitempty"`
	ExpectedStatus           *int      `json:"expected_status,omitempty"`

	// Pool sizing, fault-tolerance & scan scheduling (+12)
	PoolSize                  *int    `json:"pool_size,omitempty"`
	ValidIPCount              *int    `json:"valid_ip_count,omitempty"`
	MinHealthyCount           *int    `json:"min_healthy_count,omitempty"`
	DialTimeoutMS             *int    `json:"dial_timeout_ms,omitempty"`
	MaxCandidates             *int    `json:"max_candidates,omitempty"`
	LatencyMonitorIntervalSec *int    `json:"latency_monitor_interval_sec,omitempty"`
	ScanIntervalEnabled       *bool   `json:"scan_interval_enabled,omitempty"`
	ScanInterval              *string `json:"scan_interval,omitempty"`
	HealthInterval            *string `json:"health_interval,omitempty"`
	HealthFailures            *int    `json:"health_failures,omitempty"`
	RecoveryCooldown          *string `json:"recovery_cooldown,omitempty"`
	RecoverySuccesses         *int    `json:"recovery_successes,omitempty"`

	// Concurrency controls (+9)
	Concurrency                *int  `json:"concurrency,omitempty"`
	ScanProbeConcurrency       *int  `json:"scan_probe_concurrency,omitempty"`
	HealthConcurrencyEnabled   *bool `json:"health_concurrency_enabled,omitempty"`
	HealthConcurrency          *int  `json:"health_concurrency,omitempty"`
	RecoveryConcurrencyEnabled *bool `json:"recovery_concurrency_enabled,omitempty"`
	RecoveryConcurrency        *int  `json:"recovery_concurrency,omitempty"`
	SpeedTestConcurrency       *int  `json:"speed_test_concurrency,omitempty"`
	ExemptLatencyConcurrency   *int  `json:"exempt_latency_concurrency,omitempty"`
	BlacklistRetestConcurrency *int  `json:"blacklist_retest_concurrency,omitempty"`

	// Speed test durations & batch caps (+4)
	SpeedTestTimeoutSec       *int `json:"speed_test_timeout_sec,omitempty"`
	SpeedTestMaxCandidates    *int `json:"speed_test_max_candidates,omitempty"`
	PostPoolTimeoutSec        *int `json:"post_pool_timeout_sec,omitempty"`
	BlacklistRetestTimeoutSec *int `json:"blacklist_retest_timeout_sec,omitempty"`

	// Exempt advanced & cooling eviction (+7)
	ExemptDirectPoolEnabled    *bool    `json:"exempt_direct_pool_enabled,omitempty"`
	ExemptLatencyFilterEnabled *bool    `json:"exempt_latency_filter_enabled,omitempty"`
	ExemptProbeMode            *string  `json:"exempt_probe_mode,omitempty"`
	ExemptRecoveryEvictEnabled *bool    `json:"exempt_recovery_evict_enabled,omitempty"`
	ExemptRecoveryWindowHours  *int     `json:"exempt_recovery_window_hours,omitempty"`
	ExemptRecoveryMaxRatio     *float64 `json:"exempt_recovery_max_ratio,omitempty"`
	ExemptRecoveryMinSamples   *int     `json:"exempt_recovery_min_samples,omitempty"`
}

// ManagedFieldNames returns the list of JSON keys actively managed by this policy.
func (p *RegionNodePolicy) ManagedFieldNames() []string {
	if p == nil || !p.Enabled {
		return nil
	}
	var out []string
	if p.MaxLatencyMS != nil {
		out = append(out, "max_latency_ms")
	}
	if p.HealthLatencyMultiplier != nil {
		out = append(out, "health_latency_multiplier")
	}
	if p.CheckURL != nil {
		out = append(out, "check_url")
	}
	if p.ProbeMode != nil {
		out = append(out, "probe_mode")
	}
	if p.SpeedTestEnabled != nil {
		out = append(out, "speed_test_enabled")
	}
	if p.SpeedMode != nil {
		out = append(out, "speed_mode")
	}
	if p.SpeedURL != nil {
		out = append(out, "speed_url")
	}
	if p.SpeedToken != nil {
		out = append(out, "speed_token")
	}
	if p.SpeedStreams != nil {
		out = append(out, "speed_streams")
	}
	if p.SpeedWarmupMS != nil {
		out = append(out, "speed_warmup_ms")
	}
	if p.SpeedEarlyStop != nil {
		out = append(out, "speed_early_stop")
	}
	if p.SpeedMinMBps != nil {
		out = append(out, "speed_min_mbps")
	}
	if p.SpeedMaxBytes != nil {
		out = append(out, "speed_max_bytes")
	}
	if p.ExcludeColos != nil {
		out = append(out, "exclude_colos")
	}
	if p.PostPoolEnabled != nil {
		out = append(out, "post_pool_enabled")
	}
	if p.PostPoolMinMBps != nil {
		out = append(out, "post_pool_min_mbps")
	}
	if p.AutoBlacklist != nil {
		out = append(out, "auto_blacklist")
	}
	if p.BlacklistFailThreshold != nil {
		out = append(out, "blacklist_fail_threshold")
	}
	if p.BlacklistFailWindowHours != nil {
		out = append(out, "blacklist_fail_window_hours")
	}
	if p.ExemptEnabled != nil {
		out = append(out, "exempt_enabled")
	}
	if p.ExemptMaxLatencyMS != nil {
		out = append(out, "exempt_max_latency_ms")
	}
	if p.BlacklistRetestEnabled != nil {
		out = append(out, "blacklist_retest_enabled")
	}
	if p.BlacklistRetestIntervalHours != nil {
		out = append(out, "blacklist_retest_interval_hours")
	}
	if p.ProxyHedgeEnabled != nil {
		out = append(out, "proxy_hedge_enabled")
	}
	if p.ProxyHedgeDelayMS != nil {
		out = append(out, "proxy_hedge_delay_ms")
	}
	if p.ProxyHedgeWidth != nil {
		out = append(out, "proxy_hedge_width")
	}
	if p.ProxyJitterPenaltyWeight != nil {
		out = append(out, "proxy_jitter_penalty_weight")
	}
	if p.IPSampleMode != nil {
		out = append(out, "ip_sample_mode")
	}
	if p.SampleSubnetBits != nil {
		out = append(out, "sample_subnet_bits")
	}
	if p.SubnetSampleCount != nil {
		out = append(out, "subnet_sample_count")
	}
	if p.ScanUnlimitedCandidates != nil {
		out = append(out, "scan_unlimited_candidates")
	}
	if p.ScanTCPTimeoutMS != nil {
		out = append(out, "scan_tcp_timeout_ms")
	}
	if p.ScanFullProbe != nil {
		out = append(out, "scan_full_probe")
	}
	if p.MaxIPsPerSubnet != nil {
		out = append(out, "max_ips_per_subnet")
	}
	if p.ExemptMaxPoolSize != nil {
		out = append(out, "exempt_max_pool_size")
	}
	if p.ExemptStandbyRefreshInterval != nil {
		out = append(out, "exempt_standby_refresh_interval")
	}
	if p.Colos != nil {
		out = append(out, "colos")
	}
	if p.ScanProbeMode != nil {
		out = append(out, "scan_probe_mode")
	}
	if p.HealthProbeMode != nil {
		out = append(out, "health_probe_mode")
	}
	if p.RecoveryProbeMode != nil {
		out = append(out, "recovery_probe_mode")
	}
	if p.AvailabilityCheckEnabled != nil {
		out = append(out, "availability_check_enabled")
	}
	if p.ExpectedStatus != nil {
		out = append(out, "expected_status")
	}
	if p.PoolSize != nil {
		out = append(out, "pool_size")
	}
	if p.ValidIPCount != nil {
		out = append(out, "valid_ip_count")
	}
	if p.MinHealthyCount != nil {
		out = append(out, "min_healthy_count")
	}
	if p.DialTimeoutMS != nil {
		out = append(out, "dial_timeout_ms")
	}
	if p.MaxCandidates != nil {
		out = append(out, "max_candidates")
	}
	if p.LatencyMonitorIntervalSec != nil {
		out = append(out, "latency_monitor_interval_sec")
	}
	if p.ScanIntervalEnabled != nil {
		out = append(out, "scan_interval_enabled")
	}
	if p.ScanInterval != nil {
		out = append(out, "scan_interval")
	}
	if p.HealthInterval != nil {
		out = append(out, "health_interval")
	}
	if p.HealthFailures != nil {
		out = append(out, "health_failures")
	}
	if p.RecoveryCooldown != nil {
		out = append(out, "recovery_cooldown")
	}
	if p.RecoverySuccesses != nil {
		out = append(out, "recovery_successes")
	}
	if p.Concurrency != nil {
		out = append(out, "concurrency")
	}
	if p.ScanProbeConcurrency != nil {
		out = append(out, "scan_probe_concurrency")
	}
	if p.HealthConcurrencyEnabled != nil {
		out = append(out, "health_concurrency_enabled")
	}
	if p.HealthConcurrency != nil {
		out = append(out, "health_concurrency")
	}
	if p.RecoveryConcurrencyEnabled != nil {
		out = append(out, "recovery_concurrency_enabled")
	}
	if p.RecoveryConcurrency != nil {
		out = append(out, "recovery_concurrency")
	}
	if p.SpeedTestConcurrency != nil {
		out = append(out, "speed_test_concurrency")
	}
	if p.ExemptLatencyConcurrency != nil {
		out = append(out, "exempt_latency_concurrency")
	}
	if p.BlacklistRetestConcurrency != nil {
		out = append(out, "blacklist_retest_concurrency")
	}
	if p.SpeedTestTimeoutSec != nil {
		out = append(out, "speed_test_timeout_sec")
	}
	if p.SpeedTestMaxCandidates != nil {
		out = append(out, "speed_test_max_candidates")
	}
	if p.PostPoolTimeoutSec != nil {
		out = append(out, "post_pool_timeout_sec")
	}
	if p.BlacklistRetestTimeoutSec != nil {
		out = append(out, "blacklist_retest_timeout_sec")
	}
	if p.ExemptDirectPoolEnabled != nil {
		out = append(out, "exempt_direct_pool_enabled")
	}
	if p.ExemptLatencyFilterEnabled != nil {
		out = append(out, "exempt_latency_filter_enabled")
	}
	if p.ExemptProbeMode != nil {
		out = append(out, "exempt_probe_mode")
	}
	if p.ExemptRecoveryEvictEnabled != nil {
		out = append(out, "exempt_recovery_evict_enabled")
	}
	if p.ExemptRecoveryWindowHours != nil {
		out = append(out, "exempt_recovery_window_hours")
	}
	if p.ExemptRecoveryMaxRatio != nil {
		out = append(out, "exempt_recovery_max_ratio")
	}
	if p.ExemptRecoveryMinSamples != nil {
		out = append(out, "exempt_recovery_min_samples")
	}
	return out
}

// SanitizedCopy returns a shallow copy with SpeedToken value redacted.
func (p *RegionNodePolicy) SanitizedCopy() *RegionNodePolicy {
	if p == nil {
		return nil
	}
	cp := *p
	if cp.SpeedToken != nil {
		cp.SpeedTokenSet = *cp.SpeedToken != ""
		cp.SpeedToken = nil
	}
	return &cp
}

type RegionConfigSyncPayload struct {
	Channel   string            `json:"channel,omitempty"`
	RegionKey string            `json:"region_key"`
	Policy    *RegionNodePolicy `json:"policy,omitempty"`
}

type RegionConfigAckPayload struct {
	Channel   string    `json:"channel,omitempty"`
	RegionKey string    `json:"region_key"`
	Version   int64     `json:"version"`
	Applied   bool      `json:"applied"`
	Error     string    `json:"error,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

type NodeRPCRequestPayload struct {
	RequestID string          `json:"request_id"`
	Channel   string          `json:"channel,omitempty"`
	Method    string          `json:"method"` // "get_config" | "set_config" | "get_runtime" | "action"
	Params    json.RawMessage `json:"params,omitempty"`
}

type NodeRPCResponsePayload struct {
	RequestID string          `json:"request_id"`
	OK        bool            `json:"ok"`
	Error     string          `json:"error,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// Server -> Node payloads.
type ChallengePayload struct {
	Nonce string `json:"nonce"`
}

type AuthOKPayload struct {
	NodeToken      string                   `json:"node_token"`
	NodeInfo       NodeInfo                 `json:"node_info"`
	ConflictPolicy string                   `json:"conflict_policy"`
	Profiles       []ProfileSummary         `json:"profiles"`
	RegionLists    *RegionListsSyncPayload  `json:"region_lists,omitempty"`
	RegionConfig   *RegionConfigSyncPayload `json:"region_config,omitempty"`
	ServerTime     time.Time                `json:"server_time"`
}

type AuthErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ProfilesCatalogPayload struct {
	Profiles []ProfileSummary `json:"profiles"`
}

type IPSourcesDataPayload struct {
	Sources []ProfileIPData `json:"sources"`
}

type NodeControlPayload struct {
	Action string `json:"action"` // "kick" | "refresh_config"
	Reason string `json:"reason,omitempty"`
}

// NodeUpdatePayload instructs a node to download, verify, and apply a binary update.
type NodeUpdatePayload struct {
	TaskID       string `json:"task_id"`
	Version      string `json:"version"`
	Source       string `json:"source"` // "hub_proxy" | "github" | "custom"
	DownloadPath string `json:"download_path,omitempty"`
	DownloadURL  string `json:"download_url,omitempty"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size,omitempty"`
	Force        bool   `json:"force,omitempty"`
}

// NodeUpdateStatusPayload reports live OTA progress from a node to the management server.
type NodeUpdateStatusPayload struct {
	TaskID        string    `json:"task_id"`
	TargetVersion string    `json:"target_version"`
	Stage         string    `json:"stage"` // "downloading" | "verifying" | "applying" | "restarting" | "success" | "failed"
	Message       string    `json:"message,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ChannelProfileMeta summarizes a single CDN channel's enabled & speedtest threshold state.
type ChannelProfileMeta struct {
	Enabled          bool    `json:"enabled"`
	SpeedTestEnabled bool    `json:"speed_test_enabled,omitempty"`
	PostPoolEnabled  bool    `json:"post_pool_enabled,omitempty"`
	MinMBps          float64 `json:"min_mbps,omitempty"`
	SpeedMode        string  `json:"speed_mode,omitempty"`
	SpeedStreams     int     `json:"speed_streams,omitempty"`
}

// Node -> Server payloads.
type AuthPayload struct {
	Mode                 string                        `json:"mode"` // "pair" | "token"
	NodeID               string                        `json:"node_id"`
	DeviceName           string                        `json:"device_name"`
	Region               region.Region                 `json:"region"`
	ConnMode             string                        `json:"conn_mode"` // "port" | "cdn"
	Version              string                        `json:"version,omitempty"`
	Arch                 string                        `json:"arch,omitempty"`
	InitSystem           string                        `json:"init_system,omitempty"`
	OTAReady             bool                          `json:"ota_ready,omitempty"`
	HostIPv6Ready        *bool                         `json:"host_ipv6_ready,omitempty"`
	MinMBps              float64                       `json:"min_mbps,omitempty"`
	SpeedMode            string                        `json:"speed_mode,omitempty"`
	SpeedStreams         int                           `json:"speed_streams,omitempty"`
	Channels             map[string]ChannelProfileMeta `json:"channels,omitempty"`
	AuthHMAC             string                        `json:"auth_hmac"`
	SubscribedProfiles      []string `json:"subscribed_profiles,omitempty"`
	LastRegionKey           string   `json:"last_region_key,omitempty"`
	LastBlacklistResetAt    int64    `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt    int64    `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt       int64    `json:"last_exempt_reset_at,omitempty"`
	Capabilities            []string `json:"capabilities,omitempty"`
	LastRegionPolicyVersion int64    `json:"last_region_policy_version,omitempty"`
}

type ProfileUpdatePayload struct {
	DeviceName           string                        `json:"device_name"`
	Region               region.Region                 `json:"region"`
	MinMBps              float64                       `json:"min_mbps,omitempty"`
	SpeedMode            string                        `json:"speed_mode,omitempty"`
	SpeedStreams         int                           `json:"speed_streams,omitempty"`
	Channels             map[string]ChannelProfileMeta `json:"channels,omitempty"`
	SubscribedProfiles      []string `json:"subscribed_profiles,omitempty"`
	LastRegionKey           string   `json:"last_region_key,omitempty"`
	LastBlacklistResetAt    int64    `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt    int64    `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt       int64    `json:"last_exempt_reset_at,omitempty"`
	Capabilities            []string `json:"capabilities,omitempty"`
	LastRegionPolicyVersion int64    `json:"last_region_policy_version,omitempty"`
	HostIPv6Ready           *bool    `json:"host_ipv6_ready,omitempty"`
}

type ListsReportPayload struct {
	Channel              string             `json:"channel,omitempty"`
	AddBlacklist         []string           `json:"add_blacklist,omitempty"`
	RemoveBlacklist      []string           `json:"remove_blacklist,omitempty"`
	AddForceTest         []string           `json:"add_force_test,omitempty"`
	RemoveForceTest      []string           `json:"remove_force_test,omitempty"`
	AddExempt            []string           `json:"add_exempt,omitempty"`
	RemoveExempt         []string           `json:"remove_exempt,omitempty"`
	MoveToForceTest      []string           `json:"move_to_force_test,omitempty"`
	RecoveredSpeeds      map[string]float64 `json:"recovered_speeds,omitempty"`
	EvictExempt          []string           `json:"evict_exempt,omitempty"`
	MinMBps              float64            `json:"min_mbps,omitempty"`
	Manual               bool               `json:"manual,omitempty"`
	Snapshot             bool               `json:"snapshot,omitempty"`
	LastBlacklistResetAt int64              `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt int64              `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt    int64              `json:"last_exempt_reset_at,omitempty"`
}

type IPSourcesRequestPayload struct {
	Profiles []string `json:"profiles"`
}

// NormalizeLogChannel maps a log stream selector to "system", "all", or a canonical CDN provider.
func NormalizeLogChannel(ch string) string {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case ChannelSystem, "sys", "global":
		return ChannelSystem
	case "all":
		return "all"
	default:
		return NormalizeProvider(ch)
	}
}

// NodeWatchControlPayload instructs a node to start/stop real-time runtime/log streaming.
type NodeWatchControlPayload struct {
	Channel     string   `json:"channel,omitempty"`
	Channels    []string `json:"channels,omitempty"`
	LogChannel  string   `json:"log_channel,omitempty"`
	LogChannels []string `json:"log_channels,omitempty"`
	Runtime     bool     `json:"runtime"`
	Logs        bool     `json:"logs"`
	TTLSec      int      `json:"ttl_sec,omitempty"`
}

// NodeRuntimePushPayload carries a live runtime snapshot pushed from a node over WebSocket.
type NodeRuntimePushPayload struct {
	Channel  string                     `json:"channel,omitempty"`
	Data     json.RawMessage            `json:"data"`
	Channels map[string]json.RawMessage `json:"channels,omitempty"`
}

// NodeLogPushPayload carries live log lines pushed from a node over WebSocket.
type NodeLogPushPayload struct {
	Channel string   `json:"channel,omitempty"`
	Lines   []string `json:"lines"`
	Reset   bool     `json:"reset,omitempty"`
}
