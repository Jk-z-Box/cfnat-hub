package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func TestMultiChannelDefaultsPortAndDNSValidation(t *testing.T) {
	cfg := Defaults()
	if cfg.ConfigVersion != 31 {
		t.Fatalf("expected ConfigVersion 31, got %d", cfg.ConfigVersion)
	}
	if !cfg.ChannelEnabled(hubproto.ProviderCloudflare) {
		t.Fatal("expected cloudflare enabled by default")
	}
	if cfg.ChannelEnabled(hubproto.ProviderCloudFront) || cfg.ChannelEnabled(hubproto.ProviderGcore) {
		t.Fatal("expected cloudfront and gcore disabled by default")
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("defaults should validate: %v", err)
	}

	// Port collision between cloudflare and enabled cloudfront must fail.
	dupPort := Defaults()
	dupPort.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	dupPort.Channels[hubproto.ProviderCloudFront].Listen = dupPort.Listen
	if err := dupPort.Validate(); err == nil || !strings.Contains(err.Error(), "端口") {
		t.Fatalf("expected port collision error, got: %v", err)
	}

	// Same DNS record across two channels must fail.
	dupDNS := Defaults()
	zone := "0123456789abcdef0123456789abcdef"
	dupDNS.DNS.Enabled = true
	dupDNS.DNS.ZoneID = zone
	dupDNS.DNS.RecordName = "yx.example.com"
	dupDNS.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	dupDNS.Channels[hubproto.ProviderCloudFront].DNS.Enabled = true
	dupDNS.Channels[hubproto.ProviderCloudFront].DNS.ZoneID = zone
	dupDNS.Channels[hubproto.ProviderCloudFront].DNS.RecordName = "yx.example.com"
	if err := dupDNS.Validate(); err == nil || !strings.Contains(err.Error(), "DNS") {
		t.Fatalf("expected DNS record collision error, got: %v", err)
	}

	// Distinct subdomains with distinct markers must pass.
	dupDNS.Channels[hubproto.ProviderCloudFront].DNS.RecordName = "aws-yx.example.com"
	dupDNS.SetChannelEnabled(hubproto.ProviderGcore, true)
	dupDNS.Channels[hubproto.ProviderGcore].DNS.Enabled = true
	dupDNS.Channels[hubproto.ProviderGcore].DNS.ZoneID = zone
	dupDNS.Channels[hubproto.ProviderGcore].DNS.RecordName = "gcore-yx.example.com"
	if err := dupDNS.Validate(); err != nil {
		t.Fatalf("distinct per-channel DNS records should pass: %v", err)
	}
	if dupDNS.DNS.Marker == dupDNS.Channels[hubproto.ProviderCloudFront].DNS.Marker ||
		dupDNS.DNS.Marker == dupDNS.Channels[hubproto.ProviderGcore].DNS.Marker {
		t.Fatal("expected unique default DNS markers per channel")
	}

	// Persistence via SetChannelKey preserves cloudflare fields untouched.
	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, Defaults()); err != nil {
		t.Fatal(err)
	}
	if err := SetChannelKey(path, hubproto.ProviderGcore, "enabled", "true"); err != nil {
		t.Fatal(err)
	}
	if err := SetChannelKey(path, hubproto.ProviderGcore, "record_name", "gcore.example.com"); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.ChannelEnabled(hubproto.ProviderGcore) || loaded.ChannelView(hubproto.ProviderGcore).DNS.RecordName != "gcore.example.com" {
		t.Fatalf("unexpected gcore config after SetChannelKey: %+v", loaded.ChannelView(hubproto.ProviderGcore).DNS)
	}
	if loaded.DNS.RecordName != "" {
		t.Fatalf("cloudflare DNS record should stay untouched, got %q", loaded.DNS.RecordName)
	}
}

func TestScanStrategyOptionsRoundTripAndValidation(t *testing.T) {
	cfg := Defaults()
	cfg.EnsureChannels()
	awsView := cfg.ChannelView(hubproto.ProviderCloudFront)
	if awsView.IPSampleMode != "per_subnet" || awsView.SampleSubnetBits != 24 || awsView.SubnetSampleCount != 1 {
		t.Fatalf("unexpected default CloudFront scan strategy: mode=%q bits=%d cnt=%d", awsView.IPSampleMode, awsView.SampleSubnetBits, awsView.SubnetSampleCount)
	}
	awsView.IPSampleMode = "per_subnet"
	awsView.SampleSubnetBits = 22
	awsView.SubnetSampleCount = 2
	awsView.ScanUnlimitedCandidates = true
	awsView.ScanTCPTimeoutMS = 1200
	awsView.ScanFullProbe = true
	awsView.MaxIPsPerSubnet = 1
	cfg.SetChannelFromView(hubproto.ProviderCloudFront, awsView)

	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := loaded.ChannelView(hubproto.ProviderCloudFront)
	if got.IPSampleMode != "per_subnet" || got.SampleSubnetBits != 22 || got.SubnetSampleCount != 2 ||
		!got.ScanUnlimitedCandidates || got.ScanTCPTimeoutMS != 1200 || !got.ScanFullProbe || got.MaxIPsPerSubnet != 1 {
		t.Fatalf("scan strategy options did not round-trip cleanly: %+v", got)
	}

	// Validation errors.
	bad := Defaults()
	bad.IPSampleMode = "invalid_mode"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for invalid ip_sample_mode")
	}
	bad = Defaults()
	bad.SampleSubnetBits = 12
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for sample_subnet_bits < 16")
	}
	bad = Defaults()
	bad.SubnetSampleCount = 20
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for subnet_sample_count > 16")
	}
	bad = Defaults()
	bad.ScanTCPTimeoutMS = 100
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for scan_tcp_timeout_ms < 200")
	}
	bad = Defaults()
	bad.MaxIPsPerSubnet = 17
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for max_ips_per_subnet > 16")
	}
}

func TestExemptTwoTierPoolConfigRoundTripAndValidation(t *testing.T) {
	cfg := Defaults()
	cfg.EnsureChannels()
	aws := cfg.ChannelView(hubproto.ProviderCloudFront)
	aws.PoolSize = 30
	aws.ValidIPCount = 30
	aws.PostPoolSpeedTest.ExemptMaxPoolSize = 20
	aws.PostPoolSpeedTest.ExemptStandbyRefreshInterval = Duration(10 * 60 * 1e9) // 10m
	cfg.SetChannelFromView(hubproto.ProviderCloudFront, aws)

	path := filepath.Join(t.TempDir(), "config.json")
	if err := Save(path, cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := loaded.ChannelView(hubproto.ProviderCloudFront)
	if got.PostPoolSpeedTest.ExemptMaxPoolSize != 20 || got.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value().String() != "10m0s" {
		t.Fatalf("two-tier exempt options did not round-trip: max=%d iv=%s", got.PostPoolSpeedTest.ExemptMaxPoolSize, got.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value())
	}

	// 0s disables standby refresh cleanly.
	got.PostPoolSpeedTest.ExemptStandbyRefreshInterval = 0
	cfg.SetChannelFromView(hubproto.ProviderCloudFront, got)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected 0s standby refresh valid, got: %v", err)
	}

	// Option B: ExemptMaxPoolSize > PoolSize is allowed (additive capacity).
	okCfg := Defaults()
	okCfg.PoolSize = 10
	okCfg.ValidIPCount = 10
	okCfg.PostPoolSpeedTest.ExemptMaxPoolSize = 20
	if err := okCfg.Validate(); err != nil {
		t.Fatalf("expected exempt_max_pool_size > pool_size valid under Option B, got: %v", err)
	}

	// Negative or > 1000 rejected.
	bad := Defaults()
	bad.PoolSize = 10
	bad.ValidIPCount = 10
	bad.PostPoolSpeedTest.ExemptMaxPoolSize = -1
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error when exempt_max_pool_size < 0")
	}
	bad.PostPoolSpeedTest.ExemptMaxPoolSize = 1001
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error when exempt_max_pool_size > 1000")
	}

	// Standby interval too small (30s) rejected.
	bad = Defaults()
	bad.PostPoolSpeedTest.ExemptStandbyRefreshInterval = Duration(30 * 1e9)
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error when exempt_standby_refresh_interval < 1m")
	}
}

func TestCloudFrontV6ChannelDefaultsAndDualStackDNS(t *testing.T) {
	cfg := Defaults()
	cfg.EnsureChannels()
	v6 := cfg.ChannelView(hubproto.ProviderCloudFrontV6)
	if v6.IPVersion != 6 || v6.Listen != "0.0.0.0:1237" || v6.SampleSubnetBits != 48 || v6.IPSampleMode != "per_subnet" {
		t.Fatalf("unexpected cloudfront_v6 defaults: v=%d listen=%s bits=%d mode=%s", v6.IPVersion, v6.Listen, v6.SampleSubnetBits, v6.IPSampleMode)
	}
	if cfg.ChannelEnabled(hubproto.ProviderCloudFrontV6) {
		t.Fatal("cloudfront_v6 must default to disabled for IPv4-only nodes")
	}

	// Same subdomain allowed for dual-stack A (cloudfront) + AAAA (cloudfront_v6).
	v4 := cfg.ChannelView(hubproto.ProviderCloudFront)
	v4.DNS.Enabled = true
	v4.DNS.ZoneID = "0123456789abcdef0123456789abcdef"
	v4.DNS.RecordName = "aws.example.com"
	v4.DNS.RecordType = "auto"
	v6.DNS.Enabled = true
	v6.DNS.ZoneID = "0123456789abcdef0123456789abcdef"
	v6.DNS.RecordName = "aws.example.com"
	v6.DNS.RecordType = "auto"
	cfg.SetChannelFromView(hubproto.ProviderCloudFront, v4)
	cfg.SetChannelFromView(hubproto.ProviderCloudFrontV6, v6)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected dual-stack A + AAAA on same subdomain valid, got: %v", err)
	}

	// IPv6 SampleSubnetBits=24 must be rejected; 48 and 64 valid.
	v6.SampleSubnetBits = 24
	cfg.SetChannelFromView(hubproto.ProviderCloudFrontV6, v6)
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected IPv6 sample_subnet_bits=24 rejected")
	}
	v6.SampleSubnetBits = 64
	cfg.SetChannelFromView(hubproto.ProviderCloudFrontV6, v6)
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected IPv6 sample_subnet_bits=64 valid, got: %v", err)
	}

	// Partial JSON stub {"channels":{"cloudfront_v6":{"enabled":true}}} must inherit ALL optimal defaults.
	stubPath := filepath.Join(t.TempDir(), "stub.json")
	if err := os.WriteFile(stubPath, []byte(`{"channels":{"cloudfront_v6":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	stubCfg, err := Load(stubPath)
	if err != nil {
		t.Fatalf("load stub: %v", err)
	}
	sv := stubCfg.ChannelView(hubproto.ProviderCloudFrontV6)
	if !stubCfg.ChannelEnabled(hubproto.ProviderCloudFrontV6) || !sv.RandomIPs || !sv.ScanUnlimitedCandidates ||
		sv.SampleSubnetBits != 48 || sv.ScanTCPTimeoutMS != 800 || sv.MaxIPsPerSubnet != 1 ||
		sv.PoolSize != 15 || sv.Concurrency != 200 || sv.PostPoolSpeedTest.MinMBps != 5 ||
		sv.PostPoolSpeedTest.ExemptMaxPoolSize != 15 || len(sv.IPSources) != 3 {
		t.Fatalf("partial stub did not inherit full cloudfront_v6 defaults: %+v", sv)
	}
}
