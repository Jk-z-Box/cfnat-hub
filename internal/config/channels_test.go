package config

import (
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
