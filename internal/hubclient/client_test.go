package hubclient

import (
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func TestBuildChannelProfileMeta(t *testing.T) {
	cfg := config.Defaults()
	cfg.EnsureChannels()
	cfOn := true
	cfg.CloudflareEnabled = &cfOn
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.Mode = "HTTP"
	cfg.SpeedTest.Streams = 4
	cfg.PostPoolSpeedTest.Enabled = true
	cfg.PostPoolSpeedTest.MinMBps = 16

	cf := cfg.Channels[hubproto.ProviderCloudFront]
	cf.Enabled = true
	cf.SpeedTest.Enabled = false
	cf.SpeedTest.Mode = "http"
	cf.SpeedTest.Streams = 1
	cf.PostPoolSpeedTest.Enabled = true
	cf.PostPoolSpeedTest.MinMBps = 3

	gc := cfg.Channels[hubproto.ProviderGcore]
	gc.Enabled = true
	gc.SpeedTest.Enabled = false
	gc.PostPoolSpeedTest.Enabled = false
	gc.PostPoolSpeedTest.MinMBps = 2

	meta := buildChannelProfileMeta(cfg)
	if len(meta) != 3 {
		t.Fatalf("expected 3 channels, got %d", len(meta))
	}
	if m := meta[hubproto.ProviderCloudflare]; !m.Enabled || !m.PostPoolEnabled || m.MinMBps != 16 || m.SpeedMode != "http" || m.SpeedStreams != 4 {
		t.Fatalf("unexpected cloudflare meta: %+v", m)
	}
	if m := meta[hubproto.ProviderCloudFront]; !m.Enabled || !m.PostPoolEnabled || m.MinMBps != 3 || m.SpeedTestEnabled {
		t.Fatalf("unexpected cloudfront meta: %+v", m)
	}
	if m := meta[hubproto.ProviderGcore]; !m.Enabled || m.PostPoolEnabled || m.SpeedTestEnabled || m.MinMBps != 2 {
		t.Fatalf("unexpected gcore meta: %+v", m)
	}
}
