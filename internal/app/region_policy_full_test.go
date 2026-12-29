package app

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func rpInt(v int) *int          { return &v }
func rpFloat(v float64) *float64 { return &v }
func rpBool(v bool) *bool        { return &v }
func rpStr(v string) *string     { return &v }
func rpSS(v ...string) *[]string { s := append([]string(nil), v...); return &s }

func TestApplyHubRegionConfigFullFieldsAndClamping(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.PoolSize = 20
	cfg.MinHealthyCount = 12
	cfgPath := filepath.Join(dir, "config.json")
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "test", cfgPath)

	// 1. Single-sided pool_size smaller than local min_healthy_count must auto-clamp and succeed.
	err := a.applyHubRegionConfig(hubproto.RegionConfigSyncPayload{
		Channel:   hubproto.ProviderCloudflare,
		RegionKey: "广东/揭阳|联通",
		Policy: &hubproto.RegionNodePolicy{
			Enabled:  true,
			Version:  1,
			PoolSize: rpInt(8),
		},
	})
	if err != nil {
		t.Fatalf("expected auto-clamp success, got %v", err)
	}
	if a.cfg.PoolSize != 8 || a.cfg.MinHealthyCount != 8 {
		t.Fatalf("expected pool=8 min_healthy=8, got %d/%d", a.cfg.PoolSize, a.cfg.MinHealthyCount)
	}

	// 2. Legacy ProbeMode applied first, per-phase modes override it.
	err = a.applyHubRegionConfig(hubproto.RegionConfigSyncPayload{
		Channel:   hubproto.ProviderCloudflare,
		RegionKey: "广东/揭阳|联通",
		Policy: &hubproto.RegionNodePolicy{
			Enabled:                    true,
			Version:                    2,
			ProbeMode:                  rpStr("tcp"),
			HealthProbeMode:            rpStr("icmp"),
			Colos:                      rpSS("HKG", "NRT"),
			AvailabilityCheckEnabled:   rpBool(false),
			ExpectedStatus:             rpInt(204),
			HealthInterval:             rpStr("45s"),
			HealthFailures:             rpInt(5),
			RecoveryCooldown:           rpStr("2m"),
			RecoverySuccesses:          rpInt(3),
			Concurrency:                rpInt(180),
			ScanProbeConcurrency:       rpInt(30),
			HealthConcurrencyEnabled:   rpBool(true),
			HealthConcurrency:          rpInt(25),
			RecoveryConcurrencyEnabled: rpBool(true),
			RecoveryConcurrency:        rpInt(12),
			SpeedTestConcurrency:       rpInt(3),
			ExemptLatencyConcurrency:   rpInt(18),
			BlacklistRetestConcurrency: rpInt(4),
			SpeedTestTimeoutSec:        rpInt(12),
			SpeedTestMaxCandidates:     rpInt(40),
			PostPoolTimeoutSec:         rpInt(7),
			BlacklistRetestTimeoutSec:  rpInt(6),
			ExemptDirectPoolEnabled:    rpBool(false),
			ExemptLatencyFilterEnabled: rpBool(true),
			ExemptProbeMode:            rpStr("http"),
			ExemptRecoveryEvictEnabled: rpBool(true),
			ExemptRecoveryWindowHours:  rpInt(48),
			ExemptRecoveryMaxRatio:     rpFloat(0.75),
			ExemptRecoveryMinSamples:   rpInt(15),
		},
	})
	if err != nil {
		t.Fatalf("apply full policy failed: %v", err)
	}
	if a.cfg.ScanProbeMode != "tcp" || a.cfg.RecoveryProbeMode != "tcp" || a.cfg.HealthProbeMode != "icmp" {
		t.Fatalf("unexpected probe precedence: scan=%s health=%s rec=%s", a.cfg.ScanProbeMode, a.cfg.HealthProbeMode, a.cfg.RecoveryProbeMode)
	}
	if a.cfg.HealthInterval.Value() != 45*time.Second || a.cfg.HealthFailures != 5 || a.cfg.RecoveryCooldown.Value() != 2*time.Minute || a.cfg.RecoverySuccesses != 3 {
		t.Fatalf("fault-tolerance fields mismatch: %+v", a.cfg)
	}
	if a.cfg.Concurrency != 180 || a.cfg.ScanProbeConcurrency != 30 || a.cfg.SpeedTest.Concurrency != 3 || a.cfg.BlacklistSpeedTest.Concurrency != 4 {
		t.Fatalf("concurrency mismatch: %+v", a.cfg)
	}
	if a.cfg.PostPoolSpeedTest.ExemptProbeMode != "http" || a.cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio != 0.75 {
		t.Fatalf("exempt fields mismatch: %+v", a.cfg.PostPoolSpeedTest)
	}

	// 3. RemoteConfigView + Patch round-trip for the 4 fault-tolerance fields.
	view := buildRemoteConfigView(a.cfg)
	if view.HealthInterval != "45s" || view.HealthFailures != 5 || view.RecoveryCooldown != "2m0s" || view.RecoverySuccesses != 3 {
		t.Fatalf("unexpected RemoteConfigView fault-tolerance fields: %+v", view)
	}
	if err := a.applyRemoteConfigPatch(context.Background(), RemoteConfigPatch{
		HealthInterval:    rpStr("30s"),
		HealthFailures:    rpInt(2),
		RecoveryCooldown:  rpStr("90s"),
		RecoverySuccesses: rpInt(4),
	}); err != nil {
		t.Fatalf("patch fault-tolerance failed: %v", err)
	}
	if a.cfg.HealthInterval.Value() != 30*time.Second || a.cfg.HealthFailures != 2 || a.cfg.RecoveryCooldown.Value() != 90*time.Second || a.cfg.RecoverySuccesses != 4 {
		t.Fatalf("patch did not apply cleanly: %+v", a.cfg)
	}

	// 4. Maintain wake signal must be non-blocking.
	a.signalMaintainConfigChanged()
	a.signalMaintainConfigChanged()
}
