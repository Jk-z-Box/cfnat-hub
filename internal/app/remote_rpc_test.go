package app

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func TestRegionConfigAndRemoteNodeRPC(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SourceCacheDir = filepath.Join(dir, "cache")
	cfg.SpeedTest.Token = "SUPER_SECRET_TOKEN"
	cfg.NodeHub.NodeToken = "HUB_PAIR_SECRET"
	cfg.PoolSize = 12
	cfg.MaxLatency = config.Duration(500 * time.Millisecond)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.5.0", cfgPath)

	// 1. Apply region policy managing only max_latency_ms and post_pool_min_mbps.
	lat := 220
	minM := 6.5
	err := a.applyHubRegionConfig(hubproto.RegionConfigSyncPayload{
		RegionKey: "广东省/揭阳市/榕城区|电信",
		Policy: &hubproto.RegionNodePolicy{
			Enabled:         true,
			Version:         3,
			MaxLatencyMS:    &lat,
			PostPoolMinMBps: &minM,
		},
	})
	if err != nil {
		t.Fatalf("applyHubRegionConfig failed: %v", err)
	}
	if a.cfg.MaxLatency.Value() != 220*time.Millisecond || a.cfg.PostPoolSpeedTest.MinMBps != 6.5 {
		t.Fatalf("expected region policy applied, got maxLat=%v minMBps=%v", a.cfg.MaxLatency.Value(), a.cfg.PostPoolSpeedTest.MinMBps)
	}
	if a.cfg.PoolSize != 12 || a.cfg.SpeedTest.Token != "SUPER_SECRET_TOKEN" || a.cfg.NodeHub.NodeToken != "HUB_PAIR_SECRET" {
		t.Fatalf("unmanaged fields or tokens must stay untouched: pool=%d tok=%q hubTok=%q", a.cfg.PoolSize, a.cfg.SpeedTest.Token, a.cfg.NodeHub.NodeToken)
	}

	// 2. get_config must redact secrets and omit node_hub.
	resp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "r1", Method: "get_config"})
	if !resp.OK {
		t.Fatalf("get_config failed: %s", resp.Error)
	}
	raw := string(resp.Data)
	if strings.Contains(raw, "SUPER_SECRET_TOKEN") || strings.Contains(raw, "HUB_PAIR_SECRET") || strings.Contains(raw, "node_hub") {
		t.Fatalf("get_config leaked secret or node_hub: %s", raw)
	}
	var view RemoteConfigView
	if err := json.Unmarshal(resp.Data, &view); err != nil {
		t.Fatal(err)
	}
	if !view.SpeedTokenSet || view.MaxLatencyMS != 220 {
		t.Fatalf("unexpected view: %+v", view)
	}

	// 3. set_config updates editable field while ignoring injected node_hub field.
	patchJSON := json.RawMessage(`{"pool_size":18,"node_hub":{"node_token":"HACKED"}}`)
	setResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "r2", Method: "set_config", Params: patchJSON})
	if !setResp.OK {
		t.Fatalf("set_config failed: %s", setResp.Error)
	}
	if a.cfg.PoolSize != 18 || a.cfg.NodeHub.NodeToken != "HUB_PAIR_SECRET" {
		t.Fatalf("expected pool_size=18 and hub token untouched, got pool=%d tok=%q", a.cfg.PoolSize, a.cfg.NodeHub.NodeToken)
	}

	// 4. get_runtime works cleanly.
	rtResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "r3", Method: "get_runtime"})
	if !rtResp.OK {
		t.Fatalf("get_runtime failed: %s", rtResp.Error)
	}
	if !strings.Contains(string(rtResp.Data), "logs") {
		t.Fatalf("expected logs field in get_runtime: %s", string(rtResp.Data))
	}
}

func TestRemoteConfigV2AndRawConfigFileGuardrails(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SourceCacheDir = filepath.Join(dir, "cache")
	webHash := strings.Repeat("a", 64)
	mgmtHash := strings.Repeat("b", 64)
	cfg.SpeedTest.Token = "SP_TOK_123"
	cfg.Web.PasswordSHA256 = webHash
	cfg.Management.PasswordSHA256 = mgmtHash
	cfg.NodeHub.Enabled = true
	cfg.NodeHub.ServerHost = "hub.example.com"
	cfg.NodeHub.NodeToken = "HUB_TOK_KEEP"
	cfg.NodeHub.NodeID = "node-abc"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.6.0", cfgPath)

	// 1. get_config returns SchemaVersion == 2 and all extended fields.
	getResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "g1", Method: "get_config"})
	if !getResp.OK {
		t.Fatalf("get_config failed: %s", getResp.Error)
	}
	var view RemoteConfigView
	if err := json.Unmarshal(getResp.Data, &view); err != nil {
		t.Fatal(err)
	}
	if view.SchemaVersion != 3 {
		t.Fatalf("expected schema_version 3, got %d", view.SchemaVersion)
	}

	// 2. set_config updates v2 fields cleanly.
	patch := json.RawMessage(`{
		"scan_probe_mode":"icmp",
		"health_probe_mode":"tcp",
		"recovery_probe_mode":"http",
		"scan_probe_concurrency":15,
		"health_concurrency_enabled":false,
		"latency_monitor_interval_secs":5,
		"max_candidates":1200,
		"exempt_direct_pool_enabled":false,
		"exempt_probe_mode":"icmp",
		"blacklist_retest_concurrency":4,
		"blacklist_retest_timeout_secs":8,
		"blacklist_fail_window_hours":0,
		"selected_profiles":["HK","SG"]
	}`)
	setResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "s1", Method: "set_config", Params: patch})
	if !setResp.OK {
		t.Fatalf("set_config failed: %s", setResp.Error)
	}
	if a.cfg.ScanProbeMode != "icmp" || a.cfg.HealthProbeMode != "tcp" || a.cfg.RecoveryProbeMode != "http" {
		t.Fatalf("probe modes mismatch: scan=%s health=%s rec=%s", a.cfg.ScanProbeMode, a.cfg.HealthProbeMode, a.cfg.RecoveryProbeMode)
	}
	if a.cfg.ScanProbeConcurrency != 15 || a.cfg.HealthConcurrencyEnabled || a.cfg.MaxCandidates != 1200 {
		t.Fatalf("health/scan fields not updated: %+v", a.cfg)
	}
	if a.cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled || a.cfg.PostPoolSpeedTest.ExemptProbeMode != "icmp" {
		t.Fatalf("exempt fields not updated: %+v", a.cfg.PostPoolSpeedTest)
	}
	if a.cfg.BlacklistSpeedTest.Concurrency != 4 || a.cfg.BlacklistSpeedTest.Timeout.Value() != 8*time.Second {
		t.Fatalf("blacklist retest fields not updated: %+v", a.cfg.BlacklistSpeedTest)
	}
	if a.cfg.PostPoolSpeedTest.BlacklistFailWindow != 0 {
		t.Fatalf("expected fail window 0 allowed, got %v", a.cfg.PostPoolSpeedTest.BlacklistFailWindow)
	}
	if len(a.cfg.NodeHub.SelectedProfiles) != 2 || a.cfg.NodeHub.SelectedProfiles[0] != "HK" {
		t.Fatalf("expected selected_profiles [HK SG], got %v", a.cfg.NodeHub.SelectedProfiles)
	}

	// 3. get_config_file redacts all sensitive tokens/hashes.
	gfResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "gf", Method: "get_config_file"})
	if !gfResp.OK {
		t.Fatalf("get_config_file failed: %s", gfResp.Error)
	}
	var gfData struct {
		ConfigJSON string `json:"config_json"`
	}
	if err := json.Unmarshal(gfResp.Data, &gfData); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SP_TOK_123", webHash, mgmtHash, "HUB_TOK_KEEP"} {
		if strings.Contains(gfData.ConfigJSON, secret) {
			t.Fatalf("get_config_file leaked secret %q", secret)
		}
	}
	if !strings.Contains(gfData.ConfigJSON, redactedSecretPlaceholder) {
		t.Fatalf("expected placeholder %q in redacted config_json", redactedSecretPlaceholder)
	}

	// 4. set_config_file rejects invalid JSON.
	badParams, _ := json.Marshal(map[string]string{"config_json": "{not-valid"})
	if r := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "sf0", Method: "set_config_file", Params: badParams}); r.OK {
		t.Fatal("expected invalid JSON to be rejected")
	}

	// 5. set_config_file preserves node_hub even if tampered AND restores <REDACTED_KEEP> secrets.
	var edited map[string]any
	if err := json.Unmarshal([]byte(gfData.ConfigJSON), &edited); err != nil {
		t.Fatal(err)
	}
	edited["valid_ip_count"] = 30
	edited["pool_size"] = 25
	edited["node_hub"] = map[string]any{"server_host": "evil.example.com", "node_token": "STOLEN", "enabled": false}
	editedBytes, _ := json.Marshal(edited)
	okParams, _ := json.Marshal(map[string]string{"config_json": string(editedBytes)})
	sfResp := a.handleHubNodeRPC(context.Background(), hubproto.NodeRPCRequestPayload{RequestID: "sf1", Method: "set_config_file", Params: okParams})
	if !sfResp.OK {
		t.Fatalf("set_config_file failed: %s", sfResp.Error)
	}
	if a.cfg.PoolSize != 25 {
		t.Fatalf("expected pool_size=25, got %d", a.cfg.PoolSize)
	}
	if a.cfg.NodeHub.ServerHost != "hub.example.com" || a.cfg.NodeHub.NodeToken != "HUB_TOK_KEEP" || !a.cfg.NodeHub.Enabled {
		t.Fatalf("node_hub was NOT protected: %+v", a.cfg.NodeHub)
	}
	if a.cfg.SpeedTest.Token != "SP_TOK_123" || a.cfg.Web.PasswordSHA256 != webHash || a.cfg.Management.PasswordSHA256 != mgmtHash {
		t.Fatalf("redacted secrets were clobbered: sp=%q web=%q mgmt=%q", a.cfg.SpeedTest.Token, a.cfg.Web.PasswordSHA256, a.cfg.Management.PasswordSHA256)
	}
}

func TestBuildRuntimeSnapshotAllTargetsAndRecovery(t *testing.T) {
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SourceCacheDir = filepath.Join(dir, "cache")
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.7.0", filepath.Join(dir, "config.json"))

	// Seed 78 healthy targets (>50) and 3 recovery entries.
	targets := make([]TargetState, 0, 78)
	for i := 1; i <= 78; i++ {
		targets = append(targets, TargetState{
			IP:        netip.MustParseAddr(fmt.Sprintf("1.1.1.%d", i)),
			LatencyMS: int64(20 + i),
			Status:    "healthy",
		})
	}
	rec := []TargetState{
		{IP: netip.MustParseAddr("2.2.2.1"), Status: "cooling", LastError: "timeout"},
		{IP: netip.MustParseAddr("2.2.2.2"), Status: "cooling", LastError: "reset"},
		{IP: netip.MustParseAddr("2.2.2.3"), Status: "cooling", LastError: "eof"},
	}
	a.mu.Lock()
	a.state.Targets = targets
	a.state.Recovery = rec
	a.mu.Unlock()

	snap := a.buildRuntimeSnapshot(context.Background(), false)
	gotTargets := snap["targets"].([]TargetState)
	gotRecovery := snap["recovery"].([]TargetState)
	if len(gotTargets) != 78 || snap["targets_total"].(int) != 78 {
		t.Fatalf("expected all 78 targets without 50-cap, got len=%d total=%v", len(gotTargets), snap["targets_total"])
	}
	if len(gotRecovery) != 3 || snap["recovery_count"].(int) != 3 {
		t.Fatalf("expected 3 recovery entries, got len=%d total=%v", len(gotRecovery), snap["recovery_count"])
	}
	if _, hasLogs := snap["logs"]; hasLogs {
		t.Fatalf("expected includeLogs=false to omit logs")
	}
	// Verify handleHubWatchControl starts/stops cleanly with no race.
	a.handleHubWatchControl(hubproto.NodeWatchControlPayload{Runtime: true, Logs: false, TTLSec: 5})
	a.broadcastState()
	a.handleHubWatchControl(hubproto.NodeWatchControlPayload{Runtime: false, Logs: false})
}

func TestHealthCircuitBreakerAndEWMASmoothing(t *testing.T) {
	// 1. Verify health_latency_multiplier validation in config & remote patch.
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SourceCacheDir = filepath.Join(dir, "cache")
	cfg.HealthFailures = 1
	cfg.HealthConcurrencyEnabled = true
	cfg.HealthConcurrency = 5
	cfg.MaxLatency = config.Duration(50 * time.Millisecond)
	cfg.DialTimeout = config.Duration(100 * time.Millisecond)
	cfg.ProbeMode = "tcp"
	cfg.HealthProbeMode = "tcp"
	cfg.AvailabilityCheckEnabled = false
	cfg.TargetPort = 1 // closed port -> instant dial failure
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.8.0", filepath.Join(dir, "config.json"))

	// Seed 5 targets (meets pool >= 5 threshold).
	pool := make([]scanner.Result, 0, 5)
	for i := 1; i <= 5; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("127.0.0.%d", i))
		pool = append(pool, scanner.Result{IP: ip, LatencyMS: int64(20 + i)})
	}
	a.mu.Lock()
	a.pool = pool
	a.state.Targets = targetStatesFromResults(pool, "healthy")
	a.mu.Unlock()

	// Rounds 1..3: breaker trips, NO target removed even with HealthFailures == 1.
	for round := 1; round <= 3; round++ {
		st := a.checkAndPrunePool(context.Background())
		if st.healthyCount != 5 || st.removed != 0 {
			t.Fatalf("round %d: expected breaker to retain all 5 targets, got healthy=%d removed=%d", round, st.healthyCount, st.removed)
		}
	}
	// Round 4: breaker releases and evicts failing targets.
	st4 := a.checkAndPrunePool(context.Background())
	if st4.removed == 0 {
		t.Fatalf("round 4: expected breaker release to evict failing targets, got %+v", st4)
	}

	// Small pool (<5) bypasses breaker immediately.
	small := pool[:2]
	a.mu.Lock()
	a.pool = small
	a.failures = make(map[netip.Addr]int)
	a.consecutiveBreakers = 0
	a.state.Targets = targetStatesFromResults(small, "healthy")
	a.mu.Unlock()
	stSmall := a.checkAndPrunePool(context.Background())
	if stSmall.removed != 2 {
		t.Fatalf("expected small pool (<5) to bypass breaker and remove 2, got %+v", stSmall)
	}

	// Test health_latency_multiplier range validation in RemoteConfigPatch.
	bad := 5.0
	if err := a.applyRemoteConfigPatch(context.Background(), RemoteConfigPatch{HealthLatencyMultiplier: &bad}); err == nil {
		t.Fatal("expected out-of-range health_latency_multiplier to fail validation")
	}
	okMult := 2.0
	if err := a.applyRemoteConfigPatch(context.Background(), RemoteConfigPatch{HealthLatencyMultiplier: &okMult}); err != nil {
		t.Fatalf("expected health_latency_multiplier=2.0 to succeed, got %v", err)
	}
	if a.cfg.HealthLatencyMultiplier != 2.0 {
		t.Fatalf("expected 2.0, got %v", a.cfg.HealthLatencyMultiplier)
	}
}
