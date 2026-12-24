package app

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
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
