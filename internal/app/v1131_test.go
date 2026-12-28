package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func TestNodeWebAPIChannelConfigIncludesSyncedLists(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	cfg.NodeHub.Enabled = true
	cfg.NodeHub.SyncLists = true
	cfg.NodeHub.Region = region.Region{Province: "广东省", City: "广州市", ISP: "电信"}
	cfg.IPBlacklist = []string{"1.2.3.4"}
	cfg.PostPoolSpeedTest.ExemptList = []string{"5.6.7.8"}
	cfg.PostPoolSpeedTest.ForceTestList = []string{"9.10.11.12"}

	logger := slog.New(slog.NewTextHandler(ioDiscard{}, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.1-test", filepath.Join(t.TempDir(), "config.json"))
	ws := &webServer{app: a}

	req := httptest.NewRequest(http.MethodGet, "/api/channel/config?channel=cloudflare", nil)
	rr := httptest.NewRecorder()
	ws.handleAPIChannelConfig(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK     bool             `json:"ok"`
		Config RemoteConfigView `json:"config"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if len(resp.Config.IPBlacklist) != 1 || resp.Config.IPBlacklist[0] != "1.2.3.4" {
		t.Fatalf("expected local UI get_config to include ip_blacklist, got %+v", resp.Config.IPBlacklist)
	}
	if len(resp.Config.ExemptList) != 1 || resp.Config.ExemptList[0] != "5.6.7.8" {
		t.Fatalf("expected exempt_list included, got %+v", resp.Config.ExemptList)
	}
	if len(resp.Config.ForceTestList) != 1 || resp.Config.ForceTestList[0] != "9.10.11.12" {
		t.Fatalf("expected force_test_list included, got %+v", resp.Config.ForceTestList)
	}

	// Remote Hub view must continue omitting synced lists.
	remoteView := buildRemoteConfigView(cfg)
	if len(remoteView.IPBlacklist) != 0 {
		t.Fatalf("expected remote RPC view to omit synced lists, got %+v", remoteView.IPBlacklist)
	}
}

func TestApplyChannelEnabledCloudflarePreservesProcessCtx(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	ln, lerr := net.Listen("tcp", "127.0.0.1:0")
	if lerr != nil {
		t.Fatalf("pick free port: %v", lerr)
	}
	freeAddr := ln.Addr().String()
	_ = ln.Close()
	cfg.Listen = freeAddr
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.EnsureChannels()
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatalf("save config: %v", err)
	}

	logger := slog.New(slog.NewTextHandler(ioDiscard{}, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.1-test", cfgPath)
	ctx, cancel := context.WithCancel(context.Background())
	a.processCtx = ctx
	a.runCtx = ctx
	a.scanPaused = true

	if err := a.startChannelRuntime(ctx, 0); err != nil {
		t.Fatalf("startChannelRuntime: %v", err)
	}
	if err := a.applyChannelEnabled(hubproto.ProviderCloudflare, false); err != nil {
		t.Fatalf("disable cloudflare: %v", err)
	}
	if a.processCtx.Err() != nil {
		t.Fatalf("disabling cloudflare MUST NOT cancel root.processCtx")
	}
	if err := a.applyChannelEnabled(hubproto.ProviderCloudflare, true); err != nil {
		t.Fatalf("re-enable cloudflare: %v", err)
	}
	a.mu.Lock()
	running := a.chanRunning
	a.mu.Unlock()
	if !running {
		t.Fatalf("expected cloudflare channel running again after re-enable")
	}
	a.scanPaused = true
	a.stopChannelRuntime("stopped")
	cancel()
	time.Sleep(150 * time.Millisecond)
}

func TestRedactConfigForRemoteRedactsSecondaryTokens(t *testing.T) {
	cfg := config.Defaults()
	cfg.EnsureChannels()
	cfg.SpeedTest.Token = "cf-secret-token"
	cfg.Channels[hubproto.ProviderCloudFront].SpeedTest.Token = "aws-secret-token"
	cfg.Channels[hubproto.ProviderGcore].SpeedTest.Token = "gcore-secret-token"

	red := redactConfigForRemote(cfg)
	raw, _ := json.Marshal(red)
	s := string(raw)
	for _, secret := range []string{"cf-secret-token", "aws-secret-token", "gcore-secret-token"} {
		if strings.Contains(s, secret) {
			t.Fatalf("leaked secret %q in redacted config", secret)
		}
	}
	// Original struct must not be mutated.
	if cfg.Channels[hubproto.ProviderCloudFront].SpeedTest.Token != "aws-secret-token" {
		t.Fatalf("redactConfigForRemote mutated original secondary channel map")
	}
}

func TestSyncNodeHubToChannelsPreservesSelectedProfiles(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	cfg.EnsureChannels()
	cfg.Channels[hubproto.ProviderCloudFront].SelectedProfiles = []string{"aws-feed"}
	logger := slog.New(slog.NewTextHandler(ioDiscard{}, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.1-test", filepath.Join(t.TempDir(), "config.json"))

	nh := cfg.NodeHub
	nh.Enabled = true
	nh.SelectedProfiles = []string{"cf-feed"}
	a.syncNodeHubToChannels(nh)

	cfChild := a.channel(hubproto.ProviderCloudFront)
	cfChild.mu.Lock()
	gotEn := cfChild.cfg.NodeHub.Enabled
	gotSel := cfChild.cfg.NodeHub.SelectedProfiles
	cfChild.mu.Unlock()
	if !gotEn {
		t.Fatalf("expected cloudfront child NodeHub.Enabled=true after sync")
	}
	if len(gotSel) != 1 || gotSel[0] != "aws-feed" {
		t.Fatalf("expected cloudfront SelectedProfiles preserved, got %+v", gotSel)
	}
}

func TestHubClientStopIdempotent(t *testing.T) {
	c := hubclient.New(nil, "v1.13.1-test", hubclient.Callbacks{
		GetConfig: func() config.Config { return config.Defaults() },
	})
	c.Stop()
	c.Stop()
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }
