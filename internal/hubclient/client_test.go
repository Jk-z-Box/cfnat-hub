package hubclient

import (
	"path/filepath"
	"testing"
	"time"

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
	if len(meta) != 4 {
		t.Fatalf("expected 4 channels, got %d", len(meta))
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

func TestStatusChannelRemoteListsAndLastSync(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	cfg.NodeHub.Enabled = true
	cfg.NodeHub.SyncLists = true

	c := New(nil, "v1.13.4-test", Callbacks{
		GetConfig: func() config.Config { return cfg },
	})

	// Sync only a non-CF channel first: LastSyncAt, policy, and quorum must be populated.
	c.RecordAppliedSync(hubproto.RegionListsSyncPayload{
		Channel:         hubproto.ProviderCloudFront,
		RegionKey:       "GD::cloudfront",
		Version:         1,
		ConflictPolicy:  "blacklist_first",
		BlacklistQuorum: 2,
		Blacklist:       []string{"3.1.1.1", "3.1.1.2"},
		ForceTest:       []string{"3.1.1.3"},
		Exempt:          []string{"3.1.1.4", "3.1.1.5", "3.1.1.6"},
	})
	st := c.Status()
	if st.LastSyncAt == "" {
		t.Fatalf("expected LastSyncAt updated on non-CF channel sync")
	}
	if st.ConflictPolicy != "blacklist_first" || st.BlacklistQuorum != 2 {
		t.Fatalf("expected policy/quorum populated from non-CF sync, got policy=%q quorum=%d", st.ConflictPolicy, st.BlacklistQuorum)
	}
	if aws := st.ChannelRemoteLists[hubproto.ProviderCloudFront]; aws.Blacklist != 2 || aws.ForceTest != 1 || aws.Exempt != 3 {
		t.Fatalf("unexpected cloudfront counts: %+v", aws)
	}
	if cf := st.ChannelRemoteLists[hubproto.ProviderCloudflare]; cf.Blacklist != 0 || cf.ForceTest != 0 || cf.Exempt != 0 {
		t.Fatalf("expected empty cloudflare counts, got %+v", cf)
	}

	// Sync CF and Gcore channels and verify all 3 stay isolated and legacy fields mirror CF.
	c.RecordAppliedSync(hubproto.RegionListsSyncPayload{
		Channel:   hubproto.ProviderCloudflare,
		RegionKey: "GD",
		Version:   2,
		Blacklist: []string{"1.1.1.1"},
		Exempt:    []string{"1.0.0.1", "1.0.0.2"},
	})
	c.RecordAppliedSync(hubproto.RegionListsSyncPayload{
		Channel:   hubproto.ProviderGcore,
		RegionKey: "GD::gcore",
		Version:   1,
		ForceTest: []string{"92.223.1.1", "92.223.1.2"},
	})

	st = c.Status()
	if st.RemoteBlacklistCount != 1 || st.RemoteForceTestCount != 0 || st.RemoteExemptCount != 2 {
		t.Fatalf("expected legacy fields to mirror CF counts, got bl=%d ft=%d ex=%d", st.RemoteBlacklistCount, st.RemoteForceTestCount, st.RemoteExemptCount)
	}
	if got := st.ChannelRemoteLists[hubproto.ProviderCloudflare]; got.Blacklist != 1 || got.ForceTest != 0 || got.Exempt != 2 {
		t.Fatalf("unexpected cloudflare counts: %+v", got)
	}
	if got := st.ChannelRemoteLists[hubproto.ProviderCloudFront]; got.Blacklist != 2 || got.ForceTest != 1 || got.Exempt != 3 {
		t.Fatalf("unexpected cloudfront counts after CF/Gcore sync: %+v", got)
	}
	if got := st.ChannelRemoteLists[hubproto.ProviderGcore]; got.Blacklist != 0 || got.ForceTest != 2 || got.Exempt != 0 {
		t.Fatalf("unexpected gcore counts: %+v", got)
	}
}

func TestStatusOTASuccessTTLAndDismiss(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	c := New(nil, "v1.13.5", Callbacks{
		GetConfig: func() config.Config { return cfg },
	})

	// Fresh success is visible with UpdateUpdatedAt.
	c.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
		TaskID:        "t1",
		TargetVersion: "v1.13.5",
		Stage:         "success",
		Message:       "已成功升级至 v1.13.5",
		UpdatedAt:     time.Now().UTC(),
	})
	st := c.Status()
	if st.UpdateStage != "success" || st.UpdateTargetVersion != "v1.13.5" || st.UpdateUpdatedAt == "" {
		t.Fatalf("expected fresh success visible, got %+v", st)
	}

	// Success older than 3 minutes auto-hides.
	c.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
		TaskID:        "t1",
		TargetVersion: "v1.13.5",
		Stage:         "success",
		Message:       "已成功升级至 v1.13.5",
		UpdatedAt:     time.Now().UTC().Add(-4 * time.Minute),
	})
	st = c.Status()
	if st.UpdateStage != "" || st.UpdateTargetVersion != "" || st.UpdateUpdatedAt != "" {
		t.Fatalf("expected expired success hidden, got stage=%q target=%q at=%q", st.UpdateStage, st.UpdateTargetVersion, st.UpdateUpdatedAt)
	}

	// Failed state stays visible even after TTL until dismissed.
	c.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
		TaskID:        "t2",
		TargetVersion: "v1.13.5",
		Stage:         "failed",
		Message:       "rollback",
		UpdatedAt:     time.Now().UTC().Add(-2 * time.Hour),
	})
	if st = c.Status(); st.UpdateStage != "failed" {
		t.Fatalf("expected failed state retained past TTL, got %q", st.UpdateStage)
	}

	c.DismissUpdateStatus()
	if st = c.Status(); st.UpdateStage != "" || st.UpdateMessage != "" {
		t.Fatalf("expected dismissed state cleared, got stage=%q msg=%q", st.UpdateStage, st.UpdateMessage)
	}
}
