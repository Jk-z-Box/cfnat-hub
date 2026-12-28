package app

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func TestGlobalSpeedSlotSerialization(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	root := New(cfg, nil, scanner.New(cfg, nil), "v1.12.0-test", "")
	aws := root.channel(hubproto.ProviderCloudFront)
	gcore := root.channel(hubproto.ProviderGcore)

	var inFlight atomic.Int32
	var maxInFlight atomic.Int32

	run := func(a *App) {
		rel, err := a.acquireSpeedSlot(context.Background())
		if err != nil {
			t.Errorf("acquire failed: %v", err)
			return
		}
		cur := inFlight.Add(1)
		for {
			prev := maxInFlight.Load()
			if cur <= prev || maxInFlight.CompareAndSwap(prev, cur) {
				break
			}
		}
		time.Sleep(40 * time.Millisecond)
		inFlight.Add(-1)
		rel()
	}

	done := make(chan struct{}, 3)
	for _, a := range []*App{root, aws, gcore} {
		go func(target *App) {
			run(target)
			done <- struct{}{}
		}(a)
	}
	for i := 0; i < 3; i++ {
		<-done
	}
	if maxInFlight.Load() != 1 {
		t.Fatalf("expected global speed slot to serialize channels (max=1), got %d", maxInFlight.Load())
	}
}

func TestSecondaryChannelAddExemptPreservesChannelView(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.DNS.RecordName = "cf.example.com"
	cfg.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	cfg.Channels[hubproto.ProviderCloudFront].DNS.RecordName = "aws.example.com"
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	root := New(cfg, nil, scanner.New(cfg, nil), "v1.12.0-test", cfgPath)
	aws := root.channel(hubproto.ProviderCloudFront)
	origState := aws.cfg.StateFile
	origListen := aws.cfg.Listen
	origCheck := aws.cfg.CheckURL

	ip := scanner.Result{IP: mustAddr("3.173.241.214"), LatencyMS: 65}
	aws.pool = []scanner.Result{ip}
	if !aws.addPostPoolSpeedExemptIPs([]netip.Addr{ip.IP}) {
		t.Fatal("expected exempt IP to be added on cloudfront channel")
	}
	if aws.cfg.StateFile != origState {
		t.Fatalf("cloudfront StateFile overwritten: got %q want %q", aws.cfg.StateFile, origState)
	}
	if aws.cfg.Listen != origListen {
		t.Fatalf("cloudfront Listen overwritten: got %q want %q", aws.cfg.Listen, origListen)
	}
	if aws.cfg.CheckURL != origCheck {
		t.Fatalf("cloudfront CheckURL overwritten: got %q want %q", aws.cfg.CheckURL, origCheck)
	}
	if aws.cfg.DNS.RecordName != "aws.example.com" {
		t.Fatalf("cloudfront DNS.RecordName overwritten: got %q", aws.cfg.DNS.RecordName)
	}
	if aws.cfg.Provider != hubproto.ProviderCloudFront {
		t.Fatalf("cloudfront Provider overwritten: got %q", aws.cfg.Provider)
	}
}

func TestRootLoadAndPersistPreservesSecondaryChannelEnabled(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	cfg.SetChannelEnabled(hubproto.ProviderGcore, true)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	root := New(cfg, nil, scanner.New(cfg, nil), "v1.12.0-test", cfgPath)
	root.initSecondaryChannels()

	if err := root.setConfigKey("ip_blacklist", "1.2.3.4"); err != nil {
		t.Fatalf("setConfigKey failed: %v", err)
	}
	reloaded, err := root.loadChannelConfig()
	if err != nil {
		t.Fatalf("loadChannelConfig failed: %v", err)
	}
	root.cfg = reloaded
	if root.cfg.Channels == nil {
		t.Fatal("root.cfg.Channels was wiped by loadChannelConfig()")
	}

	if err := root.persistChannelConfigToDisk(hubproto.ProviderCloudflare, root.cfg); err != nil {
		t.Fatalf("persist cloudflare failed: %v", err)
	}
	cfView := root.channel(hubproto.ProviderCloudFront).cfg
	cfView.PostPoolSpeedTest.ExemptList = append(cfView.PostPoolSpeedTest.ExemptList, "3.173.241.214")
	if err := root.persistChannelConfigToDisk(hubproto.ProviderCloudFront, cfView); err != nil {
		t.Fatalf("persist cloudfront failed: %v", err)
	}

	disk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}
	if !disk.ChannelEnabled(hubproto.ProviderCloudFront) {
		t.Fatal("cloudfront.enabled was flipped to false")
	}
	if !disk.ChannelEnabled(hubproto.ProviderGcore) {
		t.Fatal("gcore.enabled was flipped to false")
	}
	if !containsString(disk.IPBlacklist, "1.2.3.4") {
		t.Fatalf("expected root IPBlacklist to contain 1.2.3.4, got %v", disk.IPBlacklist)
	}
	if root.cfg.Channels == nil {
		t.Fatal("root.cfg.Channels became nil after persist")
	}
}

func TestRegenerateNodeIDClearsTokenAndPreservesChannels(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.NodeHub.NodeID = "oldnodeid1234567"
	cfg.NodeHub.NodeToken = "secret-token"
	cfg.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	cfg.SetChannelEnabled(hubproto.ProviderGcore, true)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	root := New(cfg, nil, scanner.New(cfg, nil), "v1.13.0-test", cfgPath)
	root.initSecondaryChannels()

	newID, hadToken, err := root.regenerateNodeID()
	if err != nil {
		t.Fatalf("regenerateNodeID failed: %v", err)
	}
	if !hadToken {
		t.Fatal("expected hadToken=true")
	}
	if newID == "" || newID == "oldnodeid1234567" {
		t.Fatalf("expected new node ID, got %q", newID)
	}

	disk, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if disk.NodeHub.NodeID != newID {
		t.Fatalf("disk NodeID = %q, want %q", disk.NodeHub.NodeID, newID)
	}
	if disk.NodeHub.NodeToken != "" {
		t.Fatalf("expected disk NodeToken cleared, got %q", disk.NodeHub.NodeToken)
	}
	if !disk.ChannelEnabled(hubproto.ProviderCloudFront) || !disk.ChannelEnabled(hubproto.ProviderGcore) {
		t.Fatal("secondary channels were disabled by regenerateNodeID")
	}
}

func TestAllSelectedProfilesUnion(t *testing.T) {
	cfg := config.Defaults()
	cfg.EnsureChannels()
	cfg.NodeHub.SelectedProfiles = []string{"SG", "HK"}
	cfg.Channels[hubproto.ProviderCloudFront].SelectedProfiles = []string{"AWS_NRT", "SG"}
	cfg.Channels[hubproto.ProviderGcore].SelectedProfiles = []string{"GCORE_SG"}

	got := hubclient.AllSelectedProfiles(cfg)
	want := map[string]bool{"SG": true, "HK": true, "AWS_NRT": true, "GCORE_SG": true}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %d unique items", got, len(want))
	}
	for _, item := range got {
		if !want[item] {
			t.Fatalf("unexpected item %q in %v", item, got)
		}
	}
}

func TestApplyChannelConfigPatchLocalAllowsSyncedLists(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.NodeHub.SyncLists = true
	cfg.NodeHub.Region.Province = "广东省"
	cfg.SetChannelEnabled(hubproto.ProviderCloudFront, true)
	if err := config.Save(cfgPath, cfg); err != nil {
		t.Fatal(err)
	}

	root := New(cfg, nil, scanner.New(cfg, nil), "v1.13.0-test", cfgPath)
	root.initSecondaryChannels()
	aws := root.channel(hubproto.ProviderCloudFront)

	bl := []string{"3.173.1.1"}
	// Remote RPC path (allowSyncedLists=false) keeps synced-list protection.
	if err := aws.applyChannelConfigPatch(context.Background(), RemoteConfigPatch{IPBlacklist: &bl}, false); err != nil {
		t.Fatal(err)
	}
	if len(aws.cfg.IPBlacklist) != 0 {
		t.Fatalf("expected remote RPC patch to ignore synced list edit, got %v", aws.cfg.IPBlacklist)
	}
	// Local Web UI path (allowSyncedLists=true) persists the manual list edit.
	if err := aws.applyChannelConfigPatch(context.Background(), RemoteConfigPatch{IPBlacklist: &bl}, true); err != nil {
		t.Fatal(err)
	}
	if len(aws.cfg.IPBlacklist) != 1 || aws.cfg.IPBlacklist[0] != "3.173.1.1" {
		t.Fatalf("expected local Web UI patch to persist list edit, got %v", aws.cfg.IPBlacklist)
	}
}

func mustAddr(s string) netip.Addr {
	a, err := netip.ParseAddr(s)
	if err != nil {
		panic(err)
	}
	return a
}
