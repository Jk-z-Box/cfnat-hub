package app

import (
	"context"
	"strings"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func (a *App) ensureNodeIdentity() {
	a.mu.Lock()
	changed := false
	if strings.TrimSpace(a.cfg.NodeHub.NodeID) == "" {
		a.cfg.NodeHub.NodeID = config.RandomNodeID()
		changed = true
	}
	if strings.TrimSpace(a.cfg.NodeHub.DeviceName) == "" {
		a.cfg.NodeHub.DeviceName = config.RandomDeviceName()
		changed = true
	}
	cfg := a.cfg
	a.mu.Unlock()
	if changed && a.configPath != "" {
		_ = config.Save(a.configPath, cfg)
	}
}

func (a *App) saveHubToken(token string) error {
	a.mu.Lock()
	cfg := a.cfg
	cfg.NodeHub.NodeToken = strings.TrimSpace(token)
	a.cfg = cfg
	a.mu.Unlock()
	if a.configPath == "" {
		return nil
	}
	return config.Save(a.configPath, cfg)
}

func (a *App) applyHubSyncLists(ctx context.Context, syncPayload hubproto.RegionListsSyncPayload) error {
	a.mu.Lock()
	cfg := a.cfg
	if !cfg.NodeHub.Region.IsSet() || (!cfg.NodeHub.SyncLists && !cfg.NodeHub.SyncBlacklist && !cfg.NodeHub.SyncExempt) {
		a.mu.Unlock()
		return nil
	}
	oldState := a.hubClient.GetSyncState()
	oldRemoteBL := toStrSet(oldState.RemoteBlacklist)
	oldRemoteFT := toStrSet(oldState.RemoteForceTest)
	oldRemoteEX := toStrSet(oldState.RemoteExempt)
	deletedSet := toStrSet(syncPayload.Deleted)

	regionSwitched := oldState.LastRegionKey != "" && oldState.LastRegionKey != syncPayload.RegionKey

	var localOnlyBL, localOnlyFT, localOnlyEX []string
	if regionSwitched {
		// When moving from Region A -> Region B, drop Region A's lists instead of polluting Region B.
		localOnlyBL, localOnlyFT, localOnlyEX = nil, nil, nil
	} else {
		if syncPayload.BlacklistResetAt == 0 || syncPayload.BlacklistResetAt <= oldState.BlacklistResetAt {
			localOnlyBL = subtractSet(subtractSet(cfg.IPBlacklist, oldRemoteBL), deletedSet)
		}
		if syncPayload.ForceTestResetAt == 0 || syncPayload.ForceTestResetAt <= oldState.ForceTestResetAt {
			localOnlyFT = subtractSet(subtractSet(cfg.PostPoolSpeedTest.ForceTestList, oldRemoteFT), deletedSet)
		}
		if syncPayload.ExemptResetAt == 0 || syncPayload.ExemptResetAt <= oldState.ExemptResetAt {
			localOnlyEX = subtractSet(subtractSet(cfg.PostPoolSpeedTest.ExemptList, oldRemoteEX), deletedSet)
		}
	}

	mergedBL := append(append([]string(nil), localOnlyBL...), syncPayload.Blacklist...)
	mergedFT := append(append([]string(nil), localOnlyFT...), syncPayload.ForceTest...)
	mergedEX := append(append([]string(nil), localOnlyEX...), syncPayload.Exempt...)

	// Enforce exact CIDR & IP mutual exclusivity across all 3 lists matching server policy.
	newBL, newFT, newEX := hubproto.NormalizeExclusiveThreeLists(mergedBL, mergedFT, mergedEX, syncPayload.ConflictPolicy)

	blChanged := !strSlicesEqual(cfg.IPBlacklist, newBL)
	ftChanged := !strSlicesEqual(cfg.PostPoolSpeedTest.ForceTestList, newFT)
	exChanged := !strSlicesEqual(cfg.PostPoolSpeedTest.ExemptList, newEX)

	cfg.IPBlacklist = newBL
	cfg.PostPoolSpeedTest.ForceTestList = newFT
	cfg.PostPoolSpeedTest.ExemptList = newEX
	a.cfg = cfg
	a.scanner = scanner.New(cfg, a.logger)
	a.mu.Unlock()

	if a.hubClient != nil {
		a.hubClient.RecordAppliedSync(syncPayload)
	}
	if (blChanged || ftChanged || exChanged) && a.configPath != "" {
		if err := config.Save(a.configPath, cfg); err != nil {
			a.logger.Warn("写入同步三表名单到配置失败", "error", err)
		}
	}
	if blChanged {
		a.applyBlacklistNow()
	}
	if exChanged || ftChanged {
		a.refreshPinnedPool(ctx, "hub_sync")
	}
	a.broadcastState()
	a.logger.Info("已同步管理端地区三表名单",
		"region", syncPayload.RegionKey,
		"version", syncPayload.Version,
		"blacklist", len(newBL),
		"force_test", len(newFT),
		"exempt", len(newEX),
	)
	return nil
}

func toStrSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func subtractSet(items []string, remove map[string]bool) []string {
	var out []string
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" || remove[s] {
			continue
		}
		out = append(out, s)
	}
	return out
}

func dedupTrimList(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func strSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func diffStringSlices(oldList, newList []string) (added, removed []string) {
	oldSet := toStrSet(oldList)
	newSet := toStrSet(newList)
	for s := range newSet {
		if !oldSet[s] {
			added = append(added, s)
		}
	}
	for s := range oldSet {
		if !newSet[s] {
			removed = append(removed, s)
		}
	}
	return added, removed
}
