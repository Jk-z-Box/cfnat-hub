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
	if !cfg.NodeHub.Region.IsSet() {
		a.mu.Unlock()
		return nil
	}
	oldState := a.hubClient.GetSyncState()
	oldRemoteBL := toStrSet(oldState.RemoteBlacklist)
	oldRemoteEX := toStrSet(oldState.RemoteExempt)
	if oldState.LastRegionKey != "" && oldState.LastRegionKey != syncPayload.RegionKey {
		// Switched region: drop old region's remote baseline entries.
		// localOnly stays entries not in oldRemoteBL/oldRemoteEX.
	}

	localOnlyBL := subtractSet(cfg.IPBlacklist, oldRemoteBL)
	localOnlyEX := subtractSet(cfg.PostPoolSpeedTest.ExemptList, oldRemoteEX)

	var newBL, newEX []string
	if cfg.NodeHub.SyncBlacklist {
		newBL = dedupTrimList(append(append([]string(nil), localOnlyBL...), syncPayload.Blacklist...))
	} else {
		newBL = dedupTrimList(cfg.IPBlacklist)
	}
	if cfg.NodeHub.SyncExempt {
		newEX = dedupTrimList(append(append([]string(nil), localOnlyEX...), syncPayload.Exempt...))
	} else {
		newEX = dedupTrimList(cfg.PostPoolSpeedTest.ExemptList)
	}

	// Apply server's conflict policy cleanly across blacklist & exempt.
	remoteBLSet := toStrSet(syncPayload.Blacklist)
	remoteEXSet := toStrSet(syncPayload.Exempt)
	policy := hubproto.NormalizeConflictPolicy(syncPayload.ConflictPolicy)
	switch policy {
	case hubproto.PolicyExemptFirst:
		exSet := toStrSet(newEX)
		filtered := newBL[:0]
		for _, ip := range newBL {
			if exSet[ip] && !remoteBLSet[ip] {
				continue
			}
			if exSet[ip] && remoteEXSet[ip] {
				continue
			}
			filtered = append(filtered, ip)
		}
		newBL = filtered
	default:
		// blacklist_first and latest_wins: authoritative server remote lists override opposite local entries.
		blSet := toStrSet(newBL)
		filtered := newEX[:0]
		for _, ip := range newEX {
			if blSet[ip] {
				continue
			}
			filtered = append(filtered, ip)
		}
		newEX = filtered
	}

	blChanged := !strSlicesEqual(cfg.IPBlacklist, newBL)
	exChanged := !strSlicesEqual(cfg.PostPoolSpeedTest.ExemptList, newEX)
	cfg.IPBlacklist = newBL
	cfg.PostPoolSpeedTest.ExemptList = newEX
	a.cfg = cfg
	a.scanner = scanner.New(cfg, a.logger)
	a.mu.Unlock()

	if a.hubClient != nil {
		a.hubClient.RecordAppliedSync(syncPayload.RegionKey, syncPayload.Version, syncPayload.Blacklist, syncPayload.Exempt)
	}
	if (blChanged || exChanged) && a.configPath != "" {
		if err := config.Save(a.configPath, cfg); err != nil {
			a.logger.Warn("写入同步名单到配置失败", "error", err)
		}
	}
	if blChanged {
		a.applyBlacklistNow()
	}
	if exChanged {
		a.refreshPinnedPool(ctx, "hub_sync")
	}
	a.broadcastState()
	a.logger.Info("已同步管理端地区名单", "region", syncPayload.RegionKey, "version", syncPayload.Version, "blacklist", len(newBL), "exempt", len(newEX))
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
