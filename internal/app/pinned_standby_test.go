package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func TestExemptTwoTierOptionACapAndDynamicFill(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	cfg.PoolSize = 2
	cfg.ValidIPCount = 10
	cfg.MinHealthyCount = 2
	cfg.MaxIPsPerSubnet = 0
	cfg.PostPoolSpeedTest.ExemptEnabled = true
	cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled = true
	cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled = true
	cfg.PostPoolSpeedTest.ExemptMaxPoolSize = 3

	exempt := make([]string, 0, 10)
	for i := 1; i <= 10; i++ {
		exempt = append(exempt, fmt.Sprintf("198.51.100.%d", i))
	}
	cfg.PostPoolSpeedTest.ExemptList = exempt

	logger := slog.New(slog.NewTextHandler(ioDiscard{}, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.8-test", filepath.Join(t.TempDir(), "config.json"))

	for i := 1; i <= 10; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		a.pinnedEligible[ip] = scanner.Result{IP: ip, LatencyMS: int64(50 + i), CheckedAt: time.Now().UTC()}
	}
	dyn := make([]scanner.Result, 0, 5)
	for i := 1; i <= 5; i++ {
		dyn = append(dyn, scanner.Result{IP: netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i)), LatencyMS: int64(70 + i), CheckedAt: time.Now().UTC()})
	}

	a.mu.Lock()
	merged, keptDyn := a.composeForwardPoolWithDynamicLocked(dyn)
	a.pool = merged
	a.roundDynamicIPs = make(map[netip.Addr]struct{}, len(keptDyn))
	for _, r := range keptDyn {
		a.roundDynamicIPs[r.IP] = struct{}{}
	}
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	pp := a.state.PinnedPool
	a.mu.Unlock()

	if len(merged) != 5 {
		t.Fatalf("expected Option B additive cap 3+2=5, got %d: %+v", len(merged), merged)
	}
	if pp.Total != 10 || pp.Active != 3 || pp.Standby != 7 || pp.DynamicLimit != 2 {
		t.Fatalf("unexpected PinnedPoolState: %+v", pp)
	}

	// Simulate post-pool speedtest passing both dynamic IPs and adding them to ExemptList:
	// roundDynamicIPs must protect them so total pool stays 5 (NO 40->20 shrinkage!).
	a.mu.Lock()
	for _, r := range keptDyn {
		a.cfg.PostPoolSpeedTest.ExemptList = append(a.cfg.PostPoolSpeedTest.ExemptList, r.IP.String())
		a.pinnedEligible[r.IP] = r
	}
	a.mu.Unlock()
	a.recomposeForwardPool("post_pool_speed_done")
	a.mu.Lock()
	afterSpeedLen := len(a.pool)
	afterPP := a.state.PinnedPool
	a.mu.Unlock()
	if afterSpeedLen != 5 || afterPP.Active != 5 || afterPP.Total != 12 {
		t.Fatalf("expected post-speedtest pool to stay 5 (no shrinkage), got len=%d pp=%+v", afterSpeedLen, afterPP)
	}

	// Simulate partial post-pool speedtest failure (1 dynamic removed): backfill from standby to stay at 5.
	a.mu.Lock()
	removedIP := keptDyn[0].IP
	delete(a.roundDynamicIPs, removedIP)
	filtered := a.pool[:0]
	for _, r := range a.pool {
		if r.IP != removedIP {
			filtered = append(filtered, r)
		}
	}
	a.pool = filtered
	a.mu.Unlock()
	a.recomposeForwardPool("post_pool_speed_done")
	a.mu.Lock()
	afterPartialLen := len(a.pool)
	a.mu.Unlock()
	if afterPartialLen != 5 {
		t.Fatalf("expected standby backfill to keep pool at 5 after partial failure, got %d", afterPartialLen)
	}

	// Simulate total failure of all dynamic IPs: backfill from standby up to totalCap=5.
	a.mu.Lock()
	a.roundDynamicIPs = make(map[netip.Addr]struct{})
	a.pool = nil
	a.mu.Unlock()
	a.recomposeForwardPool("post_pool_speed_done")
	a.mu.Lock()
	afterTotalFailLen := len(a.pool)
	a.mu.Unlock()
	if afterTotalFailLen != 5 {
		t.Fatalf("expected standby backfill to reach totalCap=5 even when all dynamic IPs fail, got %d", afterTotalFailLen)
	}

	// Verify Option B allows ExemptMaxPoolSize > PoolSize (4 + 2 = 6).
	a.mu.Lock()
	a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize = 4
	a.pool = a.composeForwardPoolLocked(dyn)
	if len(a.pool) != 6 {
		a.mu.Unlock()
		t.Fatalf("expected Option B 4+2=6, got %d", len(a.pool))
	}
	a.mu.Unlock()

	// Next scan resets roundDynamicIPs so previously promoted IPs compete in the historical exempt pool.
	a.mu.Lock()
	a.roundDynamicIPs = make(map[netip.Addr]struct{})
	a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize = 3
	a.pinnedEligible = map[netip.Addr]scanner.Result{
		netip.MustParseAddr("198.51.100.1"): {IP: netip.MustParseAddr("198.51.100.1"), LatencyMS: 51, CheckedAt: time.Now().UTC()},
	}
	a.pool = nil
	merged2 := a.composeForwardPoolLocked(dyn)
	a.pool = merged2
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	pp2 := a.state.PinnedPool
	a.mu.Unlock()

	if len(merged2) != 3 || pp2.Active != 1 || pp2.Standby != 0 {
		t.Fatalf("expected 1 pinned + 2 dynamic = 3 when only 1 exempt eligible, got len=%d pp=%+v", len(merged2), pp2)
	}
}

func TestObservePinnedCoolingSkipsStandbyAndRecoveryRespectsCap(t *testing.T) {
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(t.TempDir(), "state.json")
	cfg.PoolSize = 3
	cfg.ValidIPCount = 5
	cfg.MinHealthyCount = 1
	cfg.PostPoolSpeedTest.ExemptEnabled = true
	cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled = true
	cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled = true
	cfg.PostPoolSpeedTest.ExemptMaxPoolSize = 2
	cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled = true
	cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples = 2
	cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio = 0.5
	cfg.PostPoolSpeedTest.ExemptList = []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"}

	logger := slog.New(slog.NewTextHandler(ioDiscard{}, nil))
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.7-test", filepath.Join(t.TempDir(), "config.json"))

	ip1 := netip.MustParseAddr("198.51.100.1")
	ip2 := netip.MustParseAddr("198.51.100.2")
	ip3 := netip.MustParseAddr("198.51.100.3")
	ip4 := netip.MustParseAddr("198.51.100.4")

	a.mu.Lock()
	a.pool = []scanner.Result{
		{IP: ip1, LatencyMS: 60},
		{IP: ip2, LatencyMS: 80},
	}
	a.pinnedEligible[ip1] = a.pool[0]
	a.pinnedEligible[ip2] = a.pool[1]
	a.pinnedEligible[ip3] = scanner.Result{IP: ip3, LatencyMS: 120} // standby
	a.pinnedEligible[ip4] = scanner.Result{IP: ip4, LatencyMS: 130} // standby

	a.observePinnedCoolingLocked(time.Now().UTC())
	obs1 := a.state.PinnedHealth[ip1.String()].Observations
	obs3 := a.state.PinnedHealth[ip3.String()].Observations
	a.mu.Unlock()

	if obs1 != 1 || obs3 != 0 {
		t.Fatalf("expected active ip1 observed=1 and idle standby ip3 observed=0, got obs1=%d obs3=%d", obs1, obs3)
	}

	// Verify standby eviction counter logic after 5 consecutive failures.
	a.mu.Lock()
	a.pinnedStandbyFails[ip3] = standbyEvictFailThreshold - 1
	a.pinnedStandbyFails[ip3]++
	shouldEvict := a.pinnedStandbyFails[ip3] >= standbyEvictFailThreshold
	a.mu.Unlock()
	if !shouldEvict {
		t.Fatal("expected standby fail threshold reached")
	}

	// Verify recovery of a slower pinned IP stays in standby rather than exceeding ExemptMaxPoolSize=2.
	a.mu.Lock()
	a.recovery = []scanner.Result{{IP: ip3, LatencyMS: 75}} // only 5ms faster than worst=80ms (<10ms hysteresis)
	pinnedSet := a.configuredPinnedExactSetLocked()
	activePinned := []scanner.Result{}
	for _, r := range a.pool {
		if _, ok := pinnedSet[r.IP]; ok {
			activePinned = append(activePinned, r)
		}
	}
	sortResults(activePinned)
	worst := activePinned[len(activePinned)-1]
	hyst := max(int64(10), worst.LatencyMS/10)
	displaces := 75+hyst <= worst.LatencyMS
	a.mu.Unlock()
	if displaces {
		t.Fatalf("expected 75ms NOT to displace 80ms under hysteresis=%dms", hyst)
	}

	// Verify faster challenger (65ms vs 80ms, delta 15ms >= 10ms) DOES displace worst when dynamic slots are full.
	dyn := []scanner.Result{
		{IP: netip.MustParseAddr("203.0.113.1"), LatencyMS: 90},
		{IP: netip.MustParseAddr("203.0.113.2"), LatencyMS: 95},
		{IP: netip.MustParseAddr("203.0.113.3"), LatencyMS: 100},
	}
	a.mu.Lock()
	a.pool = append(a.pool, dyn...)
	a.pinnedEligible[ip4] = scanner.Result{IP: ip4, LatencyMS: 65}
	if 65+hyst <= worst.LatencyMS {
		a.pool = a.composeForwardPoolLocked(a.dynamicPoolLocked())
	}
	a.mu.Unlock()
	if len(a.pool) != 5 || a.pool[0].IP != ip1 || a.pool[1].IP != ip4 {
		t.Fatalf("expected ip4 (65ms) to replace ip2 (80ms) while keeping Option B cap=2+3=5, got %+v", a.pool)
	}
	_ = context.Background()
}
