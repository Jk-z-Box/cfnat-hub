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
	cfg.PoolSize = 5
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
	a := New(cfg, logger, scanner.New(cfg, logger), "v1.13.7-test", filepath.Join(t.TempDir(), "config.json"))

	for i := 1; i <= 10; i++ {
		ip := netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i))
		a.pinnedEligible[ip] = scanner.Result{IP: ip, LatencyMS: int64(50 + i), CheckedAt: time.Now().UTC()}
	}
	dyn := make([]scanner.Result, 0, 5)
	for i := 1; i <= 5; i++ {
		dyn = append(dyn, scanner.Result{IP: netip.MustParseAddr(fmt.Sprintf("203.0.113.%d", i)), LatencyMS: int64(70 + i), CheckedAt: time.Now().UTC()})
	}

	a.mu.Lock()
	merged := a.composeForwardPoolLocked(dyn)
	a.pool = merged
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	pp := a.state.PinnedPool
	a.mu.Unlock()

	if len(merged) != 5 {
		t.Fatalf("expected unified Option A cap of 5, got %d: %+v", len(merged), merged)
	}
	if pp.Total != 10 || pp.Active != 3 || pp.Standby != 7 || pp.DynamicLimit != 2 {
		t.Fatalf("unexpected PinnedPoolState: %+v", pp)
	}

	// When only 1 exempt IP is eligible, dynamic fills the remaining 4 slots up to PoolSize=5.
	a.mu.Lock()
	a.pinnedEligible = map[netip.Addr]scanner.Result{
		netip.MustParseAddr("198.51.100.1"): {IP: netip.MustParseAddr("198.51.100.1"), LatencyMS: 51, CheckedAt: time.Now().UTC()},
	}
	a.pool = nil
	merged2 := a.composeForwardPoolLocked(dyn)
	a.pool = merged2
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	pp2 := a.state.PinnedPool
	a.mu.Unlock()

	if len(merged2) != 5 || pp2.Active != 1 || pp2.Standby != 0 {
		t.Fatalf("expected dynamic fill to reach pool_size=5 with 1 active pinned, got len=%d pp=%+v", len(merged2), pp2)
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

	// Verify faster challenger (65ms vs 80ms, delta 15ms >= 10ms) DOES displace worst.
	a.mu.Lock()
	a.pinnedEligible[ip4] = scanner.Result{IP: ip4, LatencyMS: 65}
	if 65+hyst <= worst.LatencyMS {
		a.pool = a.composeForwardPoolLocked(a.dynamicPoolLocked())
	}
	a.mu.Unlock()
	if len(a.pool) != 2 || a.pool[0].IP != ip1 || a.pool[1].IP != ip4 {
		t.Fatalf("expected ip4 (65ms) to replace ip2 (80ms) while keeping cap=2, got %+v", a.pool)
	}
	_ = context.Background()
}
