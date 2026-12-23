package app

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
)

func TestRecordPostPoolLowSpeedBufferAndWindow(t *testing.T) {
	cfg := config.Defaults()
	a := New(cfg, slog.Default(), nil, "v1.4.0", "")
	ip := netip.MustParseAddr("1.2.3.4")

	// Threshold 2: first strike removes from pool only (shouldBlacklist=false).
	bl, cnt := a.recordPostPoolLowSpeed(ip, true, false, 2, 24*time.Hour)
	if bl || cnt != 1 {
		t.Fatalf("strike 1: expected (false, 1), got (%v, %d)", bl, cnt)
	}
	// Passing resets strike counter.
	a.clearLowSpeedStrike(ip)
	bl, cnt = a.recordPostPoolLowSpeed(ip, true, false, 2, 24*time.Hour)
	if bl || cnt != 1 {
		t.Fatalf("after clear strike 1: expected (false, 1), got (%v, %d)", bl, cnt)
	}
	// Second strike within window triggers blacklist.
	bl, cnt = a.recordPostPoolLowSpeed(ip, true, false, 2, 24*time.Hour)
	if !bl || cnt != 2 {
		t.Fatalf("strike 2: expected (true, 2), got (%v, %d)", bl, cnt)
	}

	// Expiry past window resets count back to 1.
	a.recordPostPoolLowSpeed(ip, true, false, 2, 24*time.Hour)
	a.mu.Lock()
	st := a.lowSpeedStrikes[ip]
	st.FirstAt = time.Now().Add(-25 * time.Hour)
	a.lowSpeedStrikes[ip] = st
	a.mu.Unlock()
	bl, cnt = a.recordPostPoolLowSpeed(ip, true, false, 2, 24*time.Hour)
	if bl || cnt != 1 {
		t.Fatalf("after window expiry: expected (false, 1), got (%v, %d)", bl, cnt)
	}

	// window == 0 (never expire until restart) accumulates even with old FirstAt.
	a.mu.Lock()
	st = a.lowSpeedStrikes[ip]
	st.FirstAt = time.Now().Add(-200 * time.Hour)
	a.lowSpeedStrikes[ip] = st
	a.mu.Unlock()
	bl, cnt = a.recordPostPoolLowSpeed(ip, true, false, 2, 0)
	if !bl || cnt != 2 {
		t.Fatalf("window=0 should never expire: expected (true, 2), got (%v, %d)", bl, cnt)
	}

	// force_test IP bypasses buffer immediately.
	bl, cnt = a.recordPostPoolLowSpeed(ip, false, true, 3, 24*time.Hour)
	if !bl || cnt != 3 {
		t.Fatalf("force_test must blacklist immediately: expected (true, 3), got (%v, %d)", bl, cnt)
	}
}
