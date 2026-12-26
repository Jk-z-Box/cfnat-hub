package proxy

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

type trackingConn struct {
	net.Conn
	closed atomic.Bool
}

func (c *trackingConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func newPipeConnPair() (*trackingConn, net.Conn) {
	a, b := net.Pipe()
	return &trackingConn{Conn: a}, b
}

func TestDialTargetPrimaryWinsWithoutHedge(t *testing.T) {
	s := New("127.0.0.1:0", 443, time.Second, testLogger())
	s.UpdateOptions(Options{Timeout: time.Second, HedgeEnabled: true, HedgeDelayMS: 120, HedgeWidth: 3})
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	var dials atomic.Int32
	s.dialFunc = func(_ context.Context, target string, _ time.Duration) (net.Conn, error) {
		dials.Add(1)
		c, peer := newPipeConnPair()
		_ = peer.Close()
		return c, nil
	}

	conn, gotIP, err := s.dialTarget(context.Background(), []scanner.Result{
		{IP: ip1, LatencyMS: 40},
		{IP: ip2, LatencyMS: 50},
	}, s.loadOptions())
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	_ = conn.Close()
	if gotIP != ip1 {
		t.Fatalf("expected primary %s, got %s", ip1, gotIP)
	}
	st := s.Stats()
	if st.TotalDials != 1 || st.HedgeStarted != 0 || st.HedgeWins != 0 || dials.Load() != 1 {
		t.Fatalf("unexpected stats=%+v dials=%d", st, dials.Load())
	}
}

func TestDialTargetHedgeWinsAndClosesLateLoser(t *testing.T) {
	s := New("127.0.0.1:0", 443, 2*time.Second, testLogger())
	s.UpdateOptions(Options{Timeout: 2 * time.Second, HedgeEnabled: true, HedgeDelayMS: 60, HedgeWidth: 3})
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")

	var eventsMu sync.Mutex
	var events []DialEvent
	s.SetDialObserver(func(ev DialEvent) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	})

	releasePrimary := make(chan struct{})
	var lateConn *trackingConn
	var latePeer net.Conn
	var lateMu sync.Mutex
	primaryDone := make(chan struct{})

	s.dialFunc = func(ctx context.Context, target string, _ time.Duration) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(target)
		if host == ip1.String() {
			<-releasePrimary
			c, peer := newPipeConnPair()
			lateMu.Lock()
			lateConn = c
			latePeer = peer
			lateMu.Unlock()
			defer close(primaryDone)
			return c, nil
		}
		c, peer := newPipeConnPair()
		_ = peer.Close()
		return c, nil
	}

	started := time.Now()
	conn, gotIP, err := s.dialTarget(context.Background(), []scanner.Result{
		{IP: ip1, LatencyMS: 30},
		{IP: ip2, LatencyMS: 35},
	}, s.loadOptions())
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	_ = conn.Close()
	if gotIP != ip2 {
		t.Fatalf("expected backup %s to win, got %s", ip2, gotIP)
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("hedge took too long: %s", elapsed)
	}
	close(releasePrimary)
	<-primaryDone
	time.Sleep(20 * time.Millisecond)

	lateMu.Lock()
	lc := lateConn
	lp := latePeer
	lateMu.Unlock()
	if lp != nil {
		_ = lp.Close()
	}
	if lc == nil || !lc.closed.Load() {
		t.Fatalf("expected late loser conn on primary to be closed immediately")
	}

	st := s.Stats()
	if st.HedgeStarted != 1 || st.HedgeWins != 1 {
		t.Fatalf("expected HedgeStarted=1 HedgeWins=1, got %+v", st)
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 1 || events[0].IP != ip1 || events[0].Kind != "hedge_lost" {
		t.Fatalf("expected single hedge_lost event for %s, got %+v", ip1, events)
	}
}

func TestDialTargetImmediateFailAdvance(t *testing.T) {
	s := New("127.0.0.1:0", 443, time.Second, testLogger())
	s.UpdateOptions(Options{Timeout: time.Second, HedgeEnabled: true, HedgeDelayMS: 500, HedgeWidth: 3})
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")

	var eventsMu sync.Mutex
	var events []DialEvent
	s.SetDialObserver(func(ev DialEvent) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	})

	s.dialFunc = func(_ context.Context, target string, _ time.Duration) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(target)
		if host == ip1.String() {
			return nil, errors.New("connection refused")
		}
		c, peer := newPipeConnPair()
		_ = peer.Close()
		return c, nil
	}

	started := time.Now()
	conn, gotIP, err := s.dialTarget(context.Background(), []scanner.Result{
		{IP: ip1, LatencyMS: 30},
		{IP: ip2, LatencyMS: 35},
	}, s.loadOptions())
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	_ = conn.Close()
	if gotIP != ip2 {
		t.Fatalf("expected %s, got %s", ip2, gotIP)
	}
	if elapsed >= 250*time.Millisecond {
		t.Fatalf("expected immediate fail-advance below 500ms hedgeDelay, took %s", elapsed)
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(events) != 1 || events[0].IP != ip1 || events[0].Kind != "dial_failed" {
		t.Fatalf("expected dial_failed for %s without duplicate hedge_lost, got %+v", ip1, events)
	}
}

func TestShortCircuitBreakerSkipsAfterTwoFailures(t *testing.T) {
	s := New("127.0.0.1:0", 443, time.Second, testLogger())
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	pool := []scanner.Result{{IP: ip1}, {IP: ip2}}

	s.recordDialFailure(ip1, 10*time.Millisecond)
	part1 := s.partitionByBreaker(pool)
	if part1[0].IP != ip1 {
		t.Fatalf("expected ip1 still first after 1 failure, got %s", part1[0].IP)
	}
	s.recordDialFailure(ip1, 10*time.Millisecond)
	part2 := s.partitionByBreaker(pool)
	if part2[0].IP != ip2 || part2[1].IP != ip1 {
		t.Fatalf("expected ip1 moved to tail after 2 failures, got %+v", part2)
	}
	s.recordDialSuccess(ip1)
	part3 := s.partitionByBreaker(pool)
	if part3[0].IP != ip1 {
		t.Fatalf("expected ip1 restored after success, got %s", part3[0].IP)
	}
}

func TestDialTargetHedgeDisabledSerial(t *testing.T) {
	s := New("127.0.0.1:0", 443, time.Second, testLogger())
	s.UpdateOptions(Options{Timeout: time.Second, HedgeEnabled: false, HedgeDelayMS: 50, HedgeWidth: 3})
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	var dials atomic.Int32
	s.dialFunc = func(_ context.Context, target string, _ time.Duration) (net.Conn, error) {
		dials.Add(1)
		host, _, _ := net.SplitHostPort(target)
		if host == ip1.String() {
			time.Sleep(120 * time.Millisecond)
		}
		c, peer := newPipeConnPair()
		_ = peer.Close()
		return c, nil
	}

	conn, gotIP, err := s.dialTarget(context.Background(), []scanner.Result{
		{IP: ip1, LatencyMS: 30},
		{IP: ip2, LatencyMS: 35},
	}, s.loadOptions())
	if err != nil {
		t.Fatalf("unexpected err: %v", err)
	}
	_ = conn.Close()
	if gotIP != ip1 || dials.Load() != 1 || s.Stats().HedgeStarted != 0 {
		t.Fatalf("expected serial dial to ip1 with no hedge, got ip=%s dials=%d stats=%+v", gotIP, dials.Load(), s.Stats())
	}
}

func TestAdaptiveHedgeDelay(t *testing.T) {
	if d := adaptiveHedgeDelay([]scanner.Result{{LatencyMS: 30}}, Options{HedgeDelayMS: 0}); d != 120*time.Millisecond {
		t.Fatalf("expected floor 120ms, got %s", d)
	}
	if d := adaptiveHedgeDelay([]scanner.Result{{LatencyMS: 100}}, Options{HedgeDelayMS: 0}); d != 220*time.Millisecond {
		t.Fatalf("expected 220ms, got %s", d)
	}
	if d := adaptiveHedgeDelay([]scanner.Result{{LatencyMS: 300}}, Options{HedgeDelayMS: 0}); d != 350*time.Millisecond {
		t.Fatalf("expected cap 350ms, got %s", d)
	}
	if d := adaptiveHedgeDelay(nil, Options{HedgeDelayMS: 0}); d != 180*time.Millisecond {
		t.Fatalf("expected fallback 180ms, got %s", d)
	}
	if d := adaptiveHedgeDelay([]scanner.Result{{LatencyMS: 30}}, Options{HedgeDelayMS: 275}); d != 275*time.Millisecond {
		t.Fatalf("expected explicit 275ms, got %s", d)
	}
}

func TestDialTargetConcurrentStressRace(t *testing.T) {
	s := New("127.0.0.1:0", 443, time.Second, testLogger())
	s.UpdateOptions(Options{Timeout: time.Second, HedgeEnabled: true, HedgeDelayMS: 50, HedgeWidth: 3})
	ip1 := netip.MustParseAddr("192.0.2.1")
	ip2 := netip.MustParseAddr("192.0.2.2")
	ip3 := netip.MustParseAddr("192.0.2.3")
	var seq atomic.Int64
	s.SetDialObserver(func(DialEvent) {})
	s.dialFunc = func(ctx context.Context, target string, _ time.Duration) (net.Conn, error) {
		n := seq.Add(1)
		host, _, _ := net.SplitHostPort(target)
		if host == ip1.String() && n%3 == 0 {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		if host == ip1.String() && n%5 == 0 {
			return nil, errors.New("boom")
		}
		c, peer := newPipeConnPair()
		_ = peer.Close()
		return c, nil
	}

	pool := []scanner.Result{
		{IP: ip1, LatencyMS: 30},
		{IP: ip2, LatencyMS: 40},
		{IP: ip3, LatencyMS: 50},
	}
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cands := s.partitionByBreaker(pool)
			conn, _, err := s.dialTarget(context.Background(), cands, s.loadOptions())
			if err != nil {
				t.Errorf("concurrent dial failed: %v", err)
				return
			}
			_ = conn.Close()
		}()
	}
	wg.Wait()
	if got := s.Stats().TotalDials; got != 40 {
		t.Fatalf("expected 40 total dials, got %d", got)
	}
}
