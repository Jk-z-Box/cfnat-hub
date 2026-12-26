package scanner

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
)

func TestGenerateCandidatesInsidePrefix(t *testing.T) {
	prefix := netip.MustParsePrefix("192.0.2.0/24")
	items, err := generateCandidates([]netip.Prefix{prefix}, true, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 100 {
		t.Fatalf("got %d candidates", len(items))
	}
	seen := map[netip.Addr]bool{}
	for _, ip := range items {
		if !prefix.Contains(ip) {
			t.Fatalf("%s outside prefix", ip)
		}
		if seen[ip] {
			t.Fatalf("duplicate %s", ip)
		}
		seen[ip] = true
	}
}

func TestFilterBlacklistRemovesIPsAndCIDRs(t *testing.T) {
	candidates := []netip.Addr{
		netip.MustParseAddr("192.0.2.1"),
		netip.MustParseAddr("192.0.2.2"),
		netip.MustParseAddr("198.51.100.1"),
	}
	filtered := filterBlacklist(candidates, []string{"192.0.2.1", "198.51.100.0/24"})
	if len(filtered) != 1 || filtered[0] != netip.MustParseAddr("192.0.2.2") {
		t.Fatalf("filtered = %v", filtered)
	}
}

func TestTraceValue(t *testing.T) {
	if got := traceValue("ip=1.2.3.4\ncolo=HKG\n", "colo"); got != "HKG" {
		t.Fatalf("got %q", got)
	}
}

func TestReadPrefixesAcceptsBareIPCIDRAndComments(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/ips.txt"
	content := "104.16.0.1\n104.17.0.0/24 # useful\ninvalid\n2001:db8::1\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Defaults()
	cfg.IPSources = []string{path}
	cfg.SourceCacheDir = dir + "/cache"
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	prefixes, err := s.readPrefixes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := map[netip.Prefix]bool{
		netip.MustParsePrefix("104.16.0.1/32"): true,
		netip.MustParsePrefix("104.17.0.0/24"): true,
	}
	if len(prefixes) != len(want) {
		t.Fatalf("got %v", prefixes)
	}
	for _, prefix := range prefixes {
		if !want[prefix] {
			t.Fatalf("unexpected %s", prefix)
		}
	}
}

func TestProbeRejectsIPAboveLatencyLimit(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})}
	defer server.Close()
	go server.Serve(listener)

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.CheckURL = "http://example.com/"
	cfg.MaxLatency = config.Duration(time.Nanosecond)
	cfg.DialTimeout = config.Duration(time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, err = s.Probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err == nil || !strings.Contains(err.Error(), "超过限制") {
		t.Fatalf("expected latency rejection, got %v", err)
	}
}

func TestProbeTCPMode(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.ProbeMode = "tcp"
	cfg.AvailabilityCheckEnabled = false
	cfg.TargetPort = port
	cfg.MaxLatency = config.Duration(time.Second)
	cfg.DialTimeout = config.Duration(time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	got, err := s.Probe(context.Background(), netip.MustParseAddr("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if got.IP.String() != "127.0.0.1" {
		t.Fatalf("ip = %s", got.IP)
	}
}

func TestTCPProbeAvailabilityCheckIsIndependent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	var status atomic.Int64
	status.Store(http.StatusServiceUnavailable)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if status.Load() == http.StatusOK {
			time.Sleep(120 * time.Millisecond)
		}
		w.WriteHeader(int(status.Load()))
	})}
	defer server.Close()
	go server.Serve(listener)

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.CheckURL = "http://example.com/availability"
	cfg.MaxLatency = config.Duration(50 * time.Millisecond)
	cfg.DialTimeout = config.Duration(time.Second)
	ip := netip.MustParseAddr("127.0.0.1")

	cfg.AvailabilityCheckEnabled = false
	if _, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).ProbeWithMode(context.Background(), ip, "tcp"); err != nil {
		t.Fatalf("disabled availability check rejected TCP probe: %v", err)
	}

	cfg.AvailabilityCheckEnabled = true
	_, err = New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).ProbeWithMode(context.Background(), ip, "tcp")
	var pe *ProbeError
	if !errors.As(err, &pe) || pe.Kind != "availability_status" {
		t.Fatalf("expected availability_status, got %v", err)
	}

	status.Store(http.StatusOK)
	if _, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil))).ProbeWithMode(context.Background(), ip, "tcp"); err != nil {
		t.Fatalf("availability response time should not replace TCP latency limit: %v", err)
	}
}

func TestProbeHTTPSegmentedTTFBAndMultiplier(t *testing.T) {
	// 1. Slow handshake (120ms TLS delay) with fast HTTP TTFB (<20ms) passes 80ms maxLatency.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var httpDelay atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if httpDelay.Load() == 0 {
					// Simulate slow handshake/accept before HTTP request is sent.
					time.Sleep(120 * time.Millisecond)
				}
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				if d := httpDelay.Load(); d > 0 {
					time.Sleep(time.Duration(d) * time.Millisecond)
				}
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(conn)
		}
	}()

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.CheckURL = "http://example.com/"
	cfg.MaxLatency = config.Duration(80 * time.Millisecond)
	cfg.DialTimeout = config.Duration(2 * time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	ip := netip.MustParseAddr("127.0.0.1")

	// When HTTP server takes 120ms to respond, 80ms maxLatency fails, while 1.5x (120ms+buffer) passes.
	httpDelay.Store(120)
	if _, err := s.ProbeWithModeAndMaxLatency(context.Background(), ip, "http", 80*time.Millisecond); err == nil {
		t.Fatal("expected 120ms TTFB to fail 80ms maxLatency")
	}
	res, err := s.ProbeWithModeAndMaxLatency(context.Background(), ip, "http", 220*time.Millisecond)
	if err != nil {
		t.Fatalf("expected 120ms TTFB to pass 220ms health maxLatency, got %v", err)
	}
	if res.LatencyMS < 100 {
		t.Fatalf("expected TTFB latency >= 100ms, got %dms", res.LatencyMS)
	}
}

func TestParsePingLatency(t *testing.T) {
	got, ok := parsePingLatency("64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=12.345 ms")
	if !ok {
		t.Fatal("expected ping latency")
	}
	if got != 12345*time.Microsecond {
		t.Fatalf("latency = %s", got)
	}
}

func TestDownloadSpeed(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	payload := make([]byte, 512*1024)
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	})}
	defer server.Close()
	go server.Serve(listener)

	cfg := config.Defaults()
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.URL = "http://" + listener.Addr().String() + "/download"
	cfg.SpeedTest.MinMBps = 0.01
	cfg.SpeedTest.Timeout = config.Duration(2 * time.Second)
	cfg.SpeedTest.MaxCandidates = 1
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speed, err := s.DownloadSpeed(context.Background(), netip.MustParseAddr("127.0.0.1"), cfg.SpeedTest.Timeout.Value())
	if err != nil {
		t.Fatal(err)
	}
	if speed <= 0 {
		t.Fatalf("speed = %f", speed)
	}
}

func TestProbeHealthHTTPKeepAliveReuseAndMaxUses(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var conns atomic.Int64
	server := &http.Server{
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				conns.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "fl=test\ncolo=HKG\n")
		}),
	}
	defer server.Close()
	go server.Serve(listener)

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.AvailabilityCheckEnabled = true
	cfg.ExpectedStatus = http.StatusOK
	cfg.CheckURL = "http://example.com/cdn-cgi/trace"
	cfg.MaxLatency = config.Duration(500 * time.Millisecond)
	cfg.DialTimeout = config.Duration(2 * time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer s.CloseHealthPool()

	ip := netip.MustParseAddr("127.0.0.1")
	for i := 1; i <= healthKeepAliveMaxUses; i++ {
		res, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond)
		if err != nil {
			t.Fatalf("probe %d failed: %v", i, err)
		}
		if i == 1 {
			if res.Reused {
				t.Fatalf("probe 1 should be a fresh connection (Reused=false)")
			}
		} else {
			if !res.Reused || res.HandshakeMS != 0 {
				t.Fatalf("probe %d should be reused with HandshakeMS=0, got reused=%v hs=%d", i, res.Reused, res.HandshakeMS)
			}
		}
	}
	if got := conns.Load(); got != 1 {
		t.Fatalf("expected 1 TCP conn reused for %d probes, got %d", healthKeepAliveMaxUses, got)
	}
	// The (maxUses+1)-th probe must open a fresh TCP connection.
	resNext, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond)
	if err != nil {
		t.Fatalf("probe %d failed: %v", healthKeepAliveMaxUses+1, err)
	}
	if resNext.Reused {
		t.Fatalf("probe %d should open a fresh connection (Reused=false)", healthKeepAliveMaxUses+1)
	}
	if got := conns.Load(); got != 2 {
		t.Fatalf("expected 2 TCP conns after reaching max uses, got %d", got)
	}
}

func TestProbeHealthHTTPEOFRetryTransparent(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var accepted atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			n := accepted.Add(1)
			go func(c net.Conn, connNum int64) {
				defer c.Close()
				br := bufio.NewReader(c)
				for reqNum := 1; ; reqNum++ {
					_, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					if connNum == 1 && reqNum == 2 {
						// Simulate peer dropping idle keep-alive connection before answering.
						return
					}
					_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
				}
			}(conn, n)
		}
	}()

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.AvailabilityCheckEnabled = true
	cfg.ExpectedStatus = http.StatusOK
	cfg.CheckURL = "http://example.com/"
	cfg.MaxLatency = config.Duration(500 * time.Millisecond)
	cfg.DialTimeout = config.Duration(2 * time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer s.CloseHealthPool()

	ip := netip.MustParseAddr("127.0.0.1")
	if _, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond); err != nil {
		t.Fatalf("first probe failed: %v", err)
	}
	// Second probe hits dropped idle conn on conn #1, must transparently retry on conn #2 and succeed.
	if _, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond); err != nil {
		t.Fatalf("second probe should transparently retry EOF, got %v", err)
	}
	if got := accepted.Load(); got != 2 {
		t.Fatalf("expected 2 accepted connections, got %d", got)
	}
}

func TestHealthPoolPruneAndClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})}
	defer server.Close()
	go server.Serve(listener)

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.CheckURL = "http://example.com/"
	cfg.MaxLatency = config.Duration(500 * time.Millisecond)
	cfg.DialTimeout = config.Duration(2 * time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	ip := netip.MustParseAddr("127.0.0.1")
	if _, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	s.PruneHealthPool(map[netip.Addr]struct{}{})
	s.healthMu.Lock()
	remaining := len(s.healthConns)
	s.healthMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected pruned health pool to be empty, got %d", remaining)
	}

	if _, err := s.ProbeHealthWithModeAndMaxLatency(context.Background(), ip, "http", 500*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	s.CloseHealthPool()
	s.healthMu.Lock()
	closed := s.healthClosed
	afterClose := len(s.healthConns)
	s.healthMu.Unlock()
	if !closed || afterClose != 0 {
		t.Fatalf("expected closed=true and empty pool, got closed=%v len=%d", closed, afterClose)
	}
}

func TestProbeHealthCustomMaxUsesRotation(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()

	var conns atomic.Int64
	server := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}),
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				conns.Add(1)
			}
		},
	}
	defer server.Close()
	go server.Serve(listener)

	_, portText, _ := net.SplitHostPort(listener.Addr().String())
	port, _ := strconv.Atoi(portText)
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.TLS = false
	cfg.AvailabilityCheckEnabled = true
	cfg.ExpectedStatus = http.StatusOK
	cfg.CheckURL = "http://example.com/"
	cfg.MaxLatency = config.Duration(500 * time.Millisecond)
	cfg.DialTimeout = config.Duration(2 * time.Second)
	s := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	defer s.CloseHealthPool()

	ip := netip.MustParseAddr("127.0.0.1")
	r1, err := s.ProbeHealthWithModeAndMaxLatencyAndMaxUses(context.Background(), ip, "http", 500*time.Millisecond, 2)
	if err != nil || r1.Reused {
		t.Fatalf("probe 1 expected fresh, got reused=%v err=%v", r1.Reused, err)
	}
	r2, err := s.ProbeHealthWithModeAndMaxLatencyAndMaxUses(context.Background(), ip, "http", 500*time.Millisecond, 2)
	if err != nil || !r2.Reused {
		t.Fatalf("probe 2 expected reused, got reused=%v err=%v", r2.Reused, err)
	}
	r3, err := s.ProbeHealthWithModeAndMaxLatencyAndMaxUses(context.Background(), ip, "http", 500*time.Millisecond, 2)
	if err != nil || r3.Reused {
		t.Fatalf("probe 3 expected fresh after maxUses=2, got reused=%v err=%v", r3.Reused, err)
	}
	if got := conns.Load(); got != 2 {
		t.Fatalf("expected 2 connections with maxUses=2 across 3 probes, got %d", got)
	}
}
