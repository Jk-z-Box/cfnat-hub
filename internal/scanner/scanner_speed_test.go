package scanner

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/gorilla/websocket"
)

func TestHTTPSpeedTestTokenMultiStreamAndEarlyStop(t *testing.T) {
	chunk := bytes.Repeat([]byte{0xAB}, 64*1024)
	var mu sync.Mutex
	var gotToken, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := r.Header.Get("X-Speed-Token")
		ua := r.Header.Get("User-Agent")
		mu.Lock()
		gotToken = tok
		gotUA = ua
		mu.Unlock()
		if tok != "sec-token-1" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.WriteHeader(http.StatusOK)
		for i := 0; i < 400; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
	}))
	defer srv.Close()

	cfg := config.Defaults()
	cfg.SpeedTest.Mode = "http"
	cfg.SpeedTest.URL = srv.URL + "/speed"
	cfg.SpeedTest.Token = "sec-token-1"
	cfg.SpeedTest.Streams = 2
	cfg.SpeedTest.Warmup = config.Duration(500 * time.Millisecond)
	cfg.SpeedTest.EarlyStop = true

	sc := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	_, portStr, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))
	ip := netip.MustParseAddr("127.0.0.1")
	_ = portStr

	started := time.Now()
	speed, err := sc.DownloadSpeedWithThreshold(context.Background(), ip, 10*time.Second, 2.0)
	elapsed := time.Since(started)
	if err != nil {
		t.Fatalf("HTTP speed test failed: %v", err)
	}
	if speed <= 2.0 {
		t.Fatalf("expected aggregated multi-stream speed > 2 MB/s, got %.2f", speed)
	}
	if elapsed >= 8*time.Second {
		t.Fatalf("expected early-stop before full 10s timeout, took %s", elapsed)
	}
	if gotToken != "sec-token-1" {
		t.Fatalf("expected X-Speed-Token=sec-token-1, got %q", gotToken)
	}
	if strings.Contains(strings.ToLower(gotUA), "cfnat") {
		t.Fatalf("expected browser User-Agent without cfnat signature, got %q", gotUA)
	}
}

func TestWSSpeedTestWithToken(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	chunk := bytes.Repeat([]byte{0xCD}, 64*1024)
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.Header.Get("X-Speed-Token")
		if gotToken != "ws-secret" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for i := 0; i < 80; i++ {
			if err := conn.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "done"))
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/ws"
	cfg := config.Defaults()
	cfg.SpeedTest.Mode = "ws"
	cfg.SpeedTest.URL = wsURL
	cfg.SpeedTest.Token = "ws-secret"
	cfg.SpeedTest.Streams = 1
	cfg.SpeedTest.Warmup = config.Duration(200 * time.Millisecond)
	cfg.SpeedTest.EarlyStop = false

	sc := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speed, err := sc.DownloadSpeedWithThreshold(context.Background(), netip.MustParseAddr("127.0.0.1"), 5*time.Second, 1.0)
	if err != nil {
		t.Fatalf("WS speed test failed: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("expected positive WS speed, got %.2f", speed)
	}
	if gotToken != "ws-secret" {
		t.Fatalf("expected X-Speed-Token=ws-secret, got %q", gotToken)
	}
}

func TestShortFileDuringWarmupFallsBackToFullAverage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte{0x11}, 128*1024))
	}))
	defer srv.Close()

	cfg := config.Defaults()
	cfg.SpeedTest.URL = srv.URL + "/tiny"
	cfg.SpeedTest.Warmup = config.Duration(2 * time.Second)
	sc := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))

	speed, err := sc.DownloadSpeedWithThreshold(context.Background(), netip.MustParseAddr("127.0.0.1"), 6*time.Second, 0)
	if err != nil {
		t.Fatalf("short file speed test failed: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("expected positive fallback speed, got %.2f", speed)
	}
}

func TestWSSpeedTestCreditFlowControl(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	const (
		chunkSize    = 64 * 1024
		initCredits  = 2 * 1024 * 1024
		ackStep      = 512 * 1024
		targetBytes  = 3 * 1024 * 1024 // > 2 MiB initial window so ACKs are required
	)
	chunk := bytes.Repeat([]byte{0xEF}, chunkSize)
	var mu sync.Mutex
	var gotFlow string
	var gotAcks int
	var totalSent int

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotFlow = r.Header.Get("X-Speed-Flow")
		mu.Unlock()
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()

		credits := initCredits
		ackCh := make(chan struct{}, 32)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for {
				if _, _, err := conn.ReadMessage(); err != nil {
					return
				}
				select {
				case ackCh <- struct{}{}:
				default:
				}
			}
		}()

		sent := 0
		for sent < targetBytes {
			for credits <= 0 {
				select {
				case <-ackCh:
					mu.Lock()
					gotAcks++
					mu.Unlock()
					credits += ackStep
					if credits > initCredits {
						credits = initCredits
					}
				case <-done:
					return
				case <-time.After(3 * time.Second):
					return
				}
			}
			// Drain any ready ACKs non-blockingly.
			for {
				select {
				case <-ackCh:
					mu.Lock()
					gotAcks++
					mu.Unlock()
					credits += ackStep
					if credits > initCredits {
						credits = initCredits
					}
				default:
					goto sendChunk
				}
			}
		sendChunk:
			if err := conn.WriteMessage(websocket.BinaryMessage, chunk); err != nil {
				return
			}
			sent += chunkSize
			credits -= chunkSize
			mu.Lock()
			totalSent = sent
			mu.Unlock()
		}
		_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "done"))
	}))
	defer srv.Close()

	wsURL := "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/ws"
	cfg := config.Defaults()
	cfg.SpeedTest.Mode = "ws"
	cfg.SpeedTest.URL = wsURL
	cfg.SpeedTest.Streams = 1
	cfg.SpeedTest.Warmup = config.Duration(0)
	cfg.SpeedTest.EarlyStop = false

	sc := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	speed, err := sc.DownloadSpeedWithThreshold(context.Background(), netip.MustParseAddr("127.0.0.1"), 5*time.Second, 0)
	if err != nil {
		t.Fatalf("credit WS speed test failed: %v", err)
	}
	if speed <= 0 {
		t.Fatalf("expected positive speed, got %.2f", speed)
	}
	mu.Lock()
	defer mu.Unlock()
	if gotFlow != "credit" {
		t.Fatalf("expected X-Speed-Flow=credit, got %q", gotFlow)
	}
	if totalSent < targetBytes {
		t.Fatalf("expected server to stream full %d bytes across credit window, sent %d", targetBytes, totalSent)
	}
	if gotAcks < 2 {
		t.Fatalf("expected at least 2 client ACK messages, got %d", gotAcks)
	}
}
