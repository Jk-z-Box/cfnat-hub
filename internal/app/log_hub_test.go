package app

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func TestChannelLogHubIsolationAndNonEviction(t *testing.T) {
	hub := NewChannelLogHub()
	sysLogger := slog.New(NewTeeHandler(nil, hub))
	cfLogger := sysLogger.With("channel", hubproto.ProviderCloudflare)
	awsLogger := sysLogger.With("channel", hubproto.ProviderCloudFront)
	gcoreLogger := sysLogger.With("channel", hubproto.ProviderGcore)

	awsLogger.Info("aws-init-line", "pop", "NRT")
	gcoreLogger.Info("gcore-init-line", "pop", "DMK")
	sysLogger.Info("system-ws-connected")

	// Flood cloudflare with 500 lines (exceeds ring cap of 300).
	for i := 0; i < 500; i++ {
		cfLogger.Info(fmt.Sprintf("cf-flood-%d", i))
	}

	cfSnap := hub.Snapshot(hubproto.ProviderCloudflare)
	if len(cfSnap) != defaultChannelLogCap {
		t.Fatalf("expected cloudflare ring capped at %d, got %d", defaultChannelLogCap, len(cfSnap))
	}
	for _, line := range cfSnap {
		if !strings.Contains(line, "[cloudflare]") {
			t.Fatalf("unexpected non-cloudflare line in cloudflare ring: %q", line)
		}
	}

	awsSnap := hub.Snapshot(hubproto.ProviderCloudFront)
	if len(awsSnap) != 1 || !strings.Contains(awsSnap[0], "aws-init-line") || !strings.Contains(awsSnap[0], "[cloudfront]") {
		t.Fatalf("cloudfront log evicted or polluted: %v", awsSnap)
	}
	gcoreSnap := hub.Snapshot(hubproto.ProviderGcore)
	if len(gcoreSnap) != 1 || !strings.Contains(gcoreSnap[0], "gcore-init-line") || !strings.Contains(gcoreSnap[0], "[gcore]") {
		t.Fatalf("gcore log evicted or polluted: %v", gcoreSnap)
	}
	sysSnap := hub.Snapshot(hubproto.ChannelSystem)
	if len(sysSnap) != 1 || !strings.Contains(sysSnap[0], "system-ws-connected") || !strings.Contains(sysSnap[0], "[system]") {
		t.Fatalf("system log evicted or polluted: %v", sysSnap)
	}

	// Subscribe receives snapshot + live incremental line isolated to channel.
	snap, updates, unsub := hub.Subscribe(hubproto.ProviderCloudFront)
	defer unsub()
	if len(snap) != 1 {
		t.Fatalf("expected 1 snapshot line, got %d", len(snap))
	}
	cfLogger.Info("cf-should-not-arrive")
	awsLogger.Info("aws-live-event")

	select {
	case line := <-updates:
		if !strings.Contains(line, "aws-live-event") {
			t.Fatalf("expected aws-live-event, got %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live cloudfront log line")
	}

	// Verify duplicate channel attr is stripped when deriving from parent.
	dupLogger := awsLogger.With("channel", hubproto.ProviderCloudFront)
	dupLogger.Info("dup-check", "channel", hubproto.ProviderCloudFront)
	select {
	case line := <-updates:
		if strings.Contains(line, "channel=") {
			t.Fatalf("expected duplicate channel attr to be deduplicated, got %q", line)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for dup-check log line")
	}
	unsub()
}
