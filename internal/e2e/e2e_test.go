package e2e

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/Jk-z-Box/cfnat-hub/internal/server"
)

type fakeNode struct {
	mu      sync.Mutex
	cfg     config.Config
	bl      []string
	ft      []string
	ex      []string
	client  *hubclient.Client
	ipNotes []string
}

func newFakeNode(t *testing.T, nodeID, name string, reg region.Region, host string, port int) *fakeNode {
	t.Helper()
	dir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(dir, "state.json")
	cfg.SourceCacheDir = filepath.Join(dir, "ip-cache")
	cfg.NodeHub = config.NodeHubConfig{
		Enabled:        true,
		NodeID:         nodeID,
		DeviceName:     name,
		Region:         reg,
		ConnectionMode: "port",
		ServerHost:     host,
		ServerPort:     port,
		WSPath:         hubproto.DefaultWSPath,
		SyncLists:      true,
		SyncBlacklist:  true,
		SyncExempt:     true,
	}
	fn := &fakeNode{cfg: cfg}
	fn.client = hubclient.New(nil, "v1.1.0-test", hubclient.Callbacks{
		GetConfig: func() config.Config {
			fn.mu.Lock()
			defer fn.mu.Unlock()
			return fn.cfg
		},
		SaveToken: func(token string) error {
			fn.mu.Lock()
			fn.cfg.NodeHub.NodeToken = token
			fn.mu.Unlock()
			return nil
		},
		GetLocalLists: func(channel string) ([]string, []string, []string) {
			if hubproto.NormalizeProvider(channel) != hubproto.ProviderCloudflare {
				return nil, nil, nil
			}
			fn.mu.Lock()
			defer fn.mu.Unlock()
			return append([]string(nil), fn.bl...), append([]string(nil), fn.ft...), append([]string(nil), fn.ex...)
		},
		ApplySyncLists: func(p hubproto.RegionListsSyncPayload) error {
			if hubproto.NormalizeProvider(p.Channel) != hubproto.ProviderCloudflare {
				fn.client.RecordAppliedSync(p)
				return nil
			}
			fn.mu.Lock()
			delSet := make(map[string]bool, len(p.Deleted))
			for _, d := range p.Deleted {
				delSet[d] = true
			}
			// Simulate node removing any deleted IPs even if pre-existing locally.
			bl := append([]string(nil), p.Blacklist...)
			ft := append([]string(nil), p.ForceTest...)
			ex := append([]string(nil), p.Exempt...)
			for _, old := range fn.bl {
				if !delSet[old] && !slices.Contains(bl, old) && !slices.Contains(ft, old) && !slices.Contains(ex, old) {
					// Keep only if not reset
					if p.BlacklistResetAt == 0 || p.BlacklistResetAt <= fn.client.GetSyncState().BlacklistResetAt {
						bl = append(bl, old)
					}
				}
			}
			fn.bl = bl
			fn.ft = ft
			fn.ex = ex
			fn.mu.Unlock()
			fn.client.RecordAppliedSync(p)
			return nil
		},
		OnIPSources: func(updated []string) {
			fn.mu.Lock()
			fn.ipNotes = append(fn.ipNotes, updated...)
			fn.mu.Unlock()
		},
	})
	return fn
}

func (f *fakeNode) hasBL(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.bl, ip)
}

func (f *fakeNode) hasFT(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.ft, ip)
}

func (f *fakeNode) hasEX(ip string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Contains(f.ex, ip)
}

func (f *fakeNode) token() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cfg.NodeHub.NodeToken
}

func waitFor(t *testing.T, desc string, timeout time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestFullWebSocketE2Ev11(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	dataDir := t.TempDir()
	srv, err := server.New(server.Options{
		DataDir:      dataDir,
		Port:         8787,
		DisableSched: true,
		Version:      "v1.1.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	pass := "adminpass"
	salt, hash, _ := server.HashPassword(pass, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	cfgBytes := `{"panel_username":"admin","panel_password_salt":"` + salt + `","panel_password_hash":"` + hash + `","panel_port":` + portStr + `,"active_profile":"sg","profiles":{"sg":{"name":"sg","ports":"443","countries":"SG","node_share_enabled":true,"unique_ips_written":2,"last_success_at":"2026-12-21T00:00:00Z"}}}`
	if err := os.WriteFile(filepath.Join(dataDir, "config.json"), []byte(cfgBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "shodan_ips_sg.txt"), []byte("104.16.10.1\n104.16.10.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	noRedir := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noRedir.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {pass}})
	if err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login failed: resp=%v err=%v", resp, err)
	}
	cookies := resp.Cookies()
	_ = resp.Body.Close()

	postAdmin := func(path string, vals url.Values) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(c)
		}
		r, err := noRedir.Do(req)
		if err != nil {
			t.Fatalf("POST %s failed: %v", path, err)
		}
		_ = r.Body.Close()
		if r.StatusCode != http.StatusSeeOther && r.StatusCode != http.StatusOK {
			t.Fatalf("POST %s unexpected status %d", path, r.StatusCode)
		}
	}

	// 1. Setup Fixed, TOTP, One-Time passcodes & disable recover cooldown for instant E2E test.
	postAdmin("/hub/auth/fixed", url.Values{"fixed_enabled": {"1"}, "fixed_passcode": {"FIXED-KEY-99"}})
	postAdmin("/hub/lists/settings", url.Values{
		"conflict_policy":          {hubproto.PolicyBlacklistFirst},
		"blacklist_quorum":         {"1"},
		"recover_cooldown_minutes": {"0"},
	})
	postAdmin("/hub/auth/totp/generate", url.Values{})
	authRaw, _ := os.ReadFile(filepath.Join(dataDir, "hub_auth.json"))
	authStr := string(authRaw)
	idx := strings.Index(authStr, `"totp_pending_secret": "`)
	totpSecret := authStr[idx+len(`"totp_pending_secret": "`):]
	totpSecret = totpSecret[:strings.IndexByte(totpSecret, '"')]
	totpCode, _ := server.ComputeTOTP(totpSecret, time.Now())
	postAdmin("/hub/auth/totp/confirm", url.Values{"totp_code": {totpCode}})

	postAdmin("/hub/auth/otp/create", url.Values{"ttl_minutes": {"10"}})
	authRaw, _ = os.ReadFile(filepath.Join(dataDir, "hub_auth.json"))
	authStr = string(authRaw)
	idx = strings.Index(authStr, `"code": "`)
	otpCode := authStr[idx+len(`"code": "`):]
	otpCode = otpCode[:strings.IndexByte(otpCode, '"')]

	// 2. Pair 3 nodes: n1 & n2 in gzCT, n3 unset region.
	gzCT := region.Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	n1 := newFakeNode(t, "node-1", "HomeGZ1", gzCT, host, port)
	n2 := newFakeNode(t, "node-2", "HomeGZ2", gzCT, host, port)
	n3 := newFakeNode(t, "node-3", "NoRegionBox", region.Region{}, host, port)
	n1.client.Start(ctx)
	n2.client.Start(ctx)
	n3.client.Start(ctx)
	defer n1.client.Stop()
	defer n2.client.Stop()
	defer n3.client.Stop()

	if err := n1.client.Pair(ctx, "FIXED-KEY-99"); err != nil {
		t.Fatalf("n1 pair failed: %v", err)
	}
	curTOTP, _ := server.ComputeTOTP(totpSecret, time.Now())
	if err := n2.client.Pair(ctx, curTOTP); err != nil {
		t.Fatalf("n2 TOTP pair failed: %v", err)
	}
	if err := n3.client.Pair(ctx, otpCode); err != nil {
		t.Fatalf("n3 OTP pair failed: %v", err)
	}
	// Replay OTP must fail.
	n4 := newFakeNode(t, "node-4", "ReplayNode", gzCT, host, port)
	n4.client.Start(ctx)
	defer n4.client.Stop()
	if err := n4.client.Pair(ctx, otpCode); err == nil {
		t.Fatal("expected reused one-time code to fail")
	}

	// 3. Three-list sync & invariants: blacklist -> MoveToForceTest -> exempt blocked!
	n1.client.ReportPayload(hubproto.ListsReportPayload{
		AddBlacklist: []string{"1.2.3.4"},
		AddExempt:    []string{"5.6.7.8"},
	})
	waitFor(t, "n2 receives bl & ex", 3*time.Second, func() bool {
		return n2.hasBL("1.2.3.4") && n2.hasEX("5.6.7.8")
	})
	// Blacklist recovery moves 1.2.3.4 into force_test across BOTH nodes!
	n2.client.ReportPayload(hubproto.ListsReportPayload{
		MoveToForceTest: []string{"1.2.3.4"},
	})
	waitFor(t, "1.2.3.4 transitions to force_test on n1 and n2", 3*time.Second, func() bool {
		return n1.hasFT("1.2.3.4") && n2.hasFT("1.2.3.4") && !n1.hasBL("1.2.3.4")
	})
	// Automated AddExempt MUST NOT override force_test under default policy!
	n1.client.ReportPayload(hubproto.ListsReportPayload{
		AddExempt: []string{"1.2.3.4"},
	})
	time.Sleep(120 * time.Millisecond)
	if n2.hasEX("1.2.3.4") || !n2.hasFT("1.2.3.4") {
		t.Fatal("automated exempt must NOT override force_test")
	}

	// 3b. Speed-threshold recovery gate over real WebSocket (Plan 1).
	n1.mu.Lock()
	n1.cfg.PostPoolSpeedTest.MinMBps = 10
	n1.mu.Unlock()
	n2.mu.Lock()
	n2.cfg.PostPoolSpeedTest.MinMBps = 2
	n2.mu.Unlock()
	n1.client.NotifyProfileUpdate()
	n2.client.NotifyProfileUpdate()
	time.Sleep(80 * time.Millisecond)
	n1.client.ReportPayload(hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.20.0.1"},
		MinMBps:      10,
	})
	waitFor(t, "n2 receives 104.20.0.1 blacklist", 3*time.Second, func() bool { return n2.hasBL("104.20.0.1") })
	// n2 tries recovery at 5.0 MB/s (< 10.0) -> rejected and stays blacklisted on both nodes!
	n2.client.ReportPayload(hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.20.0.1"},
		RecoveredSpeeds: map[string]float64{"104.20.0.1": 5.0},
	})
	time.Sleep(150 * time.Millisecond)
	if !n1.hasBL("104.20.0.1") || !n2.hasBL("104.20.0.1") || n2.hasFT("104.20.0.1") {
		t.Fatal("low-speed recovery (5.0 < 10.0) must be rejected and remain blacklisted")
	}
	// n2 retries recovery at 12.5 MB/s (>= 10.0) -> accepted!
	n2.client.ReportPayload(hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.20.0.1"},
		RecoveredSpeeds: map[string]float64{"104.20.0.1": 12.5},
	})
	waitFor(t, "104.20.0.1 moves to force_test when speed >= required_mbps", 3*time.Second, func() bool {
		return n1.hasFT("104.20.0.1") && n2.hasFT("104.20.0.1") && !n1.hasBL("104.20.0.1")
	})

	// 4. Exempt cooling eviction removes 5.6.7.8 cleanly across both nodes.
	n1.client.ReportPayload(hubproto.ListsReportPayload{
		EvictExempt: []string{"5.6.7.8"},
	})
	waitFor(t, "5.6.7.8 evicted from n2", 3*time.Second, func() bool {
		return !n2.hasEX("5.6.7.8") && !n1.hasEX("5.6.7.8")
	})

	// 5. Explicit lock/unlock blocks node overwrite.
	postAdmin("/hub/lists/lock", url.Values{"region_key": {gzCT.Key()}, "ip": {"1.2.3.4"}})
	n2.client.ReportPayload(hubproto.ListsReportPayload{
		AddBlacklist: []string{"1.2.3.4"},
		Manual:       true,
	})
	time.Sleep(120 * time.Millisecond)
	if n1.hasBL("1.2.3.4") || !n1.hasFT("1.2.3.4") {
		t.Fatal("locked entry must block node overwrite")
	}
	postAdmin("/hub/lists/lock", url.Values{"region_key": {gzCT.Key()}, "ip": {"1.2.3.4"}})

	// 6. Admin delete propagates Deleted list & allows FUTURE live re-add!
	postAdmin("/hub/lists/delete", url.Values{"region_key": {gzCT.Key()}, "ip": {"1.2.3.4"}})
	waitFor(t, "1.2.3.4 deleted on n1 & n2", 3*time.Second, func() bool {
		return !n1.hasFT("1.2.3.4") && !n2.hasFT("1.2.3.4")
	})
	n2.client.ReportPayload(hubproto.ListsReportPayload{
		AddBlacklist: []string{"1.2.3.4"},
		Snapshot:     false,
	})
	waitFor(t, "fresh live re-add succeeds after delete", 3*time.Second, func() bool {
		return n1.hasBL("1.2.3.4") && n2.hasBL("1.2.3.4")
	})

	// 7. Quorum = 2: first node vote stays pending, second node promotes & broadcasts.
	postAdmin("/hub/lists/settings", url.Values{
		"conflict_policy":          {hubproto.PolicyBlacklistFirst},
		"blacklist_quorum":         {"2"},
		"recover_cooldown_minutes": {"0"},
	})
	time.Sleep(80 * time.Millisecond)
	n1.client.ReportPayload(hubproto.ListsReportPayload{AddBlacklist: []string{"104.19.99.9"}})
	time.Sleep(120 * time.Millisecond)
	if n2.hasBL("104.19.99.9") {
		t.Fatal("quorum=2 must NOT broadcast after single node vote")
	}
	n2.client.ReportPayload(hubproto.ListsReportPayload{AddBlacklist: []string{"104.19.99.9"}})
	waitFor(t, "quorum=2 promotes after 2nd distinct node", 3*time.Second, func() bool {
		return n1.hasBL("104.19.99.9") && n2.hasBL("104.19.99.9")
	})

	// 8. Admin clear resets blacklist across online nodes & allows immediate fresh reports.
	postAdmin("/hub/lists/clear", url.Values{"region_key": {gzCT.Key()}, "list_type": {hubproto.ListBlacklist}})
	waitFor(t, "blacklist cleared on n1 and n2", 3*time.Second, func() bool {
		return !n1.hasBL("104.19.99.9") && !n2.hasBL("104.19.99.9")
	})

	// 9. Unset-region node isolation & shared IP source download.
	if n3.hasBL("1.2.3.4") || n3.hasFT("1.2.3.4") || n3.hasEX("5.6.7.8") {
		t.Fatal("unset-region node must NOT receive region lists")
	}
	n3.client.RequestIPSources([]string{"sg"})
	cacheFile := filepath.Join(config.HubSourcesDir(n3.cfg), "sg.txt")
	waitFor(t, "n3 cached shared sg.txt", 3*time.Second, func() bool {
		data, err := os.ReadFile(cacheFile)
		return err == nil && strings.Contains(string(data), "104.16.10.1")
	})

	// 10. Offline pending report persistence.
	n1.client.Disconnect()
	waitFor(t, "n1 disconnected", 2*time.Second, func() bool { return !n1.client.Status().Connected })
	n1.client.ReportPayload(hubproto.ListsReportPayload{AddExempt: []string{"172.64.1.1"}})
	pendingPath := config.HubPendingPath(n1.cfg)
	if _, err := os.Stat(pendingPath); err != nil {
		t.Fatalf("expected offline pending report persisted at %s: %v", pendingPath, err)
	}
	n1.client.Reconnect()
	waitFor(t, "n2 receives flushed offline report from n1", 4*time.Second, func() bool {
		return n2.hasEX("172.64.1.1")
	})

	// 11. Admin removes n2 -> kicked immediately and reconnect blocked.
	postAdmin("/hub/node/delete", url.Values{"node_id": {"node-2"}})
	waitFor(t, "n2 kicked on delete", 3*time.Second, func() bool { return !n2.client.Status().Connected })
	n2.client.Reconnect()
	time.Sleep(250 * time.Millisecond)
	if n2.client.Status().Connected {
		t.Fatal("removed node must not reconnect with old token")
	}
}
