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
		SyncBlacklist:  true,
		SyncExempt:     true,
	}
	fn := &fakeNode{cfg: cfg}
	fn.client = hubclient.New(nil, "v1.0.0-test", hubclient.Callbacks{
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
		GetLocalLists: func() ([]string, []string) {
			fn.mu.Lock()
			defer fn.mu.Unlock()
			return append([]string(nil), fn.bl...), append([]string(nil), fn.ex...)
		},
		ApplySyncLists: func(p hubproto.RegionListsSyncPayload) error {
			fn.mu.Lock()
			fn.bl = append([]string(nil), p.Blacklist...)
			fn.ex = append([]string(nil), p.Exempt...)
			fn.mu.Unlock()
			fn.client.RecordAppliedSync(p.RegionKey, p.Version, p.Blacklist, p.Exempt)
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

func TestFullWebSocketE2E(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Spin up management server + mock Shodan HTTP endpoint.
	dataDir := t.TempDir()
	srv, err := server.New(server.Options{
		DataDir:      dataDir,
		Port:         8787,
		DisableSched: true,
		Version:      "v1.0.0-test",
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Create authenticated admin session cookie via HTTP login.
	pass := "adminpass"
	salt, hash, _ := server.HashPassword(pass, "")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	port, _ := strconv.Atoi(portStr)

	// Set admin password and enable fixed passcode, TOTP, and a one-time code via HTTP/config.
	cfgBytes := `{"panel_username":"admin","panel_password_salt":"` + salt + `","panel_password_hash":"` + hash + `","panel_port":` + portStr + `,"active_profile":"sg","profiles":{"sg":{"name":"sg","ports":"443","countries":"SG","node_share_enabled":true,"unique_ips_written":2,"last_success_at":"2026-12-21T00:00:00Z"}}}`
	if err := os.WriteFile(filepath.Join(dataDir, "config.json"), []byte(cfgBytes), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dataDir, "shodan_ips_sg.txt"), []byte("104.16.10.1\n104.16.10.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Authenticate HTTP admin client.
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

	// 1. Configure Fixed passcode, TOTP, and One-time code.
	postAdmin("/hub/auth/fixed", url.Values{"fixed_enabled": {"1"}, "fixed_passcode": {"FIXED-KEY-99"}})

	// Configure TOTP by generating pending secret & confirming with computed code.
	postAdmin("/hub/auth/totp/generate", url.Values{})
	authRaw, _ := os.ReadFile(filepath.Join(dataDir, "hub_auth.json"))
	authStr := string(authRaw)
	idx := strings.Index(authStr, `"totp_pending_secret": "`)
	if idx < 0 {
		t.Fatal("missing totp_pending_secret in hub_auth.json")
	}
	rest := authStr[idx+len(`"totp_pending_secret": "`):]
	totpSecret := rest[:strings.IndexByte(rest, '"')]
	totpCode, err := server.ComputeTOTP(totpSecret, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	postAdmin("/hub/auth/totp/confirm", url.Values{"totp_code": {totpCode}})

	// Generate One-Time code.
	postAdmin("/hub/auth/otp/create", url.Values{"ttl_minutes": {"10"}})
	authRaw, _ = os.ReadFile(filepath.Join(dataDir, "hub_auth.json"))
	authStr = string(authRaw)
	idx = strings.Index(authStr, `"code": "`)
	if idx < 0 {
		t.Fatal("missing one-time code in hub_auth.json")
	}
	rest = authStr[idx+len(`"code": "`):]
	otpCode := rest[:strings.IndexByte(rest, '"')]

	// 2. Create 3 nodes: n1 & n2 in same region+ISP, n3 with unset region.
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

	// Pair n1 with fixed passcode.
	if err := n1.client.Pair(ctx, "FIXED-KEY-99"); err != nil {
		t.Fatalf("n1 fixed pair failed: %v", err)
	}
	waitFor(t, "n1 token persisted", 2*time.Second, func() bool { return n1.token() != "" })

	// Pair n2 with TOTP code.
	curTOTP, _ := server.ComputeTOTP(totpSecret, time.Now())
	if err := n2.client.Pair(ctx, curTOTP); err != nil {
		t.Fatalf("n2 TOTP pair failed: %v", err)
	}
	waitFor(t, "n2 connected", 2*time.Second, func() bool { return n2.client.Status().Connected })

	// Pair n3 with one-time code.
	if err := n3.client.Pair(ctx, otpCode); err != nil {
		t.Fatalf("n3 OTP pair failed: %v", err)
	}
	waitFor(t, "n3 connected", 2*time.Second, func() bool { return n3.client.Status().Connected })

	// Reusing one-time code must fail on a 4th node.
	n4 := newFakeNode(t, "node-4", "ReplayNode", gzCT, host, port)
	n4.client.Start(ctx)
	defer n4.client.Stop()
	if err := n4.client.Pair(ctx, otpCode); err == nil {
		t.Fatal("expected reused one-time code to be rejected")
	}

	// 3. Reconnect n1 using its issued node_token (no passcode).
	n1.client.Disconnect()
	waitFor(t, "n1 disconnected", 2*time.Second, func() bool { return !n1.client.Status().Connected })
	n1.client.Reconnect()
	waitFor(t, "n1 reconnected with token", 4*time.Second, func() bool { return n1.client.Status().Connected })

	// 4. Region aggregation & unset-region isolation.
	n1.client.ReportLists([]string{"1.2.3.4"}, nil, []string{"5.6.7.8"}, nil, false)
	waitFor(t, "n2 receives aggregated blacklist & exempt", 3*time.Second, func() bool {
		return n2.hasBL("1.2.3.4") && n2.hasEX("5.6.7.8")
	})
	// Unset-region n3 must NOT receive n1/n2's lists and its reports must NOT pollute gzCT.
	n3.client.ReportLists([]string{"9.9.9.9"}, nil, nil, nil, false)
	time.Sleep(150 * time.Millisecond)
	if n3.hasBL("1.2.3.4") || n3.hasEX("5.6.7.8") {
		t.Fatal("unset-region node must NOT receive region lists")
	}
	if n1.hasBL("9.9.9.9") || n2.hasBL("9.9.9.9") {
		t.Fatal("unset-region node reports must NOT be collected")
	}

	// 5. Conflict policy: default blacklist_first keeps 1.2.3.4 blacklisted when n2 reports exempt.
	n2.client.ReportLists(nil, nil, []string{"1.2.3.4"}, nil, false)
	time.Sleep(150 * time.Millisecond)
	if !n1.hasBL("1.2.3.4") || n2.hasEX("1.2.3.4") {
		t.Fatal("blacklist_first should keep 1.2.3.4 in blacklist")
	}
	// Switch server policy to latest_wins -> n2 reporting 1.2.3.4 as exempt switches both nodes.
	postAdmin("/hub/lists/policy", url.Values{"conflict_policy": {hubproto.PolicyLatestWins}})
	time.Sleep(100 * time.Millisecond)
	n2.client.ReportLists(nil, nil, []string{"1.2.3.4"}, nil, false)
	waitFor(t, "latest_wins updates n1 and n2", 3*time.Second, func() bool {
		return n1.hasEX("1.2.3.4") && n2.hasEX("1.2.3.4") && !n1.hasBL("1.2.3.4")
	})

	// 6. Admin manual delete prevents resurrection.
	postAdmin("/hub/lists/delete", url.Values{"region_key": {gzCT.Key()}, "ip": {"5.6.7.8"}})
	waitFor(t, "manual delete removes 5.6.7.8 from n1", 3*time.Second, func() bool { return !n1.hasEX("5.6.7.8") })
	n2.client.ReportLists(nil, nil, []string{"5.6.7.8"}, nil, false)
	time.Sleep(150 * time.Millisecond)
	if n1.hasEX("5.6.7.8") {
		t.Fatal("manual delete tombstone failed to stop resurrection")
	}

	// 7. Unset-region node CAN still fetch shared Shodan IP sources.
	waitFor(t, "n3 sees shared sg profile", 3*time.Second, func() bool {
		for _, p := range n3.client.Status().AvailableProfiles {
			if p.Name == "sg" && p.UniqueIPsWritten == 2 {
				return true
			}
		}
		return false
	})
	n3.mu.Lock()
	n3.cfg.NodeHub.SelectedProfiles = []string{"sg"}
	n3.mu.Unlock()
	n3.client.RequestIPSources([]string{"sg"})
	cacheFile := filepath.Join(config.HubSourcesDir(n3.cfg), "sg.txt")
	waitFor(t, "n3 cached shared sg.txt", 3*time.Second, func() bool {
		data, err := os.ReadFile(cacheFile)
		return err == nil && strings.Contains(string(data), "104.16.10.1")
	})

	// 8. Admin removes n2 -> kicked immediately and reconnect blocked.
	postAdmin("/hub/node/delete", url.Values{"node_id": {"node-2"}})
	waitFor(t, "n2 kicked on delete", 3*time.Second, func() bool { return !n2.client.Status().Connected })
	n2.client.Reconnect()
	time.Sleep(250 * time.Millisecond)
	if n2.client.Status().Connected {
		t.Fatal("removed node must not be able to reconnect with old token")
	}
}
