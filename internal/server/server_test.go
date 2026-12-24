package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

func TestPythonPBKDF2Compat(t *testing.T) {
	// Generate salt & hash using Python's hashlib.pbkdf2_hmac exactly like deploy_shodan_panel 2.sh
	cmd := exec.Command("python3", "-c", `
import base64, hashlib, json, secrets
pw = "MySecret!Pass123"
salt = secrets.token_bytes(16)
digest = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 200000)
print(base64.b64encode(salt).decode() + "|" + base64.b64encode(digest).decode())
`)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("python3 not available: %v", err)
	}
	parts := strings.Split(strings.TrimSpace(string(out)), "|")
	if len(parts) != 2 {
		t.Fatalf("unexpected python output: %q", string(out))
	}
	if !VerifyPassword("MySecret!Pass123", parts[0], parts[1]) {
		t.Fatal("Go VerifyPassword rejected valid Python PBKDF2 hash")
	}
	if VerifyPassword("WrongPass", parts[0], parts[1]) {
		t.Fatal("Go VerifyPassword accepted wrong password")
	}
}

func TestLegacyConfigMigrationAndBackup(t *testing.T) {
	dir := t.TempDir()
	// Write a legacy single-profile config.json from old shodan-ip-panel
	salt, hash, err := HashPassword("admin123", "")
	if err != nil {
		t.Fatal(err)
	}
	legacyJSON := `{
  "panel_username": "ops",
  "panel_password_salt": "` + salt + `",
  "panel_password_hash": "` + hash + `",
  "panel_port": 9090,
  "api_key": "LEGACY_KEY",
  "ports": "443,8443",
  "countries": "HK"
}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(legacyJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Options{DataDir: dir, Port: 8787, DisableSched: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	cfg := srv.cfgStore.get()
	if cfg.PanelUsername != "ops" || cfg.PanelPort != 9090 {
		t.Fatalf("legacy panel settings lost: %+v", cfg)
	}
	def := cfg.Profiles["default"]
	if def == nil || def.APIKey != "LEGACY_KEY" || def.Countries != "HK" {
		t.Fatalf("legacy profile migration failed: %+v", def)
	}
	if !VerifyPassword("admin123", cfg.PanelPasswordSalt, cfg.PanelPasswordHash) {
		t.Fatal("password hash verification failed after migration")
	}
	// Verify backup & restore includes hub files
	_ = srv.hub.store.saveFixedPasscode(true, "FIXED-ABC")
	bp, err := srv.createBackup()
	if err != nil {
		t.Fatal(err)
	}
	_ = srv.hub.store.saveFixedPasscode(false, "")
	if _, err := srv.safeRestoreBackup(filepath.Base(bp)); err != nil {
		t.Fatal(err)
	}
	auth := srv.hub.store.getAuth()
	if !auth.FixedEnabled || auth.FixedPasscode != "FIXED-ABC" {
		t.Fatalf("hub_auth.json not restored from backup: %+v", auth)
	}
}

func TestTOTPAndQRCode(t *testing.T) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	code, err := ComputeTOTP(secret, now)
	if err != nil || len(code) != 6 {
		t.Fatalf("invalid totp code: %q err=%v", code, err)
	}
	if !VerifyTOTP(secret, code, now) {
		t.Fatal("VerifyTOTP rejected current code")
	}
	if !VerifyTOTP(secret, code, now.Add(25*time.Second)) {
		t.Fatal("VerifyTOTP rejected code within adjacent window")
	}
	if VerifyTOTP(secret, "000000", now.Add(10*time.Minute)) && code != "000000" {
		t.Fatal("VerifyTOTP accepted bogus code")
	}
	uri := BuildOTPAuthURI("admin", "cfnat-hub", secret)
	svg, err := RenderQRSVG(uri)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") {
		t.Fatal("invalid QR SVG output")
	}
}

func TestOneTimeCodeAndRateLimiter(t *testing.T) {
	hs := newHubStore(t.TempDir())
	cur := time.Now()
	hs.nowFn = func() time.Time { return cur }

	otc, err := hs.createOneTimeCode(5)
	if err != nil {
		t.Fatal(err)
	}
	nonce := "nonce123"
	hmacVal := hubproto.ComputeAuthHMAC(otc.Code, nonce, "node-1")
	if matched := hs.verifyPairHMAC("node-1", nonce, hmacVal, "HomeBox"); matched != "onetime" {
		t.Fatalf("expected onetime match, got %q", matched)
	}
	// Reuse must fail.
	if matched := hs.verifyPairHMAC("node-2", nonce, hubproto.ComputeAuthHMAC(otc.Code, nonce, "node-2"), "Box2"); matched != "" {
		t.Fatalf("expected reused one-time code to fail, got %q", matched)
	}

	// Expiry must fail.
	otc2, _ := hs.createOneTimeCode(1)
	cur = cur.Add(2 * time.Minute)
	if matched := hs.verifyPairHMAC("node-3", nonce, hubproto.ComputeAuthHMAC(otc2.Code, nonce, "node-3"), "Box3"); matched != "" {
		t.Fatalf("expected expired one-time code to fail, got %q", matched)
	}

	// Rate limiter blocks after 5 failures.
	for i := 0; i < 5; i++ {
		hs.recordAuthFail("1.2.3.4")
	}
	if blocked, _ := hs.isRateLimited("1.2.3.4"); !blocked {
		t.Fatal("expected IP to be rate limited after 5 failures")
	}
	cur = cur.Add(16 * time.Minute)
	if blocked, _ := hs.isRateLimited("1.2.3.4"); blocked {
		t.Fatal("expected rate limit to expire")
	}
}

func TestThreeListStateMachineQuorumCIDRAndLock(t *testing.T) {
	hs := newHubStore(t.TempDir())
	cur := time.Now()
	hs.nowFn = func() time.Time { return cur }

	reg := region.Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	_, _ = hs.registerOrUpdateNode("n1", "N1", reg, "port", "1.1.1.1", "v1", nil)
	_, _ = hs.registerOrUpdateNode("n2", "N2", reg, "cdn", "2.2.2.2", "v1", nil)

	// Unset region is ignored.
	k, ch, _, err := hs.applyNodeListsReport("n1", region.Region{}, hubproto.ListsReportPayload{AddBlacklist: []string{"1.1.1.1"}})
	if err != nil || ch || k != "" {
		t.Fatalf("unset region should be ignored: k=%q ch=%v err=%v", k, ch, err)
	}

	// Default policy: blacklist > force_test > exempt.
	key, changed, _, err := hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.1", "104.16.0.2"},
		AddExempt:    []string{"104.16.0.3"},
	})
	if err != nil || !changed {
		t.Fatalf("expected changed=true, err=%v", err)
	}
	// N2 reports 104.16.0.1 as exempt (conflicts with blacklist) -> rejected.
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddExempt: []string{"104.16.0.1"},
	})
	if changed {
		t.Fatal("blacklist_first should keep 104.16.0.1 in blacklist")
	}

	// Blacklist recovery -> enters force_test (NOT exempt!).
	// Anti-ping-pong: n2 within 60m cooldown is rejected.
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.16.0.1"},
	})
	if changed {
		t.Fatal("cross-node automated recovery within cooldown should be blocked")
	}
	// After 61m cooldown -> transitions to force_test.
	cur = cur.Add(61 * time.Minute)
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.16.0.1"},
	})
	if !changed {
		t.Fatal("expected MoveToForceTest after cooldown to succeed")
	}
	// Automated AddExempt MUST NOT override force_test under blacklist_first!
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddExempt: []string{"104.16.0.1"},
	})
	if changed {
		t.Fatal("automated exempt must NOT override force_test under default policy")
	}
	exp := hs.exportRegionLists(key)
	if len(exp.ForceTest) != 1 || exp.ForceTest[0] != "104.16.0.1" {
		t.Fatalf("expected 104.16.0.1 in force_test, got %+v", exp)
	}

	// Cooling eviction removes from exempt cleanly.
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		EvictExempt: []string{"104.16.0.3"},
	})
	if !changed {
		t.Fatal("expected EvictExempt to remove 104.16.0.3")
	}
	exp = hs.exportRegionLists(key)
	if len(exp.Exempt) != 0 {
		t.Fatalf("expected exempt empty after eviction, got %+v", exp.Exempt)
	}

	// Manual delete blocks STALE snapshot, but ALLOWS fresh live report (snapshot=false)!
	if err := hs.manualDeleteIP(key, "104.16.0.2"); err != nil {
		t.Fatal(err)
	}
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.2"},
		Snapshot:     true,
	})
	if changed {
		t.Fatal("stale snapshot must NOT resurrect recently deleted IP")
	}
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.2"},
		Snapshot:     false,
	})
	if !changed {
		t.Fatal("fresh live report MUST be allowed to re-add deleted IP")
	}

	// Explicit lock/unlock.
	locked, err := hs.manualToggleLock(key, "104.16.0.2")
	if err != nil || !locked {
		t.Fatalf("toggle lock failed: locked=%v err=%v", locked, err)
	}
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.16.0.2"},
		Manual:          true,
	})
	if changed {
		t.Fatal("locked entry must block node overwrite")
	}
	locked, _ = hs.manualToggleLock(key, "104.16.0.2")
	if locked {
		t.Fatal("expected unlock to set locked=false")
	}

	// Multi-node blacklist quorum = 2.
	_, _ = hs.setListSettings(hubproto.PolicyBlacklistFirst, 2, 60)
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.18.0.9"},
	})
	if changed {
		t.Fatal("quorum=2 must NOT promote on first node vote")
	}
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.18.0.9"},
	})
	if changed {
		t.Fatal("duplicate vote from same node must NOT satisfy quorum=2")
	}
	_, changed, _, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.18.0.9"},
	})
	if !changed {
		t.Fatal("second distinct node vote MUST promote under quorum=2")
	}

	// CIDR overlap exclusivity: 104.16.10.0/24 in blacklist covers 104.16.10.5 in exempt.
	_, _ = hs.manualAddIPs(key, listTypeExempt, []string{"104.16.10.5"})
	_, _ = hs.manualAddIPs(key, listTypeBlacklist, []string{"104.16.10.0/24"})
	exp = hs.exportRegionLists(key)
	for _, ip := range exp.Exempt {
		if ip == "104.16.10.5" {
			t.Fatalf("CIDR 104.16.10.0/24 in blacklist should have removed covered 104.16.10.5 from exempt: %+v", exp)
		}
	}

	// Clear resets watermark and rejects stale snapshot, then allows fresh report!
	if _, err := hs.manualClearGroup(key, listTypeBlacklist, false); err != nil {
		t.Fatal(err)
	}
	expAfterClear := hs.exportRegionLists(key)
	if len(expAfterClear.Blacklist) != 0 {
		t.Fatalf("expected blacklist empty after clear, got %+v", expAfterClear.Blacklist)
	}
	cur = cur.Add(2 * time.Second)
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist:         []string{"104.16.0.2"},
		Snapshot:             true,
		LastBlacklistResetAt: expAfterClear.BlacklistResetAt - 10,
	})
	if changed {
		t.Fatal("stale pre-reset snapshot must be ignored after clear")
	}
	_, _ = hs.setListSettings(hubproto.PolicyBlacklistFirst, 1, 60)
	_, changed, _, _ = hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.2"},
		Snapshot:     false,
	})
	if !changed {
		t.Fatal("fresh live report after clear must succeed immediately")
	}
}


func TestSpeedThresholdRecoveryGateAndMismatch(t *testing.T) {
	hs := newHubStore(t.TempDir())
	cur := time.Now()
	hs.nowFn = func() time.Time { return cur }

	reg := region.Region{Province: "广东省", City: "揭阳市", District: "榕城区", ISP: "联通"}
	_, _ = hs.registerOrUpdateNode("nodeA", "FastNode", reg, "port", "1.1.1.1", "v1.1.1", nil)
	_, _ = hs.updateNode("nodeA", func(n *NodeRecord) { n.MinMBps = 10 })
	_, _ = hs.registerOrUpdateNode("nodeB", "SlowNode", reg, "cdn", "2.2.2.2", "v1.1.1", nil)
	_, _ = hs.updateNode("nodeB", func(n *NodeRecord) { n.MinMBps = 2 })

	mismatches := regionMinMBpsMismatches(hs.listNodes())
	if len(mismatches) != 1 || !strings.Contains(mismatches[0], "10 MB/s") || !strings.Contains(mismatches[0], "2 MB/s") {
		t.Fatalf("unexpected mismatch warning: %+v", mismatches)
	}

	_, _ = hs.setListSettings(hubproto.PolicyBlacklistFirst, 1, 0)

	key, changed, _, err := hs.applyNodeListsReport("nodeA", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.20.0.1", "104.20.0.2"},
		MinMBps:      10,
	})
	if err != nil || !changed {
		t.Fatalf("expected blacklist success: changed=%v err=%v", changed, err)
	}

	// Node B (2 MB/s) tests 104.20.0.1 at 5.0 MB/s -> REJECTED + pushBack!
	_, changed, pushBack, _ := hs.applyNodeListsReport("nodeB", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.20.0.1"},
		RecoveredSpeeds: map[string]float64{"104.20.0.1": 5.0},
	})
	if changed || !pushBack {
		t.Fatalf("expected 5.0 < 10.0 to be rejected with pushBack: changed=%v pushBack=%v", changed, pushBack)
	}

	// Node B tests 104.20.0.1 at 12.5 MB/s -> ACCEPTED!
	_, changed, pushBack, _ = hs.applyNodeListsReport("nodeB", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.20.0.1"},
		RecoveredSpeeds: map[string]float64{"104.20.0.1": 12.5},
	})
	if !changed || pushBack {
		t.Fatalf("expected 12.5 >= 10.0 to succeed: changed=%v pushBack=%v", changed, pushBack)
	}
	if exp := hs.exportRegionLists(key); len(exp.ForceTest) != 1 || exp.ForceTest[0] != "104.20.0.1" {
		t.Fatalf("expected 104.20.0.1 in force_test, got %+v", exp)
	}

	// When high-threshold Node A is removed, effective threshold drops to 2.0 MB/s (no deadlock!).
	_ = hs.deleteNode("nodeA")
	if len(regionMinMBpsMismatches(hs.listNodes())) != 0 {
		t.Fatal("expected no mismatch warning after removing nodeA")
	}
	_, changed, _, _ = hs.applyNodeListsReport("nodeB", reg, hubproto.ListsReportPayload{
		MoveToForceTest: []string{"104.20.0.2"},
		RecoveredSpeeds: map[string]float64{"104.20.0.2": 5.0},
	})
	if !changed {
		t.Fatal("expected 5.0 MB/s recovery to succeed once nodeA is removed and effective threshold drops to 2.0")
	}
}

func TestListsTabDefaultCollapsedSearchAndOpen(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.2.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	regA := region.Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	regB := region.Region{Province: "浙江省", City: "杭州市", District: "西湖区", ISP: "联通"}
	_, _, _, _ = srv.hub.store.applyNodeListsReport("nA", regA, hubproto.ListsReportPayload{AddBlacklist: []string{"1.1.1.1"}})
	_, _, _, _ = srv.hub.store.applyNodeListsReport("nB", regB, hubproto.ListsReportPayload{AddBlacklist: []string{"2.2.2.2"}})

	sid := srv.sessions.create("admin")
	getHTML := func(target string) string {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s returned %d", target, rr.Code)
		}
		return rr.Body.String()
	}

	// Default: all collapsed (no `open` attribute on region-group).
	htmlDefault := getHTML("/?tab=lists")
	if strings.Count(htmlDefault, `<details class="group region-group"`) != 2 {
		t.Fatalf("expected 2 region groups by default")
	}
	if strings.Contains(htmlDefault, ` open>`) {
		t.Fatalf("expected no region group open by default")
	}
	if !strings.Contains(htmlDefault, "全部展开") || !strings.Contains(htmlDefault, "全部折叠") {
		t.Fatalf("expected expand/collapse all buttons")
	}

	// Search: matching region auto-expanded.
	htmlSearch := getHTML("/?tab=lists&q=1.1.1.1")
	if strings.Count(htmlSearch, ` open>`) != 1 {
		t.Fatalf("expected 1 open region group when searching")
	}

	// open=<key>: only that region expanded.
	keyA := regA.Key()
	htmlOpen := getHTML("/?tab=lists&open=" + url.QueryEscape(keyA))
	if strings.Count(htmlOpen, ` open>`) != 1 {
		t.Fatalf("expected exactly 1 open region group when open=%s", keyA)
	}
	if strings.Count(htmlOpen, `<details class="group region-group"`) != 2 {
		t.Fatalf("expected both region groups rendered")
	}

	// Edit redirect lands cleanly on "/" while persisting tab and open region in cookies.
	form := url.Values{"region_key": {keyA}, "list_type": {listTypeBlacklist}, "ips": {"3.3.3.3"}}
	req := httptest.NewRequest(http.MethodPost, "/hub/lists/add", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	loc := rr.Header().Get("Location")
	if loc != "/" {
		t.Fatalf("expected clean redirect %q, got %q", "/", loc)
	}
	var gotTab, gotOpen string
	var gotOpenMaxAge int
	for _, c := range rr.Result().Cookies() {
		if c.Name == tabCookieName {
			gotTab = c.Value
		}
		if c.Name == openRegionCookieName {
			gotOpenMaxAge = c.MaxAge
			if u, err := url.QueryUnescape(c.Value); err == nil {
				gotOpen = u
			} else {
				gotOpen = c.Value
			}
		}
	}
	if gotTab != "lists" || gotOpen != keyA || gotOpenMaxAge != 30 {
		t.Fatalf("expected cookies tab=lists open=%q maxAge=30, got tab=%q open=%q maxAge=%d", keyA, gotTab, gotOpen, gotOpenMaxAge)
	}

	// Helper to find openRegion cookie in response.
	findOpenCookie := func(resp *http.Response) (*http.Cookie, bool) {
		for _, c := range resp.Cookies() {
			if c.Name == openRegionCookieName {
				return c, true
			}
		}
		return nil, false
	}

	// 1. First GET "/" after redirect expands keyA and immediately clears cfnat_open_region (MaxAge < 0).
	reqFirst := httptest.NewRequest(http.MethodGet, "/", nil)
	reqFirst.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	reqFirst.AddCookie(&http.Cookie{Name: tabCookieName, Value: "lists"})
	reqFirst.AddCookie(&http.Cookie{Name: openRegionCookieName, Value: url.QueryEscape(keyA)})
	rrFirst := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrFirst, reqFirst)
	if rrFirst.Code != http.StatusOK {
		t.Fatalf("first GET / returned %d", rrFirst.Code)
	}
	if strings.Count(rrFirst.Body.String(), ` open>`) != 1 {
		t.Fatalf("expected exactly 1 open region group on first GET / after action")
	}
	if c, ok := findOpenCookie(rrFirst.Result()); !ok || c.MaxAge >= 0 {
		t.Fatalf("expected cfnat_open_region cookie to be cleared on first GET /, got ok=%v cookie=%+v", ok, c)
	}

	// 2. Second GET "/" (simulated browser refresh without open cookie) collapses all groups.
	reqRefresh := httptest.NewRequest(http.MethodGet, "/", nil)
	reqRefresh.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	reqRefresh.AddCookie(&http.Cookie{Name: tabCookieName, Value: "lists"})
	rrRefresh := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrRefresh, reqRefresh)
	if rrRefresh.Code != http.StatusOK {
		t.Fatalf("refresh GET / returned %d", rrRefresh.Code)
	}
	if strings.Contains(rrRefresh.Body.String(), ` open>`) {
		t.Fatalf("expected all region groups collapsed on refresh")
	}

	// 3. Visiting another tab (overview) clears any leftover cfnat_open_region cookie.
	reqOther := httptest.NewRequest(http.MethodGet, "/?tab=overview", nil)
	reqOther.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	reqOther.AddCookie(&http.Cookie{Name: openRegionCookieName, Value: url.QueryEscape(keyA)})
	rrOther := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrOther, reqOther)
	if rrOther.Code != http.StatusOK {
		t.Fatalf("GET /?tab=overview returned %d", rrOther.Code)
	}
	if c, ok := findOpenCookie(rrOther.Result()); !ok || c.MaxAge >= 0 {
		t.Fatalf("expected cfnat_open_region cookie to be cleared on overview tab, got ok=%v cookie=%+v", ok, c)
	}

	// 4. Global clear_all clears any leftover cfnat_open_region cookie.
	clearForm := url.Values{"scope": {"all"}}
	reqClear := httptest.NewRequest(http.MethodPost, "/hub/lists/clear_all", strings.NewReader(clearForm.Encode()))
	reqClear.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqClear.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	reqClear.AddCookie(&http.Cookie{Name: openRegionCookieName, Value: url.QueryEscape(keyA)})
	rrClear := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrClear, reqClear)
	if rrClear.Code != http.StatusSeeOther {
		t.Fatalf("POST /hub/lists/clear_all returned %d", rrClear.Code)
	}
	if c, ok := findOpenCookie(rrClear.Result()); !ok || c.MaxAge >= 0 {
		t.Fatalf("expected cfnat_open_region cookie to be cleared on clear_all, got ok=%v cookie=%+v", ok, c)
	}
}

func TestDeleteDefaultProfilePersistsAcrossReload(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(Options{DataDir: dir, Port: 8787, DisableSched: true})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed "default" and "HK" profiles, with "default" active.
	_, err = srv.cfgStore.update(func(c *Config) error {
		c.Profiles["default"] = normalizeProfile("default", defaultProfile("default"))
		c.Profiles["HK"] = normalizeProfile("HK", &Profile{Name: "HK", Countries: "HK", Ports: "443"})
		c.ActiveProfile = "default"
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Create dummy generated files for "default".
	defFiles := []string{
		srv.profileDownloadPath("default"),
		srv.profileRawPath("default"),
		srv.profileVerifyReportPath("default"),
	}
	for _, f := range defFiles {
		if err := os.WriteFile(f, []byte("1.2.3.4\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	sid := srv.sessions.create("admin")
	deleteProfile := func(name string) {
		form := url.Values{"profile_name": {name}}
		req := httptest.NewRequest(http.MethodPost, "/delete_profile", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("delete %q unexpected status %d", name, rr.Code)
		}
	}

	// Delete "default": must stay gone across reads and no-op updates.
	deleteProfile("default")
	cfg := srv.cfgStore.get()
	if _, exists := cfg.Profiles["default"]; exists {
		t.Fatalf("expected 'default' profile to be deleted, got profiles: %v", sortedKeys(cfg.Profiles))
	}
	if len(cfg.Profiles) != 1 || cfg.ActiveProfile != "HK" {
		t.Fatalf("expected only HK active, got len=%d active=%q", len(cfg.Profiles), cfg.ActiveProfile)
	}
	for _, f := range defFiles {
		if _, err := os.Stat(f); !os.IsNotExist(err) {
			t.Fatalf("expected generated file %s to be removed, err=%v", f, err)
		}
	}

	reloaded, err := readConfigFile(srv.configPath(), 8787)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := reloaded.Profiles["default"]; exists {
		t.Fatalf("expected 'default' absent after readConfigFile reload, got %v", sortedKeys(reloaded.Profiles))
	}

	updated, err := srv.cfgStore.update(func(c *Config) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := updated.Profiles["default"]; exists {
		t.Fatalf("expected 'default' absent after no-op update, got %v", sortedKeys(updated.Profiles))
	}

	// Deleting the last remaining profile ("HK") must be refused.
	deleteProfile("HK")
	cfgAfter := srv.cfgStore.get()
	if len(cfgAfter.Profiles) != 1 || cfgAfter.Profiles["HK"] == nil {
		t.Fatalf("expected last profile HK to be preserved, got %v", sortedKeys(cfgAfter.Profiles))
	}

	// Legacy config without "profiles" must still migrate to "default".
	legacyPath := filepath.Join(dir, "legacy-config.json")
	if err := os.WriteFile(legacyPath, []byte(`{"panel_username":"admin","api_key":"K1","countries":"US"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyCfg, err := readConfigFile(legacyPath, 8787)
	if err != nil {
		t.Fatal(err)
	}
	if legacyCfg.Profiles["default"] == nil || legacyCfg.Profiles["default"].APIKey != "K1" {
		t.Fatalf("expected legacy migration to recreate default profile, got %+v", legacyCfg.Profiles)
	}
}
