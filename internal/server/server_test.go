package server

import (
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

func TestRegionAggregationConflictAndTombstone(t *testing.T) {
	hs := newHubStore(t.TempDir())
	reg := region.Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	_, _ = hs.registerOrUpdateNode("n1", "N1", reg, "port", "1.1.1.1", "v1", nil)
	_, _ = hs.registerOrUpdateNode("n2", "N2", reg, "cdn", "2.2.2.2", "v1", nil)

	// Unset region is ignored.
	k, ch, err := hs.applyNodeListsReport("n1", region.Region{}, hubproto.ListsReportPayload{AddBlacklist: []string{"1.1.1.1"}})
	if err != nil || ch || k != "" {
		t.Fatalf("unset region should be ignored: k=%q ch=%v err=%v", k, ch, err)
	}

	// Default policy: blacklist_first.
	key, changed, err := hs.applyNodeListsReport("n1", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.1", "104.16.0.2"},
		AddExempt:    []string{"104.16.0.3"},
	})
	if err != nil || !changed {
		t.Fatalf("expected changed=true, err=%v", err)
	}
	// N2 reports 104.16.0.1 as exempt (conflicts with blacklist) -> blacklist_first rejects.
	_, changed, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddExempt: []string{"104.16.0.1"},
	})
	if changed {
		t.Fatal("blacklist_first should keep 104.16.0.1 in blacklist")
	}
	exp := hs.exportRegionLists(key)
	if len(exp.Blacklist) != 2 || len(exp.Exempt) != 1 {
		t.Fatalf("unexpected exported lists: %+v", exp)
	}

	// Manual delete creates tombstone preventing resurrection.
	if err := hs.manualDeleteIP(key, "104.16.0.2"); err != nil {
		t.Fatal(err)
	}
	_, changed, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddBlacklist: []string{"104.16.0.2"},
	})
	if changed {
		t.Fatal("manual delete tombstone must prevent node resurrection")
	}

	// Switching to latest_wins allows n2 to move 104.16.0.1 to exempt.
	_, _ = hs.setConflictPolicy(hubproto.PolicyLatestWins)
	_, changed, _ = hs.applyNodeListsReport("n2", reg, hubproto.ListsReportPayload{
		AddExempt: []string{"104.16.0.1"},
	})
	if !changed {
		t.Fatal("latest_wins should allow switching 104.16.0.1 to exempt")
	}
	exp = hs.exportRegionLists(key)
	if len(exp.Blacklist) != 0 || len(exp.Exempt) != 2 {
		t.Fatalf("unexpected lists after latest_wins: %+v", exp)
	}
}
