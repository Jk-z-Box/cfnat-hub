package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func makeTestTLSServer(t *testing.T, dnsNames []string, handler http.Handler) (*tls.Config, string, func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IsCA:         true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{srvCert}})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()

	pool := x509.NewCertPool()
	pool.AddCert(cert)
	clientTLS := &tls.Config{RootCAs: pool}
	return clientTLS, ln.Addr().String(), func() {
		_ = srv.Close()
		_ = ln.Close()
	}
}

func makeMockVerifier(addrMap map[string]string, rootCAs *x509.CertPool) *cdnVerifier {
	return &cdnVerifier{
		dialFn: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			host, _, _ := net.SplitHostPort(addr)
			target := addrMap[host]
			if target == "" {
				return nil, fmt.Errorf("no mock route for %s", host)
			}
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "tcp", target)
		},
		tlsConfigFn: func(serverName string) *tls.Config {
			return &tls.Config{
				ServerName: serverName,
				RootCAs:    rootCAs,
				NextProtos: []string{"http/1.1"},
				MinVersion: tls.VersionTLS12,
			}
		},
	}
}

func TestClassifyCFIdentityAndEffectivePort(t *testing.T) {
	officialV4 := netip.MustParseAddr("104.16.132.229")
	officialV6 := netip.MustParseAddr("2606:4700:4700::1111")
	proxyV4 := netip.MustParseAddr("43.134.12.34")

	if ClassifyCFIdentity(officialV4) != IdentityOfficialCF {
		t.Fatalf("expected %s official_cf", officialV4)
	}
	if ClassifyCFIdentity(officialV6) != IdentityOfficialCF {
		t.Fatalf("expected %s official_cf", officialV6)
	}
	if ClassifyCFIdentity(proxyV4) != IdentityThirdPartyProxy {
		t.Fatalf("expected %s third_party_proxy", proxyV4)
	}

	if got := EffectiveVerifyPort(&Profile{Ports: "443,8443"}); got != 443 {
		t.Fatalf("expected 443, got %d", got)
	}
	if got := EffectiveVerifyPort(&Profile{Ports: "8443,2053"}); got != 8443 {
		t.Fatalf("expected 8443, got %d", got)
	}
	if got := EffectiveVerifyPort(&Profile{Ports: "443,8443", VerifyPort: 2096}); got != 2096 {
		t.Fatalf("expected 2096, got %d", got)
	}
	if got := EffectiveVerifyPort(&Profile{}); got != 443 {
		t.Fatalf("expected fallback 443, got %d", got)
	}
}

func TestCDNVerifierLevelsAndFilters(t *testing.T) {
	// Mock 1: Full good proxy node (L1 + L2 + L3 WebSocket 101, colo=HKG)
	goodTLS, goodAddr, closeGood := makeTestTLSServer(t, []string{"cloudflare.com", "speed.cloudflare.com", "ws.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			w.Header().Set("CF-Ray", "abc123-HKG")
			w.Header().Set("Server", "cloudflare")
			_, _ = fmt.Fprintf(w, "fl=1\nh=%s\ncolo=HKG\n", r.Host)
			return
		}
		if r.URL.Path == "/ws" && strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusSwitchingProtocols)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer closeGood()

	// Mock 2: Single-site proxy (L1 cloudflare.com works, L2 speed.cloudflare.com fails)
	_, singleAddr, closeSingle := makeTestTLSServer(t, []string{"cloudflare.com", "speed.cloudflare.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "cloudflare.com" && r.URL.Path == "/cdn-cgi/trace" {
			w.Header().Set("CF-Ray", "xyz-SIN")
			w.Header().Set("Server", "cloudflare")
			_, _ = fmt.Fprintf(w, "h=cloudflare.com\ncolo=SIN\n")
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer closeSingle()

	// Mock 3: Fake site returning 200 without CF-Ray
	_, fakeAddr, closeFake := makeTestTLSServer(t, []string{"cloudflare.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		_, _ = w.Write([]byte("ok"))
	}))
	defer closeFake()

	// Mock 4: L3 429 rate-limited node
	_, rlAddr, closeRL := makeTestTLSServer(t, []string{"cloudflare.com", "speed.cloudflare.com", "ws.example.com"}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" {
			w.Header().Set("CF-Ray", "rl-NRT")
			w.Header().Set("Server", "cloudflare")
			_, _ = fmt.Fprintf(w, "h=%s\ncolo=NRT\n", r.Host)
			return
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer closeRL()

	// Combine RootCAs from all mocks
	rootPool := goodTLS.RootCAs.Clone()
	// Wait: each mock generated its own self-signed cert; use InsecureSkipVerify only? No, test with single CA or helper!
	// Re-run with shared verifier factory pointing to goodAddr for L1/L2/L3/L4, and check single/fake/rl with simple test helper.
	v := makeMockVerifier(map[string]string{
		"1.2.3.4":        goodAddr,
		"104.16.132.229": goodAddr,
	}, rootPool)

	// Full L1 + L2 + L3 WS + proxy_only + colo=HKG pass!
	rep := v.runBatch(context.Background(), "test", []string{"1.2.3.4", "104.16.132.229"}, VerifyOptions{
		Port:           443,
		L2SNI:          true,
		L2Host:         "speed.cloudflare.com",
		L3Host:         "ws.example.com",
		L3Path:         "/ws",
		L3WebSocket:    true,
		IdentityFilter: "all",
		ColoFilter:     "SJC", // Official 104.16.132.229 must NOT be dropped by SJC filter; proxy 1.2.3.4 (HKG) MUST be dropped!
		Concurrency:    2,
		Timeout:        3 * time.Second,
	}, nil)
	if rep.Passed != 1 || rep.PassedIPs[0] != "104.16.132.229" {
		t.Fatalf("expected official Anycast IP to bypass colo filter and proxy HKG to be filtered, got %+v", rep)
	}
	if !strings.Contains(rep.Results[1].Note, "官方Anycast") {
		t.Fatalf("expected Anycast skip note, got %+v", rep.Results[1])
	}

	// proxy_only drops official CF and keeps 1.2.3.4
	repProxy := v.runBatch(context.Background(), "test", []string{"1.2.3.4", "104.16.132.229"}, VerifyOptions{
		Port:           443,
		L2SNI:          true,
		L2Host:         "speed.cloudflare.com",
		L3Host:         "ws.example.com",
		L3Path:         "/ws",
		L3WebSocket:    true,
		IdentityFilter: "proxy_only",
		ColoFilter:     "HKG,SIN",
		Concurrency:    2,
		Timeout:        3 * time.Second,
	}, nil)
	if repProxy.Passed != 1 || repProxy.PassedIPs[0] != "1.2.3.4" || repProxy.ProxyCount != 1 {
		t.Fatalf("expected only proxy 1.2.3.4 to pass, got %+v", repProxy)
	}

	// Verify single-host failure, missing CF-Ray, and 429 warning using a TLS config accepting mock certs.
	insecureVerifier := func(targetAddr string) *cdnVerifier {
		return &cdnVerifier{
			dialFn: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
				return net.DialTimeout("tcp", targetAddr, timeout)
			},
			tlsConfigFn: func(serverName string) *tls.Config {
				return &tls.Config{ServerName: serverName, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}}
			},
		}
	}

	rSingle := insecureVerifier(singleAddr).verifyOne(context.Background(), "2.2.2.2", VerifyOptions{Port: 443, L2SNI: true, L2Host: "speed.cloudflare.com", Timeout: 2 * time.Second})
	if rSingle.Passed || rSingle.Reason != "l2_sni_single_host" || !rSingle.L1OK {
		t.Fatalf("expected l2_sni_single_host, got %+v", rSingle)
	}

	rFake := insecureVerifier(fakeAddr).verifyOne(context.Background(), "3.3.3.3", VerifyOptions{Port: 443, Timeout: 2 * time.Second})
	if rFake.Passed || rFake.Reason != "missing_cf_ray" {
		t.Fatalf("expected missing_cf_ray, got %+v", rFake)
	}

	rRL := insecureVerifier(rlAddr).runBatch(context.Background(), "rl", []string{"4.4.4.1", "4.4.4.2"}, VerifyOptions{
		Port: 443, L2SNI: true, L3Host: "ws.example.com", L3Path: "/ws", L3WebSocket: true, Timeout: 2 * time.Second,
	}, nil)
	if rRL.Passed != 0 || rRL.RateLimitedCount != 2 || !strings.Contains(rRL.Warning, "429") {
		t.Fatalf("expected 429 rate-limit warning, got %+v", rRL)
	}
}

func TestZeroPassCircuitBreakerAndAdHocEndpoint(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.3.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed profile with previous non-empty list and unreachable raw IPs.
	_, _ = srv.cfgStore.update(func(c *Config) error {
		c.Profiles["cb"] = normalizeProfile("cb", &Profile{
			Name:          "cb",
			VerifyEnabled: true,
			VerifyPort:    443,
			VerifyTimeoutSec: 1,
		})
		return nil
	})
	dlPath := srv.profileDownloadPath("cb")
	rawPath := srv.profileRawPath("cb")
	if err := os.WriteFile(dlPath, []byte("1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rawPath, []byte("198.51.100.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Make dial fail immediately so the test finishes in milliseconds.
	srv.verifier.verifier = &cdnVerifier{
		dialFn: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			return nil, fmt.Errorf("simulated network outage")
		},
		tlsConfigFn: func(serverName string) *tls.Config { return &tls.Config{ServerName: serverName} },
	}

	rep, err := srv.verifier.runProfile(context.Background(), "cb", false)
	if err != nil {
		t.Fatalf("runProfile failed: %v", err)
	}
	if rep.Passed != 0 || !strings.Contains(rep.Warning, "零通过熔断") {
		t.Fatalf("expected zero-pass circuit breaker warning, got %+v", rep)
	}
	kept, _ := os.ReadFile(dlPath)
	if string(kept) != "1.1.1.1\n" {
		t.Fatalf("expected previous list preserved, got %q", string(kept))
	}

	// Test /verify_report and /verify_adhoc HTTP endpoints.
	sid := srv.sessions.create("admin")
	reqRep := httptest.NewRequest(http.MethodGet, "/verify_report?profile_name=cb", nil)
	reqRep.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rrRep := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrRep, reqRep)
	if rrRep.Code != http.StatusOK || !strings.Contains(rrRep.Body.String(), "零通过熔断") {
		t.Fatalf("unexpected /verify_report response: %d %s", rrRep.Code, rrRep.Body.String())
	}

	body, _ := json.Marshal(map[string]any{"ips": "198.51.100.2\n198.51.100.3", "port": 443, "timeout_sec": 1})
	reqAH := httptest.NewRequest(http.MethodPost, "/verify_adhoc", bytes.NewReader(body))
	reqAH.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rrAH := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAH, reqAH)
	if rrAH.Code != http.StatusOK {
		t.Fatalf("expected 200 from /verify_adhoc, got %d: %s", rrAH.Code, rrAH.Body.String())
	}
	var ahRep VerifyReport
	if err := json.Unmarshal(rrAH.Body.Bytes(), &ahRep); err != nil || ahRep.Total != 2 {
		t.Fatalf("unexpected /verify_adhoc JSON: err=%v rep=%+v", err, ahRep)
	}
}

func TestSaveProfilePreservesNextVerifyRunAt(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.4.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	future := time.Now().Add(18 * time.Hour).Truncate(time.Second).Format(time.RFC3339)
	_, _ = srv.cfgStore.update(func(c *Config) error {
		c.Profiles["default"] = normalizeProfile("default", &Profile{
			Name:                        "default",
			VerifyEnabled:               true,
			VerifyScheduleEnabled:       true,
			VerifyScheduleIntervalHours: 24,
			NextVerifyRunAt:             future,
		})
		return nil
	})

	sid := srv.sessions.create("admin")
	postSave := func(vals url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/save", strings.NewReader(vals.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusSeeOther {
			t.Fatalf("expected 303 redirect from /save, got %d", rr.Code)
		}
	}

	// Saving unrelated field (fetch_count) must preserve existing future NextVerifyRunAt.
	postSave(url.Values{
		"profile_name":                   {"default"},
		"fetch_count":                    {"300"},
		"verify_enabled":                 {"1"},
		"verify_schedule_enabled":        {"1"},
		"verify_schedule_interval_hours": {"24"},
	})
	got := srv.cfgStore.get().Profiles["default"]
	if got.NextVerifyRunAt != future {
		t.Fatalf("expected NextVerifyRunAt preserved as %s, got %s", future, got.NextVerifyRunAt)
	}

	// Changing verify_schedule_interval_hours must recalculate NextVerifyRunAt (~12h from now).
	postSave(url.Values{
		"profile_name":                   {"default"},
		"fetch_count":                    {"300"},
		"verify_enabled":                 {"1"},
		"verify_schedule_enabled":        {"1"},
		"verify_schedule_interval_hours": {"12"},
	})
	got2 := srv.cfgStore.get().Profiles["default"]
	if got2.NextVerifyRunAt == future {
		t.Fatalf("expected NextVerifyRunAt recalculated when interval changed, still %s", future)
	}
	parsed, err := time.Parse(time.RFC3339, got2.NextVerifyRunAt)
	if err != nil {
		t.Fatalf("invalid recalculated NextVerifyRunAt %q: %v", got2.NextVerifyRunAt, err)
	}
	diff := time.Until(parsed)
	if diff < 11*time.Hour || diff > 13*time.Hour {
		t.Fatalf("expected recalculated NextVerifyRunAt ~12h from now, got %s", diff)
	}
}

func TestPublicRawDownloadEndpoint(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.4.3"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	_, _ = srv.cfgStore.update(func(c *Config) error {
		c.Profiles["HKALL"] = normalizeProfile("HKALL", &Profile{
			Name:            "HKALL",
			DownloadEnabled: false,
		})
		return nil
	})
	rawPath := srv.profileRawPath("HKALL")
	dlPath := srv.profileDownloadPath("HKALL")
	if err := os.WriteFile(rawPath, []byte("1.1.1.1\n2.2.2.2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dlPath, []byte("1.1.1.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Disabled DownloadEnabled -> 404 without auth.
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/download_raw/HKALL.txt", nil))
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 when DownloadEnabled=false, got %d", rr.Code)
	}

	// Enable DownloadEnabled.
	_, _ = srv.cfgStore.update(func(c *Config) error {
		c.Profiles["HKALL"].DownloadEnabled = true
		return nil
	})

	// Public raw link -> 200 with raw content.
	rrRaw := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrRaw, httptest.NewRequest(http.MethodGet, "/download_raw/HKALL.txt", nil))
	if rrRaw.Code != http.StatusOK || rrRaw.Body.String() != "1.1.1.1\n2.2.2.2\n" {
		t.Fatalf("unexpected /download_raw/HKALL.txt response: %d %q", rrRaw.Code, rrRaw.Body.String())
	}

	// Public verified link -> 200 with verified content.
	rrVer := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrVer, httptest.NewRequest(http.MethodGet, "/download/HKALL.txt", nil))
	if rrVer.Code != http.StatusOK || rrVer.Body.String() != "1.1.1.1\n" {
		t.Fatalf("unexpected /download/HKALL.txt response: %d %q", rrVer.Code, rrVer.Body.String())
	}

	// Legacy admin query endpoint must remain protected (403 without cookie).
	rrAdmin := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrAdmin, httptest.NewRequest(http.MethodGet, "/download_raw?profile_name=HKALL", nil))
	if rrAdmin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on legacy /download_raw without auth, got %d", rrAdmin.Code)
	}

	// Missing _raw.txt falls back to verified file.
	if err := os.Remove(rawPath); err != nil {
		t.Fatal(err)
	}
	rrFallback := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrFallback, httptest.NewRequest(http.MethodGet, "/download_raw/HKALL.txt", nil))
	if rrFallback.Code != http.StatusOK || rrFallback.Body.String() != "1.1.1.1\n" {
		t.Fatalf("expected fallback to verified file, got %d %q", rrFallback.Code, rrFallback.Body.String())
	}
}
