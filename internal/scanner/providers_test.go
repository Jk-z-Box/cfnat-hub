package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func TestParsePrefixesFromMultiCDNSources(t *testing.T) {
	// AWS list-cloudfront-ips: MUST include GLOBAL and exclude REGIONAL_EDGE.
	awsList := `{"CLOUDFRONT_GLOBAL_IP_LIST":["18.160.0.0/15","3.173.192.0/18"],"CLOUDFRONT_REGIONAL_EDGE_IP_LIST":["13.248.100.0/24"]}`
	got, _ := parsePrefixesFromSource([]byte(awsList), hubproto.ProviderCloudFront, 4)
	if len(got) != 2 {
		t.Fatalf("expected 2 global CloudFront CIDRs, got %d: %v", len(got), got)
	}
	for _, p := range got {
		if p.String() == "13.248.100.0/24" {
			t.Fatal("REGIONAL_EDGE CIDR must be excluded")
		}
	}

	// AWS ip-ranges.json fallback.
	awsRanges := `{"prefixes":[{"ip_prefix":"54.192.0.0/16","service":"CLOUDFRONT"},{"ip_prefix":"52.0.0.0/11","service":"EC2"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT"}]}`
	gotV4, _ := parsePrefixesFromSource([]byte(awsRanges), hubproto.ProviderCloudFront, 4)
	if len(gotV4) != 1 || gotV4[0].String() != "54.192.0.0/16" {
		t.Fatalf("unexpected ip-ranges v4 result: %v", gotV4)
	}
	gotV6, _ := parsePrefixesFromSource([]byte(awsRanges), hubproto.ProviderCloudFront, 6)
	if len(gotV6) != 1 || gotV6[0].String() != "2600:9000::/28" {
		t.Fatalf("unexpected ip-ranges v6 result: %v", gotV6)
	}

	// Gcore public-ip-list v4 & v6.
	gcoreJSON := `{"addresses":["92.223.40.16/32","125.24.213.210/32"],"addresses_v6":["2a03:90c0::1/128"]}`
	gcV4, _ := parsePrefixesFromSource([]byte(gcoreJSON), hubproto.ProviderGcore, 4)
	if len(gcV4) != 2 {
		t.Fatalf("expected 2 gcore v4 prefixes, got %v", gcV4)
	}
	gcV6, _ := parsePrefixesFromSource([]byte(gcoreJSON), hubproto.ProviderGcore, 6)
	if len(gcV6) != 1 || gcV6[0].String() != "2a03:90c0::1/128" {
		t.Fatalf("unexpected gcore v6 prefixes: %v", gcV6)
	}
}

func TestGenerateCandidatesSmartExhaustiveAndWeighted(t *testing.T) {
	// Exhaustive path for small exact /32 list (like Gcore's 970 IPs).
	var prefixes []netip.Prefix
	for i := 1; i <= 25; i++ {
		prefixes = append(prefixes, netip.MustParsePrefix("92.223.40."+string(rune('0'+(i%10)))+"/32"))
	}
	prefixes = []netip.Prefix{
		netip.MustParsePrefix("92.223.40.1/32"),
		netip.MustParsePrefix("92.223.40.2/32"),
		netip.MustParsePrefix("92.223.40.3/32"),
		netip.MustParsePrefix("92.223.40.4/32"),
		netip.MustParsePrefix("92.223.40.5/32"),
	}
	cands, err := generateCandidatesSmart(prefixes, true, 100, hubproto.ProviderGcore)
	if err != nil {
		t.Fatal(err)
	}
	if len(cands) != 5 {
		t.Fatalf("expected all 5 unique /32 IPs, got %d", len(cands))
	}

	// Weighted sampling for CloudFront large vs small CIDRs.
	awsPrefixes := []netip.Prefix{
		netip.MustParsePrefix("18.160.0.0/15"),
		netip.MustParsePrefix("204.246.173.0/24"),
	}
	wCands, err := generateCandidatesSmart(awsPrefixes, true, 40, hubproto.ProviderCloudFront)
	if err != nil {
		t.Fatal(err)
	}
	if len(wCands) != 40 {
		t.Fatalf("expected 40 candidates, got %d", len(wCands))
	}
	var fromLarge, fromSmall int
	for _, ip := range wCands {
		if awsPrefixes[0].Contains(ip) {
			fromLarge++
		} else if awsPrefixes[1].Contains(ip) {
			fromSmall++
		}
	}
	if fromLarge == 0 || fromSmall == 0 || fromLarge <= fromSmall {
		t.Fatalf("expected large /15 to get more samples than /24 while preserving both, got large=%d small=%d", fromLarge, fromSmall)
	}
}

func TestExtractPopAndVerifyIdentityMultiCDN(t *testing.T) {
	// Double X-Amz-Cf-Pop must return the LAST header (true viewer edge PoP).
	h := http.Header{}
	h.Add("X-Amz-Cf-Pop", "SIN3-P3")
	h.Add("X-Amz-Cf-Pop", "NRT12-P9")
	if pop := extractPopFromResponse(hubproto.ProviderCloudFront, h, ""); pop != "NRT" {
		t.Fatalf("expected NRT from last X-Amz-Cf-Pop, got %q", pop)
	}
	if err := verifyCDNIdentity(hubproto.ProviderCloudFront, h); err != nil {
		t.Fatalf("expected valid CloudFront identity, got %v", err)
	}

	// Gcore alphanumeric PoP prefix.
	gh := http.Header{}
	gh.Set("X-Id-Fe", "hk2-hw-edge-gc18")
	if pop := extractPopFromResponse(hubproto.ProviderGcore, gh, ""); pop != "HK2" {
		t.Fatalf("expected HK2 from Gcore X-Id-Fe, got %q", pop)
	}
	if err := verifyCDNIdentity(hubproto.ProviderGcore, gh); err != nil {
		t.Fatalf("expected valid Gcore identity, got %v", err)
	}

	// Missing headers rejected.
	if err := verifyCDNIdentity(hubproto.ProviderCloudFront, http.Header{}); err == nil {
		t.Fatal("expected CloudFront identity error on empty headers")
	}
	if err := verifyCDNIdentity(hubproto.ProviderGcore, http.Header{}); err == nil {
		t.Fatal("expected Gcore identity error on empty headers")
	}

	// ExcludeColos check.
	cfg := config.Defaults().ChannelView(hubproto.ProviderCloudFront)
	s := New(cfg, nil)
	if err := s.checkColoFilters("BJS"); err == nil {
		t.Fatal("expected BJS to be excluded on CloudFront default config")
	}
	if err := s.checkColoFilters("NRT"); err != nil {
		t.Fatalf("expected NRT allowed, got %v", err)
	}
}

func TestSpeedStreamMaxBytesAndRedirectBlock(t *testing.T) {
	// 1. Verify Range + MaxBytes stops cleanly at cap.
	var sawRange string
	bigSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRange = r.Header.Get("Range")
		w.WriteHeader(http.StatusPartialContent)
		chunk := make([]byte, 32*1024)
		for i := 0; i < 64; i++ {
			_, _ = w.Write(chunk)
		}
	}))
	defer bigSrv.Close()

	cfg := config.Defaults()
	cfg.SpeedTest.MaxBytes = 256 * 1024
	s := New(cfg, nil)
	u, _ := url.Parse(bigSrv.URL)
	var total atomic.Int64
	if err := s.runHTTPSpeedStream(context.Background(), u, u.Host, 3*time.Second, &total, func() {}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if sawRange != "bytes=0-262143" {
		t.Fatalf("expected Range bytes=0-262143, got %q", sawRange)
	}
	if total.Load() < 256*1024 || total.Load() > 320*1024 {
		t.Fatalf("expected capped read near 256KB, got %d", total.Load())
	}

	// 2. Verify cross-host redirect is blocked.
	redirSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://other.invalid/file.bin", http.StatusFound)
	}))
	defer redirSrv.Close()
	ru, _ := url.Parse(redirSrv.URL)
	total.Store(0)
	err := s.runHTTPSpeedStream(context.Background(), ru, ru.Host, 3*time.Second, &total, func() {})
	if err == nil || !strings.Contains(err.Error(), "cross-host redirect") {
		t.Fatalf("expected cross-host redirect error, got: %v", err)
	}
}
