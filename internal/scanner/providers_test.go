package scanner

import (
	"context"
	"net"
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

func TestGenerateSubnetCandidatesModesAndDiversity(t *testing.T) {
	// 1. /22 split into 4 unique /24 subnets with unlimited=true yields exactly 4 IPs (1 per /24).
	p22 := netip.MustParsePrefix("198.51.100.0/22")
	cfg := config.Defaults()
	cfg.IPSampleMode = "per_subnet"
	cfg.SampleSubnetBits = 24
	cfg.SubnetSampleCount = 1
	cfg.ScanUnlimitedCandidates = true
	cfg.RandomIPs = true
	got, err := generateCandidatesWithOptions([]netip.Prefix{p22}, cfg, nil)
	if err != nil {
		t.Fatalf("per_subnet /24 unlimited failed: %v", err)
	}
	if len(got) != 4 {
		t.Fatalf("expected 4 IPs (1 per /24), got %d", len(got))
	}
	seen24 := map[netip.Prefix]bool{}
	for _, ip := range got {
		seen24[netip.PrefixFrom(ip, 24).Masked()] = true
	}
	if len(seen24) != 4 {
		t.Fatalf("expected 4 distinct /24 subnets, got %d", len(seen24))
	}

	// 2. per_subnet with subnetBits=22 and perSubnet=2 yields 2 distinct IPs inside the /22.
	cfg.SampleSubnetBits = 22
	cfg.SubnetSampleCount = 2
	got2, err := generateCandidatesWithOptions([]netip.Prefix{p22}, cfg, nil)
	if err != nil || len(got2) != 2 || got2[0] == got2[1] {
		t.Fatalf("expected 2 distinct IPs in /22, got %v err=%v", got2, err)
	}

	// 3. IPv6 /48 never overflows or hangs in per_subnet mode.
	pv6 := netip.MustParsePrefix("2001:db8:abcd::/48")
	gotV6, err := generateCandidatesWithOptions([]netip.Prefix{pv6}, cfg, nil)
	if err != nil || len(gotV6) != 2 {
		t.Fatalf("expected 2 IPv6 candidates, got %d err=%v", len(gotV6), err)
	}

	// 4. all mode expands small prefixes and caps oversized prefixes at maxAllModeExpandedIPs.
	cfgAll := config.Defaults()
	cfgAll.IPSampleMode = "all"
	cfgAll.ScanUnlimitedCandidates = true
	cfgAll.RandomIPs = false
	small := netip.MustParsePrefix("192.0.2.0/29") // 8 IPs
	gotSmall, err := generateCandidatesWithOptions([]netip.Prefix{small}, cfgAll, nil)
	if err != nil || len(gotSmall) != 8 {
		t.Fatalf("expected 8 expanded IPs from /29, got %d err=%v", len(gotSmall), err)
	}
	huge := netip.MustParsePrefix("10.0.0.0/8")
	gotHuge, err := generateCandidatesWithOptions([]netip.Prefix{huge}, cfgAll, nil)
	if err != nil || len(gotHuge) > maxAllModeExpandedIPs {
		t.Fatalf("expected huge /8 capped <= %d, got %d err=%v", maxAllModeExpandedIPs, len(gotHuge), err)
	}

	// 5. selectDiversifiedValid enforces maxPerSubnet and pads up to minHealthy from overflow.
	allValid := []Result{
		{IP: netip.MustParseAddr("198.51.100.1"), LatencyMS: 10},
		{IP: netip.MustParseAddr("198.51.100.2"), LatencyMS: 11},
		{IP: netip.MustParseAddr("198.51.100.3"), LatencyMS: 12},
		{IP: netip.MustParseAddr("198.51.101.1"), LatencyMS: 20},
	}
	// Strictly 1 per /24 with minHealthy=0 => 2 distinct /24s.
	strict := selectDiversifiedValid(allValid, 1, 10, 0)
	if len(strict) != 2 || strict[0].IP != netip.MustParseAddr("198.51.100.1") || strict[1].IP != netip.MustParseAddr("198.51.101.1") {
		t.Fatalf("unexpected strict diversified set: %+v", strict)
	}
	// With minHealthy=3 => pads with fastest overflow (198.51.100.2).
	padded := selectDiversifiedValid(allValid, 1, 10, 3)
	if len(padded) != 3 {
		t.Fatalf("expected padded set of 3, got %+v", padded)
	}
}

func TestRankTCPLatencyPruningAndICMPBypass(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	ip := netip.MustParseAddr("127.0.0.1")

	// Non-ICMP mode with 1ns MaxLatency prunes loopback connection into tcp_latency.
	cfg := config.Defaults()
	cfg.TargetPort = port
	cfg.ScanProbeMode = "http"
	cfg.MaxLatency = config.Duration(1 * time.Nanosecond)
	cfg.ScanTCPTimeoutMS = 500
	cfg.Concurrency = 1
	s := New(cfg, nil)
	ranked, fails := s.rankTCP(context.Background(), []netip.Addr{ip})
	if len(ranked) != 0 || fails["tcp_latency"] != 1 {
		t.Fatalf("expected pruned by tcp_latency in http mode, ranked=%v fails=%v", ranked, fails)
	}

	// ICMP mode bypasses TCP latency pruning.
	cfg.ScanProbeMode = "icmp"
	s = New(cfg, nil)
	ranked, fails = s.rankTCP(context.Background(), []netip.Addr{ip})
	if len(ranked) != 1 || fails["tcp_latency"] != 0 {
		t.Fatalf("expected icmp mode to bypass tcp_latency pruning, ranked=%v fails=%v", ranked, fails)
	}
}

func TestCloudFrontV6ParsingSplittingAndHelpers(t *testing.T) {
	// 1. eusc-* region filtered out while GLOBAL CLOUDFRONT IPv6 retained.
	raw := `{"ipv6_prefixes":[
		{"ipv6_prefix":"2600:9000:2000::/36","service":"CLOUDFRONT","region":"GLOBAL"},
		{"ipv6_prefix":"2001:3fc6:20::/43","service":"CLOUDFRONT","region":"eusc-de-east-1"},
		{"ipv6_prefix":"2400:6500::/32","service":"EC2","region":"us-east-1"}
	]}`
	got, _ := parsePrefixesFromSource([]byte(raw), hubproto.ProviderCloudFrontV6, 6)
	if len(got) != 1 || got[0].String() != "2600:9000:2000::/36" {
		t.Fatalf("expected only global CLOUDFRONT /36, got %v", got)
	}

	// 2. per_subnet splits 2600:9000:2000::/36 into 4096 distinct /48 subnets.
	cands, err := generateSubnetCandidates(got, 48, 1, 2000, true, false)
	if err != nil || len(cands) != 4096 {
		t.Fatalf("expected 4096 /48 candidates from /36, got %d err=%v", len(cands), err)
	}
	seen48 := make(map[netip.Prefix]struct{}, 4096)
	for _, ip := range cands {
		if ip.As16()[15] == 0 {
			t.Fatalf("nthAddrInPrefix must skip ::0, got %s", ip)
		}
		seen48[netip.PrefixFrom(ip, 48).Masked()] = struct{}{}
	}
	if len(seen48) != 4096 {
		t.Fatalf("expected 4096 unique /48s, got %d", len(seen48))
	}

	// 3. Huge IPv6 prefix (/16 -> /64, shift=48) is capped safely without OOM.
	huge := []netip.Prefix{netip.MustParsePrefix("2001:db8::/16")}
	hugeCands, err := generateSubnetCandidates(huge, 64, 1, 50, false, true)
	if err != nil || len(hugeCands) != 50 {
		t.Fatalf("expected capped 50 candidates from huge /16, got %d err=%v", len(hugeCands), err)
	}

	// 4. Provider helpers recognize cloudfront_v6.
	if !hubproto.IsCloudFrontProvider(hubproto.ProviderCloudFrontV6) || !hubproto.IsIPv6Provider(hubproto.ProviderCloudFrontV6) {
		t.Fatal("IsCloudFrontProvider/IsIPv6Provider must match cloudfront_v6")
	}
	h := http.Header{}
	h.Set("X-Amz-Cf-Pop", "KIX82-P5")
	if pop := extractPopFromResponse(hubproto.ProviderCloudFrontV6, h, ""); pop != "KIX" {
		t.Fatalf("expected KIX PoP, got %q", pop)
	}
	if err := verifyCDNIdentity(hubproto.ProviderCloudFrontV6, h); err != nil {
		t.Fatalf("expected valid cloudfront_v6 identity, got %v", err)
	}
	if m := preferredProbeMethod(hubproto.ProviderCloudFrontV6, mustParseURL(t, config.DefaultCloudFrontCheckURL)); m != http.MethodHead {
		t.Fatalf("expected HEAD probe method for awscli zip, got %s", m)
	}
}

func mustParseURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
