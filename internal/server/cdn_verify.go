package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const (
	IdentityOfficialCF         = "official_cf"
	IdentityThirdPartyProxy    = "third_party_proxy"
	IdentityOfficialCloudFront = "official_cloudfront"
	IdentityOfficialGcore      = "official_gcore"

	maxAdHocVerifyIPs = 200
)

// Official Cloudflare IPv4 & IPv6 CIDRs (https://www.cloudflare.com/ips/).
var cfOfficialCIDRs = []string{
	// IPv4 (15)
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	// IPv6 (7)
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

var cfOfficialPrefixes []netip.Prefix

func init() {
	for _, raw := range cfOfficialCIDRs {
		if p, err := netip.ParsePrefix(raw); err == nil {
			cfOfficialPrefixes = append(cfOfficialPrefixes, p.Masked())
		}
	}
}

// ClassifyCFIdentity classifies an IP as official Cloudflare edge or third-party proxy IP.
func ClassifyCFIdentity(addr netip.Addr) string {
	addr = addr.Unmap()
	for _, p := range cfOfficialPrefixes {
		if p.Contains(addr) {
			return IdentityOfficialCF
		}
	}
	return IdentityThirdPartyProxy
}

// VerifyOptions controls L1-L4 CDN node verification.
type VerifyOptions struct {
	Provider       string // "cloudflare" (default) | "cloudfront" | "gcore"
	Port           int
	L2SNI          bool
	L2Host         string
	L3Host         string
	L3Path         string
	L3WebSocket    bool
	L3ExpectStatus string
	IdentityFilter string // "all" | "proxy_only" | "official_only"
	ColoFilter     string // comma-separated colos (CF proxy_only, or all nodes on CloudFront/Gcore)
	ExcludeColos   string // comma-separated colos to exclude (e.g. China PoPs on CloudFront)
	Concurrency    int
	Timeout        time.Duration
}

func verifyOptionsFromProfile(p *Profile) VerifyOptions {
	provider := hubproto.NormalizeProvider(p.Provider)
	timeoutSec := p.VerifyTimeoutSec
	if timeoutSec <= 0 {
		timeoutSec = 4
	}
	conc := p.VerifyConcurrency
	if conc <= 0 {
		conc = 15
	}
	l2Host := strings.TrimSpace(p.VerifyL2Host)
	if l2Host == "" {
		switch provider {
		case hubproto.ProviderCloudFront:
			l2Host = "awscli.amazonaws.com"
		case hubproto.ProviderGcore:
			l2Host = "assets.gcore.pro"
		default:
			l2Host = "speed.cloudflare.com"
		}
	}
	return VerifyOptions{
		Provider:       provider,
		Port:           EffectiveVerifyPort(p),
		L2SNI:          p.VerifyL2SNI,
		L2Host:         l2Host,
		L3Host:         hubproto.CleanHost(p.VerifyL3Host),
		L3Path:         strings.TrimSpace(p.VerifyL3Path),
		L3WebSocket:    p.VerifyL3WebSocket,
		L3ExpectStatus: strings.TrimSpace(p.VerifyL3ExpectStatus),
		IdentityFilter: p.VerifyIdentityFilter,
		ColoFilter:     normalizeColoListForProvider(provider, p.VerifyColoFilter),
		ExcludeColos:   normalizeColoListForProvider(provider, p.VerifyExcludeColos),
		Concurrency:    conc,
		Timeout:        time.Duration(timeoutSec) * time.Second,
	}
}

// VerifyIPResult holds the verification outcome for a single IP:port.
type VerifyIPResult struct {
	IP        string `json:"ip"`
	Port      int    `json:"port"`
	Passed    bool   `json:"passed"`
	Reason    string `json:"reason,omitempty"`
	Detail    string `json:"detail,omitempty"`
	Identity  string `json:"identity"`
	Colo      string `json:"colo,omitempty"`
	LatencyMS int64  `json:"latency_ms,omitempty"`
	L1OK      bool   `json:"l1_ok"`
	L2OK      bool   `json:"l2_ok,omitempty"`
	L3OK      bool   `json:"l3_ok,omitempty"`
	L3Status  int    `json:"l3_status,omitempty"`
	Note      string `json:"note,omitempty"`
}

// VerifyReport aggregates the results of a verification run.
type VerifyReport struct {
	Profile          string           `json:"profile,omitempty"`
	Port             int              `json:"port"`
	StartedAt        string           `json:"started_at"`
	FinishedAt       string           `json:"finished_at"`
	Total            int              `json:"total"`
	Passed           int              `json:"passed"`
	Failed           int              `json:"failed"`
	ProxyCount       int              `json:"proxy_count"`
	OfficialCount    int              `json:"official_count"`
	RateLimitedCount int              `json:"rate_limited_count,omitempty"`
	ColoCounts       map[string]int   `json:"colo_counts,omitempty"`
	FailReasons      map[string]int   `json:"fail_reasons,omitempty"`
	Warning          string           `json:"warning,omitempty"`
	Results          []VerifyIPResult `json:"results"`
	PassedIPs        []string         `json:"passed_ips"`
}

// VerifyLiveStatus represents real-time verification progress shown in Web UI.
type VerifyLiveStatus struct {
	Running   bool     `json:"running"`
	Profile   string   `json:"profile,omitempty"`
	Checked   int      `json:"checked"`
	Total     int      `json:"total"`
	Passed    int      `json:"passed"`
	Queued    []string `json:"queued,omitempty"`
	StartedAt string   `json:"started_at,omitempty"`
}

type cdnVerifier struct {
	dialFn      func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error)
	tlsConfigFn func(serverName string) *tls.Config
}

func newCDNVerifier() *cdnVerifier {
	return &cdnVerifier{
		dialFn: func(ctx context.Context, addr string, timeout time.Duration) (net.Conn, error) {
			d := net.Dialer{Timeout: timeout}
			return d.DialContext(ctx, "tcp", addr)
		},
		tlsConfigFn: func(serverName string) *tls.Config {
			return &tls.Config{
				ServerName:         serverName,
				InsecureSkipVerify: false,
				NextProtos:         []string{"http/1.1"},
				MinVersion:         tls.VersionTLS12,
			}
		},
	}
}

func (v *cdnVerifier) probeTrace(ctx context.Context, ip netip.Addr, port int, host string, timeout time.Duration) (colo string, latencyMS int64, failCode string, detail string) {
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	start := time.Now()
	rawConn, err := v.dialFn(pctx, target, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", 0, "timeout", "TCP 连接超时"
		}
		return "", 0, "connect_error", err.Error()
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))

	tlsConn := tls.Client(rawConn, v.tlsConfigFn(host))
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "x509") {
			return "", 0, "tls_cert_error", err.Error()
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", 0, "tls_timeout", "TLS 握手超时"
		}
		return "", 0, "tls_error", err.Error()
	}
	defer tlsConn.Close()

	reqStr := fmt.Sprintf("GET /cdn-cgi/trace HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfnat-hub-verify/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", host)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return "", 0, "http_write_error", err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", 0, "http_read_error", err.Error()
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return "", 0, "http_body_error", err.Error()
	}
	latencyMS = time.Since(start).Milliseconds()

	if resp.StatusCode != http.StatusOK {
		return "", latencyMS, "http_status", fmt.Sprintf("trace 状态码 %d", resp.StatusCode)
	}
	if strings.TrimSpace(resp.Header.Get("CF-Ray")) == "" {
		return "", latencyMS, "missing_cf_ray", "响应头缺少 CF-Ray"
	}
	if !strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") {
		return "", latencyMS, "invalid_server_header", fmt.Sprintf("Server=%q", resp.Header.Get("Server"))
	}
	kv := parseTraceKV(string(bodyBytes))
	gotHost := strings.ToLower(kv["h"])
	if gotHost != strings.ToLower(host) {
		return "", latencyMS, "trace_host_mismatch", fmt.Sprintf("trace h=%q 期望 %q", gotHost, host)
	}
	colo = strings.ToUpper(kv["colo"])
	if !isValidColo(colo) {
		return "", latencyMS, "invalid_colo", fmt.Sprintf("colo=%q", kv["colo"])
	}
	return colo, latencyMS, "", ""
}

func (v *cdnVerifier) probeL3(ctx context.Context, ip netip.Addr, port int, opts VerifyOptions) (statusCode int, failCode string, detail string) {
	host := hubproto.CleanHost(opts.L3Host)
	if host == "" {
		return 0, "", ""
	}
	path := strings.TrimSpace(opts.L3Path)
	if path == "" {
		path = "/"
	} else if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	expected := parseExpectStatuses(opts.L3ExpectStatus, opts.L3WebSocket)

	pctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	rawConn, err := v.dialFn(pctx, target, opts.Timeout)
	if err != nil {
		return 0, "l3_connect_error", err.Error()
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(opts.Timeout))

	tlsConn := tls.Client(rawConn, v.tlsConfigFn(host))
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		return 0, "l3_tls_error", err.Error()
	}
	defer tlsConn.Close()

	var reqBuf strings.Builder
	reqBuf.WriteString("GET ")
	reqBuf.WriteString(path)
	reqBuf.WriteString(" HTTP/1.1\r\nHost: ")
	reqBuf.WriteString(host)
	reqBuf.WriteString("\r\nUser-Agent: cfnat-hub-verify/1\r\n")
	if opts.L3WebSocket {
		keyBytes := make([]byte, 16)
		_, _ = rand.Read(keyBytes)
		wsKey := base64.StdEncoding.EncodeToString(keyBytes)
		reqBuf.WriteString("Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ")
		reqBuf.WriteString(wsKey)
		reqBuf.WriteString("\r\n")
	} else {
		reqBuf.WriteString("Connection: close\r\n")
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(tlsConn, reqBuf.String()); err != nil {
		return 0, "l3_write_error", err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return 0, "l3_read_error", err.Error()
	}
	_ = resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return resp.StatusCode, "l3_rate_limited_429", "触发 HTTP 429 限流"
	}
	if !expected[resp.StatusCode] {
		if opts.L3WebSocket {
			return resp.StatusCode, "l3_ws_rejected", fmt.Sprintf("WS 握手状态码 %d 不在预期列表", resp.StatusCode)
		}
		return resp.StatusCode, "l3_status_mismatch", fmt.Sprintf("业务探测状态码 %d 不在预期列表", resp.StatusCode)
	}
	return resp.StatusCode, "", ""
}

func (v *cdnVerifier) probeCloudFrontL1(ctx context.Context, ip netip.Addr, port int, host string, timeout time.Duration) (colo string, latencyMS int64, failCode string, detail string) {
	host = hubproto.CleanHost(host)
	path := "/"
	method := http.MethodHead
	if host == "" || strings.EqualFold(host, "speed.cloudflare.com") || strings.EqualFold(host, "awscli.amazonaws.com") {
		host = "awscli.amazonaws.com"
		path = "/awscli-exe-linux-x86_64.zip"
		method = http.MethodHead
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	start := time.Now()
	rawConn, err := v.dialFn(pctx, target, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", 0, "timeout", "TCP 连接超时"
		}
		return "", 0, "connect_error", err.Error()
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(rawConn, v.tlsConfigFn(host))
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "x509") {
			return "", 0, "tls_cert_error", err.Error()
		}
		return "", 0, "tls_error", err.Error()
	}
	defer tlsConn.Close()
	reqStr := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfnat-hub-verify/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", method, path, host)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return "", 0, "http_write_error", err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: method})
	if err != nil {
		return "", 0, "http_read_error", err.Error()
	}
	_ = resp.Body.Close()
	latencyMS = time.Since(start).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", latencyMS, "http_status", fmt.Sprintf("CloudFront 状态码 %d", resp.StatusCode)
	}
	pops := resp.Header.Values("X-Amz-Cf-Pop")
	if len(pops) == 0 && resp.Header.Get("X-Amz-Cf-Id") == "" && !strings.Contains(strings.ToLower(resp.Header.Get("Via")), "cloudfront") {
		return "", latencyMS, "missing_cloudfront_header", "响应头缺少 X-Amz-Cf-Pop / X-Amz-Cf-Id"
	}
	for i := len(pops) - 1; i >= 0; i-- {
		val := strings.ToUpper(strings.TrimSpace(pops[i]))
		if len(val) >= 3 && isValidColoForProvider(hubproto.ProviderCloudFront, val[:3]) {
			colo = val[:3]
			break
		}
	}
	return colo, latencyMS, "", ""
}

func (v *cdnVerifier) probeGcoreL1(ctx context.Context, ip netip.Addr, port int, host string, timeout time.Duration) (colo string, latencyMS int64, failCode string, detail string) {
	host = hubproto.CleanHost(host)
	path := "/"
	if host == "" || strings.EqualFold(host, "speed.cloudflare.com") || strings.EqualFold(host, "assets.gcore.pro") {
		host = "assets.gcore.pro"
		path = "/assets/icons/shield-lock.svg"
	}
	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := net.JoinHostPort(ip.String(), strconv.Itoa(port))
	start := time.Now()
	rawConn, err := v.dialFn(pctx, target, timeout)
	if err != nil {
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			return "", 0, "timeout", "TCP 连接超时"
		}
		return "", 0, "connect_error", err.Error()
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(timeout))
	tlsConn := tls.Client(rawConn, v.tlsConfigFn(host))
	if err := tlsConn.HandshakeContext(pctx); err != nil {
		if strings.Contains(err.Error(), "certificate") || strings.Contains(err.Error(), "x509") {
			return "", 0, "tls_cert_error", err.Error()
		}
		return "", 0, "tls_error", err.Error()
	}
	defer tlsConn.Close()
	reqStr := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfnat-hub-verify/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", path, host)
	if _, err := io.WriteString(tlsConn, reqStr); err != nil {
		return "", 0, "http_write_error", err.Error()
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return "", 0, "http_read_error", err.Error()
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	_ = resp.Body.Close()
	latencyMS = time.Since(start).Milliseconds()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", latencyMS, "http_status", fmt.Sprintf("Gcore 状态码 %d", resp.StatusCode)
	}
	idFe := strings.TrimSpace(resp.Header.Get("X-Id-Fe"))
	if idFe == "" {
		idFe = strings.TrimSpace(resp.Header.Get("X-Id"))
	}
	if idFe == "" && resp.Header.Get("X-Id-Shield") == "" {
		return "", latencyMS, "missing_gcore_header", "响应头缺少 x-id-fe / x-id"
	}
	if idFe != "" {
		prefix := strings.ToUpper(strings.SplitN(idFe, "-", 2)[0])
		if isValidColoForProvider(hubproto.ProviderGcore, prefix) {
			colo = prefix
		}
	}
	return colo, latencyMS, "", ""
}

func (v *cdnVerifier) verifyOne(ctx context.Context, rawIP string, opts VerifyOptions) VerifyIPResult {
	provider := hubproto.NormalizeProvider(opts.Provider)
	res := VerifyIPResult{IP: rawIP, Port: opts.Port}
	addr, err := netip.ParseAddr(rawIP)
	if err != nil {
		res.Reason = "invalid_ip"
		res.Detail = err.Error()
		return res
	}
	addr = addr.Unmap()
	res.IP = addr.String()

	if provider == hubproto.ProviderCloudFront {
		res.Identity = IdentityOfficialCloudFront
		colo, lat, failCode, detail := v.probeCloudFrontL1(ctx, addr, opts.Port, opts.L2Host, opts.Timeout)
		if failCode != "" {
			res.Reason = failCode
			res.Detail = detail
			res.LatencyMS = lat
			return res
		}
		res.L1OK = true
		res.Colo = colo
		res.LatencyMS = lat
	} else if provider == hubproto.ProviderGcore {
		res.Identity = IdentityOfficialGcore
		colo, lat, failCode, detail := v.probeGcoreL1(ctx, addr, opts.Port, opts.L2Host, opts.Timeout)
		if failCode != "" {
			res.Reason = failCode
			res.Detail = detail
			res.LatencyMS = lat
			return res
		}
		res.L1OK = true
		res.Colo = colo
		res.LatencyMS = lat
	} else {
		res.Identity = ClassifyCFIdentity(addr)

		// L4 identity pre-filter (saves network round-trips when user only wants proxy or official).
		if opts.IdentityFilter == "proxy_only" && res.Identity != IdentityThirdPartyProxy {
			res.Reason = "filtered_official_cf"
			res.Detail = "官方 Cloudflare IP（已按「仅第三方反代」过滤）"
			return res
		}
		if opts.IdentityFilter == "official_only" && res.Identity != IdentityOfficialCF {
			res.Reason = "filtered_third_party_proxy"
			res.Detail = "第三方反代 IP（已按「仅官方 CF IP」过滤）"
			return res
		}

		// L1: Strict TLS + CF-Ray + Server: cloudflare + /cdn-cgi/trace (cloudflare.com).
		colo, lat, failCode, detail := v.probeTrace(ctx, addr, opts.Port, "cloudflare.com", opts.Timeout)
		if failCode != "" {
			res.Reason = failCode
			res.Detail = detail
			res.LatencyMS = lat
			return res
		}
		res.L1OK = true
		res.Colo = colo
		res.LatencyMS = lat

		// L2: Second independent CF host to reject single-site locked reverse proxies.
		if opts.L2SNI {
			l2Host := hubproto.CleanHost(opts.L2Host)
			if l2Host == "" || strings.EqualFold(l2Host, "cloudflare.com") {
				l2Host = "speed.cloudflare.com"
			}
			_, _, f2, d2 := v.probeTrace(ctx, addr, opts.Port, l2Host, opts.Timeout)
			if f2 != "" {
				res.Reason = "l2_sni_single_host"
				res.Detail = fmt.Sprintf("第二域名 %s 失败: %s (%s)", l2Host, f2, d2)
				return res
			}
			res.L2OK = true
		}
	}

	// L3: Optional custom domain + WebSocket handshake check.
	if hubproto.CleanHost(opts.L3Host) != "" {
		st, f3, d3 := v.probeL3(ctx, addr, opts.Port, opts)
		res.L3Status = st
		if f3 != "" {
			res.Reason = f3
			res.Detail = d3
			return res
		}
		res.L3OK = true
	}

	// Exclude colos (e.g. mainland China CloudFront PoPs).
	if opts.ExcludeColos != "" && res.Colo != "" {
		excluded := parseColoSet(provider, opts.ExcludeColos)
		if excluded[strings.ToUpper(res.Colo)] {
			res.Reason = "excluded_colo"
			res.Detail = fmt.Sprintf("机房 %s 在排除列表 %s", res.Colo, opts.ExcludeColos)
			return res
		}
	}

	// L4 Colo whitelist filter (for CF applied ONLY to third-party proxy IPs; for CloudFront/Gcore applied to all).
	if opts.ColoFilter != "" {
		allowed := parseColoSet(provider, opts.ColoFilter)
		if len(allowed) > 0 {
			if provider == hubproto.ProviderCloudflare && res.Identity == IdentityOfficialCF {
				res.Note = "官方Anycast跳过管理端Colo过滤"
			} else if !allowed[strings.ToUpper(res.Colo)] {
				res.Reason = "filtered_colo"
				res.Detail = fmt.Sprintf("机房 %s 不在允许列表 %s", res.Colo, opts.ColoFilter)
				return res
			}
		}
	}

	res.Passed = true
	return res
}

func (v *cdnVerifier) runBatch(ctx context.Context, profile string, rawIPs []string, opts VerifyOptions, onProgress func(checked, passed int)) VerifyReport {
	if opts.Port < 1 || opts.Port > 65535 {
		opts.Port = 443
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 15
	}
	if opts.Concurrency > 50 {
		opts.Concurrency = 50
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 4 * time.Second
	}

	ips := dedupIPList(rawIPs)
	report := VerifyReport{
		Profile:     profile,
		Port:        opts.Port,
		StartedAt:   nowISO(),
		Total:       len(ips),
		ColoCounts:  map[string]int{},
		FailReasons: map[string]int{},
		Results:     make([]VerifyIPResult, len(ips)),
		PassedIPs:   []string{},
	}

	if len(ips) > 0 {
		jobs := make(chan int, len(ips))
		for i := range ips {
			jobs <- i
		}
		close(jobs)

		workers := opts.Concurrency
		if workers > len(ips) {
			workers = len(ips)
		}
		var mu sync.Mutex
		var wg sync.WaitGroup
		checked := 0
		passed := 0
		for w := 0; w < workers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for idx := range jobs {
					if ctx.Err() != nil {
						return
					}
					res := v.verifyOne(ctx, ips[idx], opts)
					mu.Lock()
					report.Results[idx] = res
					checked++
					if res.Passed {
						passed++
					}
					cb := onProgress
					c, p := checked, passed
					mu.Unlock()
					if cb != nil {
						cb(c, p)
					}
				}
			}()
		}
		wg.Wait()
	}

	for _, res := range report.Results {
		if res.Passed {
			report.Passed++
			report.PassedIPs = append(report.PassedIPs, res.IP)
			if res.Identity == IdentityOfficialCF || res.Identity == IdentityOfficialCloudFront || res.Identity == IdentityOfficialGcore {
				report.OfficialCount++
			} else {
				report.ProxyCount++
			}
			if res.Colo != "" {
				report.ColoCounts[res.Colo]++
			}
		} else {
			report.Failed++
			reason := res.Reason
			if reason == "" {
				reason = "unknown"
			}
			report.FailReasons[reason]++
			if reason == "l3_rate_limited_429" {
				report.RateLimitedCount++
			}
		}
	}
	if report.Total > 0 && (report.RateLimitedCount >= 5 || report.RateLimitedCount*10 >= report.Total*3) {
		report.Warning = fmt.Sprintf("检测到 %d 个 IP 触发业务域名 HTTP 429 限流，建议调低并发数或稍后复验", report.RateLimitedCount)
	}
	report.FinishedAt = nowISO()
	return report
}

func parseTraceKV(body string) map[string]string {
	m := map[string]string{}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		k, val, ok := strings.Cut(line, "=")
		if ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	return m
}

func isValidColo(s string) bool {
	if len(s) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

func parseColoSet(provider, raw string) map[string]bool {
	out := map[string]bool{}
	for _, c := range strings.Split(normalizeColoListForProvider(provider, raw), ",") {
		if c != "" {
			out[c] = true
		}
	}
	return out
}

func parseExpectStatuses(raw string, isWS bool) map[int]bool {
	out := map[int]bool{}
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == ';' || r == '\t'
	}) {
		if code, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && code >= 100 && code <= 599 {
			out[code] = true
		}
	}
	if len(out) == 0 {
		if isWS {
			out[http.StatusSwitchingProtocols] = true
		} else {
			out[http.StatusOK] = true
		}
	}
	return out
}

func dedupIPList(raw []string) []string {
	seen := make(map[string]bool, len(raw))
	out := make([]string, 0, len(raw))
	for _, line := range raw {
		for _, part := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == ';'
		}) {
			s := strings.TrimSpace(part)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func formatTopColos(coloCounts map[string]int, limit int) string {
	if len(coloCounts) == 0 {
		return ""
	}
	type kv struct {
		k string
		v int
	}
	list := make([]kv, 0, len(coloCounts))
	for k, v := range coloCounts {
		list = append(list, kv{k: k, v: v})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].v != list[j].v {
			return list[i].v > list[j].v
		}
		return list[i].k < list[j].k
	})
	if limit > 0 && len(list) > limit {
		list = list[:limit]
	}
	parts := make([]string, 0, len(list))
	for _, item := range list {
		parts = append(parts, fmt.Sprintf("%s(%d)", item.k, item.v))
	}
	return strings.Join(parts, " ")
}

func readNonEmptyLines(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		s := strings.TrimSpace(line)
		if s != "" {
			out = append(out, s)
		}
	}
	return out, nil
}

// verifyManager serializes profile verification tasks independently from Shodan fetchMu.
type verifyJob struct {
	profile   string
	scheduled bool
}

type verifyManager struct {
	srv      *Server
	verifier *cdnVerifier
	wakeCh   chan struct{}

	mu      sync.Mutex
	queue   []verifyJob
	queued  map[string]bool
	running bool
	current string
	checked int
	total   int
	passed  int
	started string
}

func newVerifyManager(srv *Server) *verifyManager {
	return &verifyManager{
		srv:      srv,
		verifier: newCDNVerifier(),
		wakeCh:   make(chan struct{}, 1),
		queued:   map[string]bool{},
	}
}

func (vm *verifyManager) Start(stop <-chan struct{}) {
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-stop
		cancel()
	}()
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-vm.wakeCh:
				for {
					job, ok := vm.pop()
					if !ok {
						break
					}
					select {
					case <-stop:
						return
					default:
					}
					vm.runProfile(ctx, job.profile, job.scheduled)
				}
			}
		}
	}()
}

func (vm *verifyManager) Enqueue(profileName string, scheduled bool) bool {
	vm.mu.Lock()
	if vm.queued[profileName] || (vm.running && vm.current == profileName) {
		vm.mu.Unlock()
		return false
	}
	vm.queued[profileName] = true
	vm.queue = append(vm.queue, verifyJob{profile: profileName, scheduled: scheduled})
	vm.mu.Unlock()
	select {
	case vm.wakeCh <- struct{}{}:
	default:
	}
	return true
}

func (vm *verifyManager) pop() (verifyJob, bool) {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	if len(vm.queue) == 0 {
		return verifyJob{}, false
	}
	job := vm.queue[0]
	vm.queue = vm.queue[1:]
	delete(vm.queued, job.profile)
	vm.running = true
	vm.current = job.profile
	vm.checked = 0
	vm.total = 0
	vm.passed = 0
	vm.started = nowISO()
	return job, true
}

func (vm *verifyManager) LiveStatus() VerifyLiveStatus {
	vm.mu.Lock()
	defer vm.mu.Unlock()
	q := make([]string, 0, len(vm.queue))
	for _, j := range vm.queue {
		q = append(q, j.profile)
	}
	return VerifyLiveStatus{
		Running:   vm.running,
		Profile:   vm.current,
		Checked:   vm.checked,
		Total:     vm.total,
		Passed:    vm.passed,
		Queued:    q,
		StartedAt: vm.started,
	}
}

func (vm *verifyManager) runProfile(ctx context.Context, profileName string, scheduled bool) (VerifyReport, error) {
	defer func() {
		vm.mu.Lock()
		vm.running = false
		vm.current = ""
		vm.checked = 0
		vm.total = 0
		vm.passed = 0
		vm.started = ""
		vm.mu.Unlock()
	}()

	cfg := vm.srv.cfgStore.get()
	prof := cfg.Profiles[profileName]
	if prof == nil {
		return VerifyReport{}, fmt.Errorf("profile not found: %s", profileName)
	}
	rawPath := vm.srv.profileRawPath(profileName)
	dlPath := vm.srv.profileDownloadPath(profileName)
	rawIPs, err := readNonEmptyLines(rawPath)
	if err != nil || len(rawIPs) == 0 {
		// Upgrade compatibility: seed _raw.txt from existing shodan_ips_<slug>.txt if present.
		fallbackIPs, fErr := readNonEmptyLines(dlPath)
		if fErr != nil || len(fallbackIPs) == 0 {
			return VerifyReport{}, errors.New("未找到可验证的原始 IP 列表，请先获取一次 Shodan 数据")
		}
		rawIPs = fallbackIPs
		_ = os.WriteFile(rawPath, []byte(strings.Join(rawIPs, "\n")+"\n"), 0o600)
	}

	opts := verifyOptionsFromProfile(prof)
	vm.mu.Lock()
	vm.total = len(dedupIPList(rawIPs))
	vm.mu.Unlock()
	vm.srv.notifyAdminState()

	report := vm.verifier.runBatch(ctx, profileName, rawIPs, opts, func(checked, passed int) {
		vm.mu.Lock()
		vm.checked = checked
		vm.passed = passed
		vm.mu.Unlock()
		vm.srv.notifyAdminState()
	})

	// Zero-pass circuit breaker: never overwrite an existing non-empty list with 0 IPs.
	prevIPs, _ := readNonEmptyLines(dlPath)
	circuitOpen := len(report.PassedIPs) == 0 && len(prevIPs) > 0
	if circuitOpen {
		msg := "本次验证 0 通过（已触发零通过熔断，保留上次合格 IP 列表，未向节点推送空列表）"
		if report.Warning != "" {
			report.Warning = msg + "；" + report.Warning
		} else {
			report.Warning = msg
		}
	} else {
		text := ""
		if len(report.PassedIPs) > 0 {
			text = strings.Join(report.PassedIPs, "\n") + "\n"
		}
		tmp := dlPath + ".tmp"
		if err := os.WriteFile(tmp, []byte(text), 0o600); err == nil {
			_ = os.Rename(tmp, dlPath)
		}
	}

	_ = writeJSONAtomic(vm.srv.profileVerifyReportPath(profileName), report)

	topColos := formatTopColos(report.ColoCounts, 5)
	var shared bool
	_, _ = vm.srv.cfgStore.update(func(c *Config) error {
		p := c.Profiles[profileName]
		if p == nil {
			return nil
		}
		p.RawIPsCount = report.Total
		p.LastVerifyAt = report.FinishedAt
		p.LastVerifyRaw = report.Total
		p.LastVerifyPassed = report.Passed
		p.LastVerifyProxyCount = report.ProxyCount
		p.LastVerifyOfficialCount = report.OfficialCount
		p.LastVerifyTopColos = topColos
		p.LastVerifyWarning = report.Warning
		if !circuitOpen {
			p.UniqueIPsWritten = report.Passed
		}
		if scheduled && p.VerifyScheduleEnabled {
			hours := p.VerifyScheduleIntervalHours
			if hours <= 0 {
				hours = 24
			}
			p.NextVerifyRunAt = time.Now().Add(time.Duration(hours) * time.Hour).Format(time.RFC3339)
		}
		shared = p.NodeShareEnabled
		c.Profiles[profileName] = normalizeProfile(profileName, p)
		return nil
	})

	if circuitOpen {
		vm.srv.emitAdminAlert("warn", fmt.Sprintf("配置 %s CDN 预清洗 0 通过，已触发熔断保留旧列表", profileName))
	} else {
		vm.srv.emitAdminAlert("ok", fmt.Sprintf("配置 %s CDN 预清洗完成：%d → %d 通过", profileName, report.Total, report.Passed))
	}
	vm.srv.notifyAdminState()
	if !circuitOpen && vm.srv.hub != nil && shared {
		vm.srv.hub.BroadcastProfilesCatalog()
		vm.srv.hub.PushProfileIPsToSubscribers(profileName)
	}
	return report, nil
}

func (vm *verifyManager) RunAdHoc(ctx context.Context, rawIPs []string, opts VerifyOptions) VerifyReport {
	ips := dedupIPList(rawIPs)
	if len(ips) > maxAdHocVerifyIPs {
		ips = ips[:maxAdHocVerifyIPs]
	}
	return vm.verifier.runBatch(ctx, "ad-hoc", ips, opts, nil)
}

// HTTP handlers for CDN verification.

func (s *Server) handleVerifyProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	cfg := s.cfgStore.get()
	name := strings.TrimSpace(r.FormValue("profile_name"))
	if name == "" {
		name = cfg.ActiveProfile
	}
	if cfg.Profiles[name] == nil {
		s.flashRedirect(w, r, "配置不存在。", "/?tab=profiles")
		return
	}
	if !s.verifier.Enqueue(name, false) {
		s.flashRedirect(w, r, fmt.Sprintf("配置 %s 已在验证队列中或正在验证。", name), "/?tab=profiles")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("已将配置 %s 加入 CDN 能力验证队列（不消耗 Shodan 额度），请稍后刷新查看结果。", name), "/?tab=profiles")
}

func (s *Server) handleVerifyReport(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("profile_name"))
	cfg := s.cfgStore.get()
	if name == "" || cfg.Profiles[name] == nil {
		http.Error(w, `{"error":"profile not found"}`, http.StatusNotFound)
		return
	}
	data, err := os.ReadFile(s.profileVerifyReportPath(name))
	if err != nil {
		http.Error(w, `{"error":"report not found"}`, http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_, _ = w.Write(data)
}

func (s *Server) handleDownloadRaw(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.URL.Query().Get("profile_name"))
	cfg := s.cfgStore.get()
	if name == "" || cfg.Profiles[name] == nil {
		http.Error(w, "profile not found", http.StatusNotFound)
		return
	}
	slug := ProfileSlug(name)
	data, err := os.ReadFile(s.profileRawPath(name))
	if err != nil {
		data, err = os.ReadFile(s.profileDownloadPath(name))
		if err != nil {
			http.Error(w, "raw file not found", http.StatusNotFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="shodan_ips_%s_raw.txt"`, slug))
	_, _ = w.Write(data)
}

func (s *Server) handleVerifyAdHoc(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		IPs            string `json:"ips"`
		Provider       string `json:"provider"`
		Port           int    `json:"port"`
		L2SNI          bool   `json:"l2_sni"`
		L2Host         string `json:"l2_host"`
		L3Host         string `json:"l3_host"`
		L3Path         string `json:"l3_path"`
		L3WebSocket    bool   `json:"l3_websocket"`
		L3ExpectStatus string `json:"l3_expect_status"`
		IdentityFilter string `json:"identity_filter"`
		ColoFilter     string `json:"colo_filter"`
		ExcludeColos   string `json:"exclude_colos"`
		Concurrency    int    `json:"concurrency"`
		TimeoutSec     int    `json:"timeout_sec"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	if req.Port < 1 || req.Port > 65535 {
		req.Port = 443
	}
	if req.Concurrency <= 0 {
		req.Concurrency = 15
	}
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = 4
	} else if req.TimeoutSec > 15 {
		req.TimeoutSec = 15
	}
	report := s.verifier.RunAdHoc(r.Context(), []string{req.IPs}, VerifyOptions{
		Provider:       hubproto.NormalizeProvider(req.Provider),
		Port:           req.Port,
		L2SNI:          req.L2SNI,
		L2Host:         req.L2Host,
		L3Host:         req.L3Host,
		L3Path:         req.L3Path,
		L3WebSocket:    req.L3WebSocket,
		L3ExpectStatus: req.L3ExpectStatus,
		IdentityFilter: req.IdentityFilter,
		ColoFilter:     req.ColoFilter,
		ExcludeColos:   req.ExcludeColos,
		Concurrency:    req.Concurrency,
		Timeout:        time.Duration(req.TimeoutSec) * time.Second,
	})
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(report)
}
