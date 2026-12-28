package scanner

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/gorilla/websocket"
)

const maxAllModeExpandedIPs = 200000

var (
	reCloudFrontPop = regexp.MustCompile(`^[A-Z]{3}`)
	reGcorePop      = regexp.MustCompile(`^[A-Z]{2,4}[0-9]{0,2}`)
)

// SpeedURLCheckResult describes the diagnostic result of testing a speedtest URL against an edge IP.
type SpeedURLCheckResult struct {
	OK              bool    `json:"ok"`
	URL             string  `json:"url"`
	Provider        string  `json:"provider"`
	TestedIP        string  `json:"tested_ip,omitempty"`
	Port            int     `json:"port,omitempty"`
	StatusCode      int     `json:"status_code,omitempty"`
	ContentLength   int64   `json:"content_length,omitempty"`
	CacheHeader     string  `json:"cache_header,omitempty"`
	ProviderMatched bool    `json:"provider_matched"`
	Pop             string  `json:"pop,omitempty"`
	SampleBytes     int64   `json:"sample_bytes,omitempty"`
	SampleMBps      float64 `json:"sample_mbps,omitempty"`
	ElapsedMS       int64   `json:"elapsed_ms,omitempty"`
	Error           string  `json:"error,omitempty"`
}

// parsePrefixesFromSource parses JSON CDN feeds (AWS CloudFront, Gcore, generic JSON array)
// or plaintext line-based CIDR/IP lists, filtering strictly by ipVersion (4 or 6).
func parsePrefixesFromSource(data []byte, provider string, ipVersion int) (prefixes []netip.Prefix, ignored int) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, 0
	}
	var rawTokens []string
	if trimmed[0] == '{' || trimmed[0] == '[' {
		rawTokens = extractJSONCIDRs(trimmed, provider, ipVersion)
	}
	if len(rawTokens) == 0 {
		// Fallback to plaintext line-based CIDR/IP parsing.
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
			rawTokens = append(rawTokens, strings.Fields(line)...)
		}
	}

	seen := make(map[netip.Prefix]struct{}, len(rawTokens))
	for _, field := range rawTokens {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		prefix, parseErr := netip.ParsePrefix(field)
		if parseErr != nil {
			addr, addrErr := netip.ParseAddr(field)
			if addrErr != nil {
				ignored++
				continue
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		if (ipVersion == 4) != prefix.Addr().Is4() {
			ignored++
			continue
		}
		prefix = prefix.Masked()
		if _, ok := seen[prefix]; !ok {
			seen[prefix] = struct{}{}
			prefixes = append(prefixes, prefix)
		}
	}
	return prefixes, ignored
}

func extractJSONCIDRs(data []byte, provider string, ipVersion int) []string {
	if data[0] == '[' {
		var list []string
		if json.Unmarshal(data, &list) == nil && len(list) > 0 {
			return list
		}
		return nil
	}

	var obj struct {
		// AWS CloudFront list-cloudfront-ips format: ONLY use GLOBAL list (ignore REGIONAL_EDGE).
		CloudFrontGlobal []string `json:"CLOUDFRONT_GLOBAL_IP_LIST"`
		// Gcore public-ip-list format.
		Addresses   []string `json:"addresses"`
		AddressesV6 []string `json:"addresses_v6"`
		// AWS ip-ranges.json format.
		Prefixes []struct {
			IPPrefix string `json:"ip_prefix"`
			Service  string `json:"service"`
			Region   string `json:"region"`
		} `json:"prefixes"`
		IPv6Prefixes []struct {
			IPv6Prefix string `json:"ipv6_prefix"`
			Service    string `json:"service"`
			Region     string `json:"region"`
		} `json:"ipv6_prefixes"`
	}
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil
	}

	// 1. AWS CloudFront tools/list-cloudfront-ips
	if len(obj.CloudFrontGlobal) > 0 {
		return obj.CloudFrontGlobal
	}
	// 2. Gcore api.gcore.com/cdn/public-ip-list
	if len(obj.Addresses) > 0 || len(obj.AddressesV6) > 0 {
		if ipVersion == 6 {
			return obj.AddressesV6
		}
		return obj.Addresses
	}
	// 3. AWS ip-ranges.json
	if len(obj.Prefixes) > 0 || len(obj.IPv6Prefixes) > 0 {
		wantCF := hubproto.IsCloudFrontProvider(provider)
		var out []string
		if ipVersion == 6 {
			for _, item := range obj.IPv6Prefixes {
				if item.IPv6Prefix == "" {
					continue
				}
				if wantCF && strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.Region)), "eusc-") {
					continue
				}
				if !wantCF || strings.EqualFold(item.Service, "CLOUDFRONT") {
					out = append(out, item.IPv6Prefix)
				}
			}
		} else {
			for _, item := range obj.Prefixes {
				if item.IPPrefix == "" {
					continue
				}
				if wantCF && strings.HasPrefix(strings.ToLower(strings.TrimSpace(item.Region)), "eusc-") {
					continue
				}
				if !wantCF || strings.EqualFold(item.Service, "CLOUDFRONT") {
					out = append(out, item.IPPrefix)
				}
			}
		}
		return out
	}
	return nil
}

// countPrefixHostsCapped returns total hosts across prefixes, capped at capVal to avoid overflow.
func countPrefixHostsCapped(prefixes []netip.Prefix, capVal int) int {
	total := 0
	for _, p := range prefixes {
		hostBits := p.Addr().BitLen() - p.Bits()
		if hostBits >= 30 {
			return capVal
		}
		add := 1 << hostBits
		if total+add >= capVal {
			return capVal
		}
		total += add
	}
	return total
}

// generateCandidatesWithOptions applies user-configurable sampling mode, subnet granularity,
// per-subnet sample count, unlimited toggle, and OOM safety caps.
func generateCandidatesWithOptions(prefixes []netip.Prefix, cfg config.Config, logger *slog.Logger) ([]netip.Addr, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("无候选网段")
	}
	mode := config.NormalizeSampleMode(cfg.IPSampleMode, cfg.Provider)
	subnetBits := cfg.SampleSubnetBits
	if cfg.IPVersion == 6 {
		if subnetBits < 32 || subnetBits > 64 {
			subnetBits = 48
		}
	} else {
		if subnetBits < 16 || subnetBits > 32 {
			subnetBits = 24
		}
	}
	perSubnet := cfg.SubnetSampleCount
	if perSubnet < 1 {
		perSubnet = 1
	}
	unlimited := cfg.ScanUnlimitedCandidates
	limit := cfg.MaxCandidates
	if limit < 1 {
		limit = 2000
	}

	switch mode {
	case "all":
		capLimit := limit
		if unlimited {
			capLimit = maxAllModeExpandedIPs
		}
		if countPrefixHostsCapped(prefixes, capLimit+1) <= capLimit {
			return enumerateAllHosts(prefixes, cfg.RandomIPs, capLimit), nil
		}
		if unlimited && logger != nil {
			logger.Warn("完整 IP 展开超过安全上限，已按子网均匀采样截断；超大网段建议使用 per_subnet 模式", "cap", maxAllModeExpandedIPs)
		}
		fallbackBits := 24
		if cfg.IPVersion == 6 {
			fallbackBits = 48
		}
		return generateSubnetCandidates(prefixes, fallbackBits, 1, capLimit, false, cfg.RandomIPs)

	case "per_subnet":
		return generateSubnetCandidates(prefixes, subnetBits, perSubnet, limit, unlimited, cfg.RandomIPs)

	default: // "prefix_balanced"
		hostCap := limit
		if unlimited {
			hostCap = maxAllModeExpandedIPs
		}
		if countPrefixHostsCapped(prefixes, hostCap+1) <= hostCap {
			return enumerateAllHosts(prefixes, cfg.RandomIPs, hostCap), nil
		}
		if unlimited {
			if logger != nil {
				logger.Warn("prefix_balanced 不限上限展开超过安全上限，已回退为按子网均匀采样", "cap", maxAllModeExpandedIPs)
			}
			fallbackBits := 24
			if cfg.IPVersion == 6 {
				fallbackBits = 48
			}
			return generateSubnetCandidates(prefixes, fallbackBits, 1, maxAllModeExpandedIPs, false, cfg.RandomIPs)
		}
		return generateCandidates(prefixes, cfg.RandomIPs, limit)
	}
}

func enumerateAllHosts(prefixes []netip.Prefix, random bool, limit int) []netip.Addr {
	result := make([]netip.Addr, 0, min(limit, 1024))
	seen := make(map[netip.Addr]struct{})
	for _, p := range prefixes {
		p = p.Masked()
		for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				result = append(result, ip)
				if limit > 0 && len(result) >= limit {
					goto done
				}
			}
			if !ip.IsValid() {
				break
			}
		}
	}
done:
	if random && len(result) > 1 {
		rng := rand.New(rand.NewSource(time.Now().UnixNano()))
		rng.Shuffle(len(result), func(i, j int) {
			result[i], result[j] = result[j], result[i]
		})
	}
	return result
}

// generateSubnetCandidates splits IPv4 prefixes larger than /subnetBits into unique /subnetBits blocks
// and IPv6 prefixes larger than /ipv6Bits (default /48, valid /32–/64) into unique /ipv6Bits blocks
// using overflow-safe 128-bit arithmetic, optionally shuffles them, and samples up to perSubnet unique IPs per block.
func generateSubnetCandidates(prefixes []netip.Prefix, subnetBits, perSubnet, limit int, unlimited, random bool) ([]netip.Addr, error) {
	if len(prefixes) == 0 {
		return nil, errors.New("无候选网段")
	}
	v4Bits := subnetBits
	if v4Bits < 16 || v4Bits > 32 {
		v4Bits = 24
	}
	v6Bits := subnetBits
	if v6Bits < 32 || v6Bits > 64 {
		v6Bits = 48
	}
	if perSubnet < 1 {
		perSubnet = 1
	}
	capLimit := limit
	if unlimited {
		capLimit = maxAllModeExpandedIPs
	} else if capLimit < 1 {
		capLimit = 2000
	}

	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
	seenSub := make(map[netip.Prefix]struct{}, len(prefixes))
	subnets := make([]netip.Prefix, 0, len(prefixes))
	for _, raw := range prefixes {
		p := raw.Masked()
		if p.Addr().Is4() && p.Bits() < v4Bits {
			shift := v4Bits - p.Bits()
			count := uint64(1) << shift
			base4 := p.Addr().As4()
			baseU32 := binary.BigEndian.Uint32(base4[:])
			step := uint32(1) << (32 - v4Bits)
			for k := uint64(0); k < count; k++ {
				var b [4]byte
				binary.BigEndian.PutUint32(b[:], baseU32+uint32(k)*step)
				sub := netip.PrefixFrom(netip.AddrFrom4(b), v4Bits)
				if _, ok := seenSub[sub]; !ok {
					seenSub[sub] = struct{}{}
					subnets = append(subnets, sub)
					if len(subnets) >= maxAllModeExpandedIPs {
						break
					}
				}
			}
		} else if p.Addr().Is6() && p.Bits() < v6Bits {
			shift := v6Bits - p.Bits()
			b16 := p.Addr().As16()
			hi := binary.BigEndian.Uint64(b16[:8])
			lo := binary.BigEndian.Uint64(b16[8:])
			stepShift := 64 - v6Bits // v6Bits is in 32..64, so stepShift is 0..32
			stepHi := uint64(1) << stepShift
			if shift <= 18 && len(subnets)+(1<<shift) <= maxAllModeExpandedIPs {
				count := uint64(1) << shift
				for k := uint64(0); k < count; k++ {
					var out [16]byte
					binary.BigEndian.PutUint64(out[:8], hi+k*stepHi)
					binary.BigEndian.PutUint64(out[8:], lo)
					sub := netip.PrefixFrom(netip.AddrFrom16(out), v6Bits)
					if _, ok := seenSub[sub]; !ok {
						seenSub[sub] = struct{}{}
						subnets = append(subnets, sub)
						if len(subnets) >= maxAllModeExpandedIPs {
							break
						}
					}
				}
			} else {
				// Huge IPv6 prefix: sample unique /v6Bits blocks safely without exhausting memory.
				budget := min(capLimit, maxAllModeExpandedIPs-len(subnets))
				if budget < 1 {
					break
				}
				var maxIdxHi uint64
				if shift >= 64 {
					maxIdxHi = ^uint64(0)
				} else {
					maxIdxHi = (uint64(1) << shift) - 1
				}
				for added := 0; added < budget; {
					k := rng.Uint64() & maxIdxHi
					var out [16]byte
					binary.BigEndian.PutUint64(out[:8], hi+k*stepHi)
					binary.BigEndian.PutUint64(out[8:], lo)
					sub := netip.PrefixFrom(netip.AddrFrom16(out), v6Bits)
					if _, ok := seenSub[sub]; ok {
						continue
					}
					seenSub[sub] = struct{}{}
					subnets = append(subnets, sub)
					added++
				}
			}
		} else {
			if _, ok := seenSub[p]; !ok {
				seenSub[p] = struct{}{}
				subnets = append(subnets, p)
			}
		}
		if len(subnets) >= maxAllModeExpandedIPs {
			break
		}
	}

	if len(subnets) == 0 {
		return nil, errors.New("无候选子网")
	}

	if random && len(subnets) > 1 {
		rng.Shuffle(len(subnets), func(i, j int) {
			subnets[i], subnets[j] = subnets[j], subnets[i]
		})
	}

	result := make([]netip.Addr, 0, min(len(subnets)*perSubnet, capLimit))
	seenIP := make(map[netip.Addr]struct{}, min(len(subnets)*perSubnet, capLimit))

	// Round-robin across shuffled subnets guarantees maximum unique subnet coverage when capLimit < len(subnets)*perSubnet.
	for round := 0; round < perSubnet && len(result) < capLimit; round++ {
		added := 0
		for _, sub := range subnets {
			if len(result) >= capLimit {
				break
			}
			// Tiny prefix (e.g. /32 or /31) cannot yield more unique hosts than its size.
			if hostBits := sub.Addr().BitLen() - sub.Bits(); hostBits < 8 && (1<<hostBits) <= round {
				continue
			}
			var ip netip.Addr
			var err error
			for attempt := 0; attempt < 6; attempt++ {
				if random {
					ip, err = randomAddr(sub)
				} else {
					ip, err = nthAddrInPrefix(sub, round+attempt)
				}
				if err != nil {
					break
				}
				if _, dup := seenIP[ip]; !dup {
					seenIP[ip] = struct{}{}
					result = append(result, ip)
					added++
					break
				}
			}
		}
		if added == 0 {
			break
		}
	}

	if len(result) == 0 {
		return nil, errors.New("子网采样未生成候选 IP")
	}
	if random && len(result) > 1 {
		rng.Shuffle(len(result), func(i, j int) {
			result[i], result[j] = result[j], result[i]
		})
	}
	return result, nil
}

func nthAddrInPrefix(p netip.Prefix, idx int) (netip.Addr, error) {
	p = p.Masked()
	if p.Addr().Is4() {
		base4 := p.Addr().As4()
		baseU32 := binary.BigEndian.Uint32(base4[:])
		hostBits := 32 - p.Bits()
		if hostBits == 0 {
			return p.Addr(), nil
		}
		total := uint64(1) << hostBits
		offset := uint64(idx)
		if hostBits >= 2 {
			offset = 1 + (offset % (total - 2))
		} else {
			offset = offset % total
		}
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], baseU32+uint32(offset))
		return netip.AddrFrom4(b), nil
	}
	ip := p.Addr()
	if p.Bits() <= 126 {
		if next := ip.Next(); next.IsValid() && p.Contains(next) {
			ip = next
		}
	}
	for i := 0; i < idx; i++ {
		next := ip.Next()
		if !next.IsValid() || !p.Contains(next) {
			break
		}
		ip = next
	}
	return ip, nil
}

// generateCandidatesSmart handles:
// 1. Exhaustive enumeration + Fisher-Yates shuffle when total hosts <= limit (e.g. Gcore 970 /32 IPs).
// 2. Stratified /24 weighted sampling for CloudFront large CIDRs (/15, /16) so Asian /24s aren't starved.
// 3. Standard round-robin random / sequential sampling otherwise.
func generateCandidatesSmart(prefixes []netip.Prefix, random bool, limit int, provider string) ([]netip.Addr, error) {
	if len(prefixes) == 0 || limit < 1 {
		return nil, errors.New("无候选网段")
	}

	// Fast path: exhaustive coverage when all unique hosts fit within limit.
	if countPrefixHostsCapped(prefixes, limit+1) <= limit {
		result := make([]netip.Addr, 0, limit)
		seen := make(map[netip.Addr]struct{}, limit)
		for _, p := range prefixes {
			for ip := p.Addr(); p.Contains(ip); ip = ip.Next() {
				if _, ok := seen[ip]; !ok {
					seen[ip] = struct{}{}
					result = append(result, ip)
				}
				if !ip.IsValid() {
					break
				}
			}
		}
		if random && len(result) > 1 {
			rng := rand.New(rand.NewSource(time.Now().UnixNano()))
			rng.Shuffle(len(result), func(i, j int) {
				result[i], result[j] = result[j], result[i]
			})
		}
		return result, nil
	}

	// Stratified /24 weighted sampling for AWS CloudFront so /15 & /16 blocks get fair /24 spread.
	if random && hubproto.IsCloudFrontProvider(provider) {
		return generateWeightedCandidates(prefixes, limit)
	}

	return generateCandidates(prefixes, random, limit)
}

func generateWeightedCandidates(prefixes []netip.Prefix, limit int) ([]netip.Addr, error) {
	weights := make([]int, len(prefixes))
	totalWeight := 0
	for i, p := range prefixes {
		w := 1
		if p.Addr().Is4() && p.Bits() < 24 {
			slash24s := float64(uint64(1) << (24 - p.Bits()))
			w = int(math.Round(math.Log2(slash24s))) + 1
			if w < 1 {
				w = 1
			}
			if w > 16 {
				w = 16
			}
		} else if p.Addr().Is6() && p.Bits() < 48 {
			w = 4
		}
		weights[i] = w
		totalWeight += w
	}

	result := make([]netip.Addr, 0, limit)
	seen := make(map[netip.Addr]struct{}, limit)
	// First pass: guarantee prefix diversity by trying each prefix proportional to its weight.
	for round := 0; len(result) < limit && round < 20; round++ {
		added := 0
		for i, p := range prefixes {
			quota := weights[i]
			if round > 0 {
				quota = max(1, quota/2)
			}
			for q := 0; q < quota && len(result) < limit; q++ {
				ip, err := randomAddr(p)
				if err != nil {
					return nil, err
				}
				if _, ok := seen[ip]; !ok {
					seen[ip] = struct{}{}
					result = append(result, ip)
					added++
				}
			}
		}
		if added == 0 && totalWeight > 0 {
			break
		}
	}
	return result, nil
}

// preferredProbeMethod picks HEAD for CloudFront binary/static assets to avoid downloading megabytes during health probes.
func preferredProbeMethod(provider string, u *url.URL) string {
	if u == nil {
		return http.MethodGet
	}
	if hubproto.IsCloudFrontProvider(provider) {
		lp := strings.ToLower(u.Path)
		if strings.HasSuffix(lp, ".zip") || strings.HasSuffix(lp, ".bin") || strings.HasSuffix(lp, ".test") ||
			strings.HasSuffix(lp, ".tar.gz") || strings.EqualFold(u.Hostname(), "awscli.amazonaws.com") {
			return http.MethodHead
		}
	}
	return http.MethodGet
}

// extractPopFromResponse extracts a normalized uppercase PoP/colo identifier for provider.
// For AWS CloudFront, it reads the LAST value of X-Amz-Cf-Pop to handle double-header endpoints.
func extractPopFromResponse(provider string, headers http.Header, body string) string {
	p := hubproto.NormalizeProvider(provider)
	switch p {
	case hubproto.ProviderCloudFront, hubproto.ProviderCloudFrontV6:
		vals := headers.Values("X-Amz-Cf-Pop")
		for i := len(vals) - 1; i >= 0; i-- {
			v := strings.ToUpper(strings.TrimSpace(vals[i]))
			if m := reCloudFrontPop.FindString(v); m != "" {
				return m
			}
		}
		return ""
	case hubproto.ProviderGcore:
		for _, hdr := range []string{"X-Id-Fe", "X-Id"} {
			v := strings.TrimSpace(headers.Get(hdr))
			if v == "" {
				continue
			}
			first := strings.ToUpper(strings.SplitN(v, "-", 2)[0])
			if m := reGcorePop.FindString(first); m != "" {
				return m
			}
		}
		return ""
	default:
		if body != "" {
			if c := strings.ToUpper(strings.TrimSpace(traceValue(body, "colo"))); c != "" {
				return c
			}
		}
		if ray := strings.TrimSpace(headers.Get("CF-Ray")); ray != "" {
			if idx := strings.LastIndex(ray, "-"); idx >= 0 && idx+1 < len(ray) {
				code := strings.ToUpper(ray[idx+1:])
				if reCloudFrontPop.MatchString(code) && len(code) == 3 {
					return code
				}
			}
		}
		return ""
	}
}

// verifyCDNIdentity enforces provider response header checks so hijacked/non-CDN/isolated IPs are rejected.
func verifyCDNIdentity(provider string, headers http.Header) error {
	switch hubproto.NormalizeProvider(provider) {
	case hubproto.ProviderCloudFront, hubproto.ProviderCloudFrontV6:
		if len(headers.Values("X-Amz-Cf-Pop")) > 0 || headers.Get("X-Amz-Cf-Id") != "" {
			return nil
		}
		if strings.Contains(strings.ToLower(headers.Get("Via")), "cloudfront") {
			return nil
		}
		return probeError("cdn_identity", errors.New("响应头缺少 X-Amz-Cf-Pop / X-Amz-Cf-Id，非 CloudFront 边缘节点"))
	case hubproto.ProviderGcore:
		if headers.Get("X-Id-Fe") != "" || headers.Get("X-Id") != "" || headers.Get("X-Id-Shield") != "" {
			return nil
		}
		return probeError("cdn_identity", errors.New("响应头缺少 x-id-fe / x-id，非 Gcore CDN 边缘节点"))
	default:
		return nil
	}
}

func (s *Scanner) checkColoFilters(colo string) error {
	colo = strings.ToUpper(strings.TrimSpace(colo))
	if len(s.cfg.ExcludeColos) > 0 && colo != "" && contains(s.cfg.ExcludeColos, colo) {
		return probeError("colo_excluded", fmt.Errorf("数据中心 %q 在排除列表中", colo))
	}
	if len(s.cfg.Colos) > 0 {
		if !contains(s.cfg.Colos, colo) {
			return probeError("colo", fmt.Errorf("数据中心 %q 不在允许列表", colo))
		}
	}
	return nil
}

// TestSpeedURL probes a speed test URL via a sample edge IP using a bounded 64 KiB Range request.
func (s *Scanner) TestSpeedURL(ctx context.Context, rawURL string, sampleIP netip.Addr) SpeedURLCheckResult {
	provider := hubproto.NormalizeProvider(s.cfg.Provider)
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		rawURL = strings.TrimSpace(s.cfg.SpeedTest.URL)
	}
	res := SpeedURLCheckResult{
		URL:      rawURL,
		Provider: provider,
		Port:     s.cfg.TargetPort,
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") {
		res.Error = "无效的测速 URL（需为 http/https/ws/wss）"
		return res
	}
	// If no IP was supplied, try picking a reachable one from configured IP sources.
	if !sampleIP.IsValid() {
		prefixes, perr := s.readPrefixes(ctx)
		if perr != nil {
			res.Error = "无法读取 IP 源用于校验: " + perr.Error()
			return res
		}
		sampleLimit := min(30, max(10, s.cfg.MaxCandidates))
		if hubproto.IsIPv6Provider(provider) {
			sampleLimit = 120
		}
		cands, cerr := generateCandidatesSmart(prefixes, true, sampleLimit, provider)
		if cerr != nil || len(cands) == 0 {
			res.Error = "IP 源中没有可用候选 IP"
			return res
		}
		ranked, _ := s.rankTCP(ctx, cands)
		if len(ranked) > 0 {
			sampleIP = ranked[0].IP
		} else if hubproto.IsIPv6Provider(provider) {
			if addrs, derr := net.DefaultResolver.LookupNetIP(ctx, "ip6", u.Hostname()); derr == nil && len(addrs) > 0 {
				sampleIP = addrs[0]
			}
		}
		if !sampleIP.IsValid() {
			res.Error = "候选 IP 均无法建立 TCP 连接"
			return res
		}
	}
	res.TestedIP = sampleIP.String()

	port := u.Port()
	if port == "" {
		if u.Scheme == "https" || u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	targetAddr := net.JoinHostPort(sampleIP.String(), port)

	timeout := s.cfg.DialTimeout.Value()
	if timeout < 4*time.Second {
		timeout = 4 * time.Second
	}
	checkCtx, cancel := context.WithTimeout(ctx, timeout+4*time.Second)
	defer cancel()

	// Test WebSocket speedtest endpoints via an actual WS upgrade instead of plain HTTP GET (avoids HTTP 426).
	if strings.EqualFold(u.Scheme, "ws") || strings.EqualFold(u.Scheme, "wss") || strings.EqualFold(strings.TrimSpace(s.cfg.SpeedTest.Mode), "ws") {
		wsURL := *u
		switch strings.ToLower(wsURL.Scheme) {
		case "https":
			wsURL.Scheme = "wss"
		case "http":
			wsURL.Scheme = "ws"
		}
		dialer := websocket.Dialer{
			HandshakeTimeout:  timeout,
			EnableCompression: false,
			TLSClientConfig:   &tls.Config{ServerName: wsURL.Hostname(), InsecureSkipVerify: s.cfg.InsecureSkipVerify}, // #nosec G402: opt-in
			NetDialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
				d := net.Dialer{Timeout: timeout}
				return d.DialContext(dctx, network, targetAddr)
			},
		}
		hdr := http.Header{}
		hdr.Set("User-Agent", browserSpeedUserAgent)
		hdr.Set("X-Speed-Flow", "credit")
		if tok := strings.TrimSpace(s.cfg.SpeedTest.Token); tok != "" {
			hdr.Set("X-Speed-Token", tok)
		}
		started := time.Now()
		conn, resp, err := dialer.DialContext(checkCtx, wsURL.String(), hdr)
		if resp != nil {
			res.StatusCode = resp.StatusCode
			res.Pop = extractPopFromResponse(provider, resp.Header, "")
			if xcache := resp.Header.Get("X-Cache"); xcache != "" {
				res.CacheHeader = xcache
			} else if c := resp.Header.Get("Cache"); c != "" {
				res.CacheHeader = c
			} else if cf := resp.Header.Get("CF-Cache-Status"); cf != "" {
				res.CacheHeader = cf
			}
			switch {
			case hubproto.IsCloudFrontProvider(provider), provider == hubproto.ProviderGcore:
				res.ProviderMatched = verifyCDNIdentity(provider, resp.Header) == nil
			default:
				res.ProviderMatched = resp.Header.Get("CF-Ray") != "" || strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare")
			}
		}
		if err != nil {
			res.ElapsedMS = time.Since(started).Milliseconds()
			if resp != nil {
				res.Error = fmt.Sprintf("WS 握手失败（HTTP %d）: %v", resp.StatusCode, err)
			} else {
				res.Error = fmt.Sprintf("WS 握手失败: %v", err)
			}
			return res
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		readStart := time.Now()
		const sampleTarget = int64(64 * 1024)
		var total int64
		for total < sampleTarget {
			_, msg, rErr := conn.ReadMessage()
			if len(msg) > 0 {
				total += int64(len(msg))
			}
			if rErr != nil {
				if total == 0 && !websocket.IsCloseError(rErr, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					res.Error = fmt.Sprintf("WS 读取数据失败: %v", rErr)
				}
				break
			}
		}
		readDur := time.Since(readStart).Seconds()
		res.SampleBytes = total
		res.ElapsedMS = time.Since(started).Milliseconds()
		if readDur > 0 && total > 0 {
			res.SampleMBps = math.Round((float64(total)/1000/1000/readDur)*100) / 100
		}
		res.OK = total > 0 && res.ProviderMatched
		if !res.ProviderMatched && res.Error == "" {
			res.Error = fmt.Sprintf("WS 握手成功但响应头不匹配 %s CDN 特征", hubproto.ProviderDisplayName(provider))
		} else if total == 0 && res.Error == "" {
			res.Error = "WS 未收到测速数据"
		}
		return res
	}

	httpURL := *u
	if httpURL.Scheme == "ws" {
		httpURL.Scheme = "http"
	} else if httpURL.Scheme == "wss" {
		httpURL.Scheme = "https"
	}

	dialer := &net.Dialer{Timeout: timeout}
	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, targetAddr)
		},
		TLSClientConfig:     &tls.Config{ServerName: httpURL.Hostname(), InsecureSkipVerify: s.cfg.InsecureSkipVerify}, // #nosec G402: opt-in
		TLSHandshakeTimeout: timeout,
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Hostname(), httpURL.Hostname()) {
				return fmt.Errorf("检测到跨域名重定向至 %s，已阻止", req.URL.Hostname())
			}
			if len(via) >= 3 {
				return errors.New("重定向次数过多")
			}
			return nil
		},
	}

	req, err := http.NewRequestWithContext(checkCtx, http.MethodGet, httpURL.String(), nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", browserSpeedUserAgent)
	req.Header.Set("Range", "bytes=0-65535")
	if tok := strings.TrimSpace(s.cfg.SpeedTest.Token); tok != "" {
		req.Header.Set("X-Speed-Token", tok)
	}

	started := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		res.ElapsedMS = time.Since(started).Milliseconds()
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()

	res.StatusCode = resp.StatusCode
	res.Pop = extractPopFromResponse(provider, resp.Header, "")
	if xcache := resp.Header.Get("X-Cache"); xcache != "" {
		res.CacheHeader = xcache
	} else if c := resp.Header.Get("Cache"); c != "" {
		res.CacheHeader = c
	} else if cf := resp.Header.Get("CF-Cache-Status"); cf != "" {
		res.CacheHeader = cf
	}
	if cr := resp.Header.Get("Content-Range"); cr != "" {
		if idx := strings.LastIndex(cr, "/"); idx >= 0 && idx+1 < len(cr) {
			_, _ = fmt.Sscanf(cr[idx+1:], "%d", &res.ContentLength)
		}
	} else if resp.ContentLength > 0 {
		res.ContentLength = resp.ContentLength
	}

	switch {
	case hubproto.IsCloudFrontProvider(provider), provider == hubproto.ProviderGcore:
		res.ProviderMatched = verifyCDNIdentity(provider, resp.Header) == nil
	default:
		res.ProviderMatched = resp.Header.Get("CF-Ray") != "" || strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare")
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.ElapsedMS = time.Since(started).Milliseconds()
		res.Error = fmt.Sprintf("HTTP 状态码 %d（期望 200/206）", resp.StatusCode)
		return res
	}

	readStart := time.Now()
	n, _ := io.Copy(io.Discard, io.LimitReader(resp.Body, 64*1024))
	readDur := time.Since(readStart).Seconds()
	res.SampleBytes = n
	res.ElapsedMS = time.Since(started).Milliseconds()
	if readDur > 0 && n > 0 {
		res.SampleMBps = math.Round((float64(n)/1000/1000/readDur)*100) / 100
	}
	res.OK = n > 0 && res.ProviderMatched
	if !res.ProviderMatched {
		res.Error = fmt.Sprintf("请求成功但响应头不匹配 %s CDN 特征", hubproto.ProviderDisplayName(provider))
	} else if n == 0 {
		res.Error = "响应体为空"
	}
	return res
}
