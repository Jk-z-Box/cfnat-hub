package hubproto

import (
	"net/netip"
	"strings"
)

// NormalizeIPOrCIDR trims and canonicalizes an IP address or CIDR prefix.
// Returns empty string for invalid entries.
func NormalizeIPOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		if p, err := netip.ParsePrefix(s); err == nil {
			return p.Masked().String()
		}
		return ""
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return ""
}

func parseAddrOrPrefix(value string) (isPrefix bool, addr netip.Addr, prefix netip.Prefix, ok bool) {
	value = strings.TrimSpace(value)
	if strings.Contains(value, "/") {
		p, err := netip.ParsePrefix(value)
		return true, netip.Addr{}, p.Masked(), err == nil
	}
	a, err := netip.ParseAddr(value)
	return false, a.Unmap(), netip.Prefix{}, err == nil
}

// EntriesOverlapOrCover reports whether item equals or is covered by high (IP or CIDR).
func EntriesOverlapOrCover(item, high string) bool {
	if item == "" || high == "" {
		return false
	}
	itemIsPrefix, itemAddr, itemPrefix, itemOK := parseAddrOrPrefix(item)
	highIsPrefix, highAddr, highPrefix, highOK := parseAddrOrPrefix(high)
	if !itemOK || !highOK {
		return strings.EqualFold(item, high)
	}
	if !itemIsPrefix && !highIsPrefix {
		return itemAddr == highAddr
	}
	if !itemIsPrefix && highIsPrefix {
		return highPrefix.Contains(itemAddr)
	}
	if itemIsPrefix && highIsPrefix {
		return highPrefix.Bits() <= itemPrefix.Bits() && highPrefix.Contains(itemPrefix.Addr())
	}
	return false
}

func normalizeValidList(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		norm := NormalizeIPOrCIDR(raw)
		if norm == "" {
			continue
		}
		if _, ok := seen[norm]; ok {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}

func filterCovered(items, higher []string) []string {
	if len(items) == 0 || len(higher) == 0 {
		return items
	}
	out := make([]string, 0, len(items))
	for _, item := range items {
		covered := false
		for _, h := range higher {
			if EntriesOverlapOrCover(item, h) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, item)
		}
	}
	return out
}

// NormalizeExclusiveThreeLists deduplicates and enforces strict IP/CIDR mutual exclusivity
// across blacklist, force_test, and exempt lists according to conflict policy.
// Default (blacklist_first / latest_wins): blacklist > force_test > exempt.
// exempt_first: exempt > blacklist > force_test.
func NormalizeExclusiveThreeLists(bl, ft, ex []string, policy string) (outBL, outFT, outEX []string) {
	outBL = normalizeValidList(bl)
	outFT = normalizeValidList(ft)
	outEX = normalizeValidList(ex)

	if NormalizeConflictPolicy(policy) == PolicyExemptFirst {
		outBL = filterCovered(outBL, outEX)
		higher := append(append([]string(nil), outEX...), outBL...)
		outFT = filterCovered(outFT, higher)
		return outBL, outFT, outEX
	}

	// Default matches original cfnat-linux semantics: blacklist > force_test > exempt.
	outFT = filterCovered(outFT, outBL)
	higher := append(append([]string(nil), outBL...), outFT...)
	outEX = filterCovered(outEX, higher)
	return outBL, outFT, outEX
}
