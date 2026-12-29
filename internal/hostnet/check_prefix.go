package hostnet

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// CheckPrefix compares an IPv6 RA prefix (e.g. "2408:8256:e281:13f:1000::/68") against the
// active public global IPv6 addresses on iface using min(prefixlen, 64) bits.
// Returns "match", "mismatch", or "ignore".
func CheckPrefix(raCIDR, iface string) (string, error) {
	return CheckPrefixWithAddrs(raCIDR, func() ([]netip.Addr, error) {
		ifi, err := net.InterfaceByName(strings.TrimSpace(iface))
		if err != nil {
			return nil, err
		}
		rawAddrs, err := ifi.Addrs()
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(rawAddrs))
		for _, a := range rawAddrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet == nil {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			out = append(out, addr.Unmap())
		}
		return out, nil
	})
}

// CheckPrefixWithAddrs is the testable core of CheckPrefix.
func CheckPrefixWithAddrs(raCIDR string, listAddrs func() ([]netip.Addr, error)) (string, error) {
	raCIDR = strings.TrimSpace(raCIDR)
	if raCIDR == "" {
		return "ignore", nil
	}
	pfx, err := netip.ParsePrefix(raCIDR)
	if err != nil {
		return "ignore", fmt.Errorf("无效 IPv6 前缀 %q: %w", raCIDR, err)
	}
	if !IsPublicGlobalV6(pfx.Addr()) {
		return "ignore", nil
	}
	cmpBits := pfx.Bits()
	if cmpBits > 64 {
		cmpBits = 64
	}
	raNet := netip.PrefixFrom(pfx.Addr(), cmpBits).Masked()

	addrs, err := listAddrs()
	if err != nil {
		return "ignore", err
	}
	hasGlobal := false
	for _, a := range addrs {
		a = a.Unmap()
		if !IsPublicGlobalV6(a) {
			continue
		}
		hasGlobal = true
		if raNet.Contains(a) {
			return "match", nil
		}
	}
	if !hasGlobal {
		return "ignore", nil
	}
	return "mismatch", nil
}
