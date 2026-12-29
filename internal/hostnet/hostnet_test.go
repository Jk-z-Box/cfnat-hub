package hostnet

import (
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func mustWrite(t *testing.T, root, abs, content string) {
	t.Helper()
	full := filepath.Join(root, strings.TrimPrefix(abs, "/"))
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0644); err != nil {
		t.Fatal(err)
	}
}

func makeFakeDeps(root string, bins map[string]bool, activeSvcs map[string]bool, ifaces []NetIfaceSnapshot) ProbeDeps {
	return ProbeDeps{
		RootDir: root,
		LookPath: func(file string) (string, error) {
			if bins[file] {
				return "/usr/sbin/" + file, nil
			}
			return "", errors.New("not found")
		},
		RunCmd: func(name string, args ...string) ([]byte, error) {
			if name == "systemctl" && len(args) == 2 && args[0] == "is-active" {
				if activeSvcs[args[1]] {
					return []byte("active\n"), nil
				}
				return []byte("inactive\n"), errors.New("inactive")
			}
			return nil, errors.New("unsupported")
		},
		Interfaces: func() ([]NetIfaceSnapshot, error) {
			return ifaces, nil
		},
		Geteuid:    func() int { return 0 },
		BinaryPath: "/usr/local/bin/cfnat",
	}
}

func defaultRouteV4(iface string) string {
	return "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		iface + "\t00000000\t010AA8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n"
}

func defaultRouteV6(iface string) string {
	return "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe80000000000000be2411fffeddef2c 000003ea 00000001 00000000 00000003 " + iface + "\n"
}

func TestValidateIfaceName(t *testing.T) {
	if err := ValidateIfaceName("ens18"); err != nil {
		t.Fatalf("expected ens18 valid, got %v", err)
	}
	for _, bad := range []string{"", "lo", "tailscale0", "docker0", "br-1234", "vethabc", "wg0", "eth0;id", "../etc", "eth0 $(id)"} {
		if err := ValidateIfaceName(bad); err == nil {
			t.Fatalf("expected %q to be rejected", bad)
		}
	}
}

func TestCheckPrefixWithAddrs(t *testing.T) {
	addrs := []netip.Addr{
		netip.MustParseAddr("fe80::be24:11ff:fe98:fdd4"),
		netip.MustParseAddr("fd7a:115c:a1e0::9a38:b518"),
		netip.MustParseAddr("2408:8256:e281:13f:16d3::5be"),
	}
	list := func() ([]netip.Addr, error) { return addrs, nil }

	// /68 RA vs /128 DHCPv6 addr sharing /64 prefix must match.
	res, err := CheckPrefixWithAddrs("2408:8256:e281:13f:1000::/68", list)
	if err != nil || res != "match" {
		t.Fatalf("expected match, got %q err=%v", res, err)
	}
	// Different /64 must mismatch.
	res, err = CheckPrefixWithAddrs("2408:8256:e281:9999:1000::/68", list)
	if err != nil || res != "mismatch" {
		t.Fatalf("expected mismatch, got %q err=%v", res, err)
	}
	// ULA / link-local RA must be ignored.
	res, err = CheckPrefixWithAddrs("fd00:1234::/64", list)
	if err != nil || res != "ignore" {
		t.Fatalf("expected ignore for ULA RA, got %q err=%v", res, err)
	}
	// Only ULA/link-local host addrs must be ignored.
	res, err = CheckPrefixWithAddrs("2408:8256:e281:13f::/64", func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::1"), netip.MustParseAddr("fe80::1")}, nil
	})
	if err != nil || res != "ignore" {
		t.Fatalf("expected ignore with no global addrs, got %q err=%v", res, err)
	}
}

func TestProbeStacksAndFilters(t *testing.T) {
	t.Run("ifupdown-dhcpcd with tailscale ULA filtered and unmanaged conflict", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/etc/os-release", "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("ens18"))
		mustWrite(t, root, "/proc/net/ipv6_route", defaultRouteV6("tailscale0"))
		mustWrite(t, root, "/etc/resolv.conf", "nameserver 2001:4860:4860::8888\nnameserver 8.8.8.8\n")
		mustWrite(t, root, "/etc/network/interfaces", "auto ens18\niface ens18 inet static\naddress 192.168.10.113\n\niface ens18 inet6 dhcp\n    accept_ra 1\n")
		ifaces := []NetIfaceSnapshot{
			{Name: "tailscale0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("fd7a:115c:a1e0::1")}},
			{Name: "ens18", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.10.113"), netip.MustParseAddr("fe80::1")}},
		}
		st := Probe(makeFakeDeps(root, map[string]bool{"ifup": true, "dhcpcd": true}, map[string]bool{}, ifaces), "")
		if st.Stack != StackIfupdownDhcpcd || !st.Supported || !st.CanAutoApply {
			t.Fatalf("unexpected stack/support: %+v", st)
		}
		if st.IPv6Ready || st.HasGlobalIPv6 || st.HasDefaultV6Route {
			t.Fatalf("tailscale ULA/route should not count as public IPv6 ready: %+v", st)
		}
		if !st.IPv6DNSInjected {
			t.Fatalf("expected IPv6DNSInjected=true")
		}
		if !st.UnmanagedIPv6Conflict {
			t.Fatalf("expected UnmanagedIPv6Conflict=true")
		}
	})

	t.Run("ifupdown-dhclient", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("eth0"))
		mustWrite(t, root, "/etc/network/interfaces", "auto eth0\niface eth0 inet dhcp\n")
		st := Probe(makeFakeDeps(root, map[string]bool{"ifup": true, "dhclient": true}, map[string]bool{}, []NetIfaceSnapshot{
			{Name: "eth0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		}), "")
		if st.Stack != StackIfupdownDhclient || !st.Supported {
			t.Fatalf("expected ifupdown-dhclient, got %+v", st)
		}
	})

	t.Run("netplan routes to networkmanager when renderer is NetworkManager", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("eth0"))
		mustWrite(t, root, "/etc/netplan/01-netcfg.yaml", "network:\n  version: 2\n  renderer: NetworkManager\n")
		st := Probe(makeFakeDeps(root, map[string]bool{"netplan": true, "nmcli": true}, map[string]bool{"NetworkManager": true}, []NetIfaceSnapshot{
			{Name: "eth0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		}), "")
		if st.Stack != StackNetworkManager || !st.Supported {
			t.Fatalf("expected networkmanager renderer redirect, got %+v", st)
		}
	})

	t.Run("netplan standard", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("eth0"))
		mustWrite(t, root, "/etc/netplan/01-netcfg.yaml", "network:\n  version: 2\n  renderer: networkd\n")
		st := Probe(makeFakeDeps(root, map[string]bool{"netplan": true}, map[string]bool{"systemd-networkd": true}, []NetIfaceSnapshot{
			{Name: "eth0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.2")}},
		}), "")
		if st.Stack != StackNetplan || !st.Supported {
			t.Fatalf("expected netplan, got %+v", st)
		}
	})

	t.Run("openwrt and docker read-only", func(t *testing.T) {
		rootOW := t.TempDir()
		mustWrite(t, rootOW, "/etc/openwrt_release", "DISTRIB_ID='OpenWrt'\n")
		stOW := Probe(makeFakeDeps(rootOW, nil, nil, nil), "")
		if stOW.Stack != StackOpenWrt || stOW.Supported || stOW.ManualEnableCmd == "" {
			t.Fatalf("unexpected openwrt probe: %+v", stOW)
		}

		rootDK := t.TempDir()
		mustWrite(t, rootDK, "/.dockerenv", "")
		stDK := Probe(makeFakeDeps(rootDK, nil, nil, nil), "")
		if stDK.Stack != StackDocker || stDK.Supported {
			t.Fatalf("unexpected docker probe: %+v", stDK)
		}
	})

	t.Run("PVE-managed LXC is read-only", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/run/systemd/container", "lxc\n")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("eth0"))
		mustWrite(t, root, "/etc/network/interfaces", "# Generated by Proxmox\nauto eth0\niface eth0 inet static\n")
		st := Probe(makeFakeDeps(root, map[string]bool{"ifup": true, "dhcpcd": true}, nil, []NetIfaceSnapshot{
			{Name: "eth0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}},
		}), "")
		if st.Environment != EnvLXC || st.Supported {
			t.Fatalf("expected PVE LXC read-only, got %+v", st)
		}
	})

	t.Run("mixed stack rejected", func(t *testing.T) {
		root := t.TempDir()
		mustWrite(t, root, "/run/systemd/system/.keep", "")
		mustWrite(t, root, "/proc/net/route", defaultRouteV4("eth0"))
		mustWrite(t, root, "/etc/network/interfaces", "auto eth0\niface eth0 inet static\n")
		st := Probe(makeFakeDeps(root, map[string]bool{"ifup": true, "nmcli": true}, map[string]bool{"NetworkManager": true}, []NetIfaceSnapshot{
			{Name: "eth0", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.1.5")}},
		}), "")
		if st.Stack != StackMixed || st.Supported {
			t.Fatalf("expected mixed stack unsupported, got %+v", st)
		}
	})
}

func TestEnableAndRollbackIfupdownDhcpcd(t *testing.T) {
	root := t.TempDir()
	origIfaces := "auto lo\niface lo inet loopback\n\nauto ens18\niface ens18 inet static\naddress 192.168.10.113\n\niface ens18 inet6 dhcp\n    accept_ra 1\n"
	origDhcpcd := "hostname\nduid\n"
	mustWrite(t, root, "/run/systemd/system/.keep", "")
	mustWrite(t, root, "/proc/net/route", defaultRouteV4("ens18"))
	mustWrite(t, root, "/etc/network/interfaces", origIfaces)
	mustWrite(t, root, "/etc/dhcpcd.conf", origDhcpcd)

	probe := makeFakeDeps(root, map[string]bool{"ifup": true, "dhcpcd": true}, nil, []NetIfaceSnapshot{
		{Name: "ens18", Up: true, Addrs: []netip.Addr{netip.MustParseAddr("192.168.10.113")}},
	})
	var calls []string
	failIfup := false
	execDeps := ExecDeps{
		Probe: probe,
		Run: func(name string, args ...string) ([]byte, error) {
			calls = append(calls, name+" "+strings.Join(args, " "))
			if name == "ifup" && failIfup {
				return []byte("syntax error"), errors.New("exit 1")
			}
			return []byte("ok"), nil
		},
	}

	// 1. Must reject unmanaged conflict when TakeOverExisting is false.
	res := EnableIPv6(execDeps, ActionRequest{Action: ActionEnableIPv6, Iface: "ens18", KeepIPv4DNS: true, PrefixWatch: true})
	if res.OK || !strings.Contains(res.Error, "未受管 IPv6 配置") {
		t.Fatalf("expected conflict rejection, got %+v", res)
	}

	// 2. Dry-run failure must automatically restore backup.
	failIfup = true
	res = EnableIPv6(execDeps, ActionRequest{Action: ActionEnableIPv6, Iface: "ens18", KeepIPv4DNS: true, PrefixWatch: true, TakeOverExisting: true})
	if res.OK || !strings.Contains(res.Error, "已自动回滚") {
		t.Fatalf("expected auto rollback on dry-run failure, got %+v", res)
	}
	gotAfterFail, _ := os.ReadFile(filepath.Join(root, "etc/network/interfaces"))
	if string(gotAfterFail) != origIfaces {
		t.Fatalf("expected original interfaces restored, got:\n%s", string(gotAfterFail))
	}

	// 3. Successful enable with takeover + keep DNS + zero-Python exit hook.
	failIfup = false
	res = EnableIPv6(execDeps, ActionRequest{Action: ActionEnableIPv6, Iface: "ens18", KeepIPv4DNS: true, PrefixWatch: true, TakeOverExisting: true})
	if !res.OK {
		t.Fatalf("expected success, got %+v", res)
	}
	gotIfaces, _ := os.ReadFile(filepath.Join(root, "etc/network/interfaces"))
	if !strings.Contains(string(gotIfaces), managedBegin("ens18")) || strings.Contains(string(gotIfaces), "inet6 dhcp") {
		t.Fatalf("unexpected managed interfaces:\n%s", string(gotIfaces))
	}
	gotDhcpcd, _ := os.ReadFile(filepath.Join(root, "etc/dhcpcd.conf"))
	if !strings.Contains(string(gotDhcpcd), "nohook resolv.conf") {
		t.Fatalf("expected nohook resolv.conf in dhcpcd.conf:\n%s", string(gotDhcpcd))
	}
	gotHook, _ := os.ReadFile(filepath.Join(root, "etc/dhcpcd.exit-hook"))
	if strings.Contains(string(gotHook), "python") || !strings.Contains(string(gotHook), "host-net check-prefix") {
		t.Fatalf("expected zero-Python cfnat hook:\n%s", string(gotHook))
	}

	// 4. Rollback restores original files and removes exit hook.
	rbRes := RollbackIPv6(execDeps)
	if !rbRes.OK {
		t.Fatalf("expected rollback OK, got %+v", rbRes)
	}
	restored, _ := os.ReadFile(filepath.Join(root, "etc/network/interfaces"))
	if string(restored) != origIfaces {
		t.Fatalf("rollback mismatch:\n%s", string(restored))
	}
	if _, err := os.Stat(filepath.Join(root, "etc/dhcpcd.exit-hook")); !os.IsNotExist(err) {
		t.Fatalf("expected exit hook removed on rollback")
	}
}

func TestEnableAndRollbackNetplanAndNetworkd(t *testing.T) {
	// Netplan generate failure cleans up drop-in.
	npRoot := t.TempDir()
	mustWrite(t, npRoot, "/run/systemd/system/.keep", "")
	mustWrite(t, npRoot, "/proc/net/route", defaultRouteV4("eth0"))
	mustWrite(t, npRoot, "/etc/netplan/01-netcfg.yaml", "network:\n  version: 2\n")
	npDeps := ExecDeps{
		Probe: makeFakeDeps(npRoot, map[string]bool{"netplan": true}, nil, []NetIfaceSnapshot{{Name: "eth0", Up: true}}),
		Run: func(name string, args ...string) ([]byte, error) {
			if name == "netplan" && len(args) == 1 && args[0] == "generate" {
				return []byte("invalid yaml"), errors.New("exit 1")
			}
			return nil, nil
		},
	}
	res := EnableIPv6(npDeps, ActionRequest{Action: ActionEnableIPv6, Iface: "eth0", KeepIPv4DNS: true})
	if res.OK {
		t.Fatalf("expected netplan generate failure")
	}
	if _, err := os.Stat(filepath.Join(npRoot, "etc/netplan/99-cfnat-ipv6-eth0.yaml")); !os.IsNotExist(err) {
		t.Fatalf("expected failed netplan drop-in to be removed")
	}

	// systemd-networkd drop-in + rollback.
	ndRoot := t.TempDir()
	mustWrite(t, ndRoot, "/run/systemd/system/.keep", "")
	mustWrite(t, ndRoot, "/proc/net/route", defaultRouteV4("eth0"))
	ndProbe := makeFakeDeps(ndRoot, nil, map[string]bool{"systemd-networkd": true}, []NetIfaceSnapshot{{Name: "eth0", Up: true}})
	ndDeps := ExecDeps{
		Probe: ndProbe,
		Run: func(name string, args ...string) ([]byte, error) {
			if name == "networkctl" && len(args) == 2 && args[0] == "status" {
				return []byte("Network File: /etc/systemd/network/10-eth0.network\n"), nil
			}
			return []byte("ok"), nil
		},
	}
	res = EnableIPv6(ndDeps, ActionRequest{Action: ActionEnableIPv6, Iface: "eth0", KeepIPv4DNS: true})
	if !res.OK {
		t.Fatalf("expected networkd enable OK, got %+v", res)
	}
	dropinPath := filepath.Join(ndRoot, "etc/systemd/network/10-eth0.network.d/99-cfnat-ipv6.conf")
	raw, err := os.ReadFile(dropinPath)
	if err != nil || !strings.Contains(string(raw), "UseDNS=no") {
		t.Fatalf("unexpected networkd drop-in: %v %s", err, string(raw))
	}
	rb := RollbackIPv6(ndDeps)
	if !rb.OK {
		t.Fatalf("expected networkd rollback OK, got %+v", rb)
	}
	if _, err := os.Stat(dropinPath); !os.IsNotExist(err) {
		t.Fatalf("expected networkd drop-in removed on rollback")
	}
}

func TestProcInterfacesFallbackUnderSandbox(t *testing.T) {
	root := t.TempDir()
	mustWrite(t, root, "/run/systemd/system/.keep", "")
	mustWrite(t, root, "/proc/net/route", defaultRouteV4("ens18"))
	mustWrite(t, root, "/proc/net/ipv6_route", defaultRouteV6("ens18"))
	mustWrite(t, root, "/proc/net/if_inet6",
		"fe80000000000000be2411fffe98fdd4 02 40 20 80    ens18\n"+
			"24088256e281013f16d30000000005be 02 80 00 00    ens18\n"+
			"fd7a115ca1e00000000000009a38b518 03 80 00 80 tailscale0\n")
	mustWrite(t, root, "/sys/class/net/ens18/flags", "0x1003\n")
	mustWrite(t, root, "/sys/class/net/tailscale0/flags", "0x1091\n")

	deps := ProbeDeps{
		RootDir: root,
		LookPath: func(file string) (string, error) {
			if file == "ifup" || file == "dhcpcd" {
				return "/usr/sbin/" + file, nil
			}
			return "", errors.New("not found")
		},
		Interfaces: func() ([]NetIfaceSnapshot, error) {
			return nil, errors.New("route ip+net: netlinkrib: address family not supported by protocol")
		},
		Geteuid: func() int { return 1000 },
	}
	if !QuickIPv6ReadyWithDeps(deps) {
		t.Fatalf("expected QuickIPv6ReadyWithDeps to succeed via /proc/net/if_inet6 fallback")
	}
	st := Probe(deps, "")
	if !st.IPv6Ready || !st.HasGlobalIPv6 || st.DefaultIface != "ens18" {
		t.Fatalf("expected IPv6Ready=true via fallback, got %+v", st)
	}
	if len(st.GlobalAddrs) != 1 || st.GlobalAddrs[0] != "2408:8256:e281:13f:16d3::5be" {
		t.Fatalf("unexpected GlobalAddrs: %+v", st.GlobalAddrs)
	}
}
