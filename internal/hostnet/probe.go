package hostnet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultBinaryPath   = "/usr/local/bin/cfnat"
	defaultProbeHost    = "awscli.amazonaws.com"
	defaultProbePath    = "/awscli-exe-linux-x86_64.zip"
	fallbackProbeIPv6   = "2600:9000:2000::1"
)

var (
	netplanNMRendererRe = regexp.MustCompile(`(?m)^\s*renderer\s*:\s*NetworkManager\b`)
	pveInterfacesRe     = regexp.MustCompile(`(?i)proxmox|pve`)
)

// NetIfaceSnapshot abstracts net.Interface + its addresses for unit testing.
type NetIfaceSnapshot struct {
	Name  string
	Up    bool
	Addrs []netip.Addr
}

// ProbeDeps abstracts filesystem, process checks, and interface listing for testability.
type ProbeDeps struct {
	RootDir    string
	LookPath   func(file string) (string, error)
	RunCmd     func(name string, args ...string) ([]byte, error)
	Interfaces func() ([]NetIfaceSnapshot, error)
	Geteuid    func() int
	BinaryPath string
}

// DefaultDeps returns ProbeDeps wired to the live operating system.
func DefaultDeps() ProbeDeps {
	return ProbeDeps{
		RootDir:  "/",
		LookPath: exec.LookPath,
		RunCmd: func(name string, args ...string) ([]byte, error) {
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, name, args...)
			return cmd.CombinedOutput()
		},
		Interfaces: liveInterfaces,
		Geteuid:    os.Geteuid,
		BinaryPath: defaultBinaryPath,
	}
}

func liveInterfaces() ([]NetIfaceSnapshot, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]NetIfaceSnapshot, 0, len(ifaces))
	for _, ifi := range ifaces {
		snap := NetIfaceSnapshot{
			Name: ifi.Name,
			Up:   ifi.Flags&net.FlagUp != 0,
		}
		addrs, err := ifi.Addrs()
		if err == nil {
			for _, a := range addrs {
				ipNet, ok := a.(*net.IPNet)
				if !ok || ipNet == nil {
					continue
				}
				if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
					snap.Addrs = append(snap.Addrs, addr.Unmap())
				}
			}
		}
		out = append(out, snap)
	}
	return out, nil
}

func (d ProbeDeps) path(abs string) string {
	root := d.RootDir
	if root == "" || root == "/" {
		return abs
	}
	return filepath.Join(root, strings.TrimPrefix(abs, "/"))
}

func (d ProbeDeps) exists(abs string) bool {
	_, err := os.Stat(d.path(abs))
	return err == nil
}

func (d ProbeDeps) readFile(abs string) ([]byte, error) {
	return os.ReadFile(d.path(abs))
}

func (d ProbeDeps) hasBin(bin string) bool {
	if d.LookPath == nil {
		return false
	}
	_, err := d.LookPath(bin)
	return err == nil
}

func (d ProbeDeps) serviceActive(unit string) bool {
	if d.RunCmd == nil {
		return false
	}
	out, err := d.RunCmd("systemctl", "is-active", unit)
	if err != nil {
		return false
	}
	return strings.TrimSpace(string(out)) == "active"
}

func (d ProbeDeps) binPath() string {
	if strings.TrimSpace(d.BinaryPath) != "" {
		return d.BinaryPath
	}
	return defaultBinaryPath
}

func procInterfacesFallback(deps ProbeDeps) ([]NetIfaceSnapshot, error) {
	byName := make(map[string]*NetIfaceSnapshot)
	ensure := func(name string) *NetIfaceSnapshot {
		s, ok := byName[name]
		if !ok {
			s = &NetIfaceSnapshot{Name: name, Up: true}
			if rawFlags, err := deps.readFile("/sys/class/net/" + name + "/flags"); err == nil {
				val := strings.TrimPrefix(strings.TrimSpace(string(rawFlags)), "0x")
				if f, perr := strconv.ParseUint(val, 16, 64); perr == nil {
					s.Up = f&0x1 != 0 // IFF_UP
				}
			}
			byName[name] = s
		}
		return s
	}

	if entries, err := os.ReadDir(deps.path("/sys/class/net")); err == nil {
		for _, e := range entries {
			if e.Name() != "" {
				ensure(e.Name())
			}
		}
	}

	if rawV6, err := deps.readFile("/proc/net/if_inet6"); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(rawV6))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 6 {
				continue
			}
			hexAddr, iface := fields[0], fields[5]
			b, herr := hex.DecodeString(hexAddr)
			if herr != nil || len(b) != 16 {
				continue
			}
			var arr [16]byte
			copy(arr[:], b)
			addr := netip.AddrFrom16(arr).Unmap()
			s := ensure(iface)
			s.Addrs = append(s.Addrs, addr)
		}
	}

	if len(byName) == 0 {
		return nil, fmt.Errorf("无法枚举网卡（netlink 与 /proc/net/if_inet6 均不可用）")
	}
	out := make([]NetIfaceSnapshot, 0, len(byName))
	for _, s := range byName {
		out = append(out, *s)
	}
	return out, nil
}

func (d ProbeDeps) listInterfaces() ([]NetIfaceSnapshot, error) {
	if d.Interfaces != nil {
		if ifaces, err := d.Interfaces(); err == nil && len(ifaces) > 0 {
			return ifaces, nil
		}
	}
	return procInterfacesFallback(d)
}

// QuickIPv6Ready performs a fast, subprocess-free check indicating whether the host currently
// has at least one public global unicast IPv6 address AND a ::/0 default route on a non-virtual interface.
func QuickIPv6Ready() bool {
	return QuickIPv6ReadyWithDeps(DefaultDeps())
}

// QuickIPv6ReadyWithDeps is the testable core of QuickIPv6Ready.
func QuickIPv6ReadyWithDeps(deps ProbeDeps) bool {
	ifaces, err := deps.listInterfaces()
	if err != nil {
		return false
	}
	hasGlobal := false
	for _, ifi := range ifaces {
		if !ifi.Up || IsVirtualIface(ifi.Name) {
			continue
		}
		for _, a := range ifi.Addrs {
			if IsPublicGlobalV6(a) {
				hasGlobal = true
				break
			}
		}
		if hasGlobal {
			break
		}
	}
	if !hasGlobal {
		return false
	}
	raw, err := deps.readFile("/proc/net/ipv6_route")
	if err != nil {
		return false
	}
	return hasDefaultV6Route(raw)
}

// Probe inspects the host OS, environment, interfaces, IPv6 status, DNS overrides,
// network stack, conflicts, and helper readiness.
func Probe(deps ProbeDeps, targetIface string) HostIPv6Status {
	if deps.RootDir == "" {
		deps.RootDir = "/"
	}
	if deps.Interfaces == nil {
		deps.Interfaces = liveInterfaces
	}
	if deps.Geteuid == nil {
		deps.Geteuid = os.Geteuid
	}

	st := HostIPv6Status{
		Environment: EnvLinux,
		Stack:       StackUnknown,
	}

	// 1. Environment detection.
	st.Environment = detectEnvironment(deps)
	st.OSName = readOSPrettyName(deps)

	// 2. Default IPv4 route interface & interface enumeration.
	defaultIface := ""
	if rawRoute, err := deps.readFile("/proc/net/route"); err == nil {
		defaultIface = parseDefaultV4Iface(rawRoute)
	}

	ifaces, _ := deps.listInterfaces()
	for _, ifi := range ifaces {
		if IsVirtualIface(ifi.Name) {
			continue
		}
		info := IfaceInfo{
			Name:      ifi.Name,
			Up:        ifi.Up,
			IsDefault: ifi.Name == defaultIface,
		}
		for _, a := range ifi.Addrs {
			a = a.Unmap()
			if a.Is4() {
				info.IPv4Addrs = append(info.IPv4Addrs, a.String())
			} else if IsPublicGlobalV6(a) {
				info.GlobalV6Addrs = append(info.GlobalV6Addrs, a.String())
				if ifi.Up {
					st.GlobalAddrs = append(st.GlobalAddrs, a.String())
				}
			} else if a.Is6() && a.IsPrivate() {
				info.ULAV6Addrs = append(info.ULAV6Addrs, a.String())
				if ifi.Up {
					st.ULAAddrs = append(st.ULAAddrs, a.String())
				}
			} else if a.Is6() && a.IsLinkLocalUnicast() {
				info.LinkLocalV6Addrs = append(info.LinkLocalV6Addrs, a.String())
			}
		}
		st.Interfaces = append(st.Interfaces, info)
	}
	sort.Slice(st.Interfaces, func(i, j int) bool {
		if st.Interfaces[i].IsDefault != st.Interfaces[j].IsDefault {
			return st.Interfaces[i].IsDefault
		}
		return st.Interfaces[i].Name < st.Interfaces[j].Name
	})

	if defaultIface == "" && len(st.Interfaces) > 0 {
		for _, info := range st.Interfaces {
			if info.Up && len(info.IPv4Addrs) > 0 {
				defaultIface = info.Name
				break
			}
		}
		if defaultIface == "" {
			defaultIface = st.Interfaces[0].Name
		}
	}

	selectedIface := strings.TrimSpace(targetIface)
	if selectedIface == "" || ValidateIfaceName(selectedIface) != nil {
		selectedIface = defaultIface
	}
	st.DefaultIface = selectedIface

	// 3. IPv6 readiness.
	st.HasGlobalIPv6 = len(st.GlobalAddrs) > 0
	if rawV6Route, err := deps.readFile("/proc/net/ipv6_route"); err == nil {
		st.HasDefaultV6Route = hasDefaultV6Route(rawV6Route)
	}
	st.IPv6Ready = st.HasGlobalIPv6 && st.HasDefaultV6Route

	// 4. Kernel sysctl disable_ipv6.
	st.DisableIPv6All = readSysctlInt(deps, "/proc/sys/net/ipv6/conf/all/disable_ipv6")
	if selectedIface != "" {
		st.DisableIPv6Iface = readSysctlInt(deps, "/proc/sys/net/ipv6/conf/"+selectedIface+"/disable_ipv6")
	}

	// 5. /etc/resolv.conf DNS check.
	if rawResolv, err := deps.readFile("/etc/resolv.conf"); err == nil {
		st.ResolvNameservers, st.IPv6DNSInjected = parseResolvConf(rawResolv)
	}

	// 6. Helper readiness.
	st.HelperReady = deps.Geteuid() == 0 || deps.exists(HelperPathUnitPath)

	// 7. Backup & rollback state check.
	st.HasBackup = deps.exists(RollbackStatePath) ||
		deps.exists(interfacesBackupPath) ||
		deps.exists(dhcpcdBackupPath)

	// 8. Stack detection & safety gating.
	detectStack(deps, &st, selectedIface)

	// 9. Conflict & managed marker detection for selected interface.
	detectManagedAndConflict(deps, &st, selectedIface)

	// 10. Auto-apply eligibility & manual command hints.
	st.CanAutoApply = st.Supported && st.HelperReady
	populateCommands(deps, &st, selectedIface)

	return st
}

func detectEnvironment(deps ProbeDeps) string {
	if deps.exists("/etc/openwrt_release") {
		return EnvOpenWrt
	}
	if deps.exists("/.dockerenv") {
		return EnvDocker
	}
	if raw, err := deps.readFile("/proc/1/cgroup"); err == nil {
		s := strings.ToLower(string(raw))
		if strings.Contains(s, "docker") || strings.Contains(s, "containerd") || strings.Contains(s, "kubepods") {
			return EnvDocker
		}
		if strings.Contains(s, "/lxc/") || strings.Contains(s, "lxc-") {
			return EnvLXC
		}
	}
	if raw, err := deps.readFile("/run/systemd/container"); err == nil {
		c := strings.ToLower(strings.TrimSpace(string(raw)))
		if c == "docker" || c == "podman" || c == "containerd" {
			return EnvDocker
		}
		if strings.Contains(c, "lxc") {
			return EnvLXC
		}
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("container")), "lxc") {
		return EnvLXC
	}
	if deps.exists("/run/systemd/system") {
		return EnvLinuxSystemd
	}
	return EnvLinux
}

func readOSPrettyName(deps ProbeDeps) string {
	raw, err := deps.readFile("/etc/os-release")
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
	}
	return ""
}

func parseDefaultV4Iface(raw []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(sc.Text())
		if len(fields) < 8 {
			continue
		}
		iface, dest := fields[0], fields[1]
		if dest == "00000000" && !IsVirtualIface(iface) {
			return iface
		}
	}
	return ""
}

func hasDefaultV6Route(raw []byte) bool {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 10 {
			continue
		}
		dest, prefixLen, iface := fields[0], fields[1], fields[9]
		if dest == "00000000000000000000000000000000" && prefixLen == "00" && !IsVirtualIface(iface) {
			return true
		}
	}
	return false
}

func readSysctlInt(deps ProbeDeps, path string) int {
	raw, err := deps.readFile(path)
	if err != nil {
		return 0
	}
	v, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		return 0
	}
	return v
}

func parseResolvConf(raw []byte) ([]string, bool) {
	var ns []string
	hasV6 := false
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip := fields[1]
			ns = append(ns, ip)
			if addr, err := netip.ParseAddr(ip); err == nil && addr.Is6() {
				hasV6 = true
			}
		}
	}
	return ns, hasV6
}

func detectStack(deps ProbeDeps, st *HostIPv6Status, iface string) {
	switch st.Environment {
	case EnvOpenWrt:
		st.Stack = StackOpenWrt
		st.StackDetail = "OpenWrt 系统"
		st.Supported = false
		st.Hint = "当前版本暂不对 OpenWrt 自动写入 UCI 网络配置，请在 LuCI「网络 → 接口」或 SSH 使用提示命令配置 IPv6。"
		return
	case EnvDocker:
		st.Stack = StackDocker
		st.StackDetail = "Docker / 容器环境"
		st.Supported = false
		st.Hint = "容器内无法直接启用宿主机 IPv6，请在宿主机开启 Docker IPv6 或改用 host 网络模式。"
		return
	}

	netplanFiles, _ := filepath.Glob(deps.path("/etc/netplan/*.yaml"))
	hasNetplan := len(netplanFiles) > 0 && deps.hasBin("netplan")
	netplanUsesNM := false
	if hasNetplan {
		for _, f := range netplanFiles {
			if raw, err := os.ReadFile(f); err == nil && netplanNMRendererRe.Match(raw) {
				netplanUsesNM = true
				break
			}
		}
	}

	nmActive := deps.serviceActive("NetworkManager") && deps.hasBin("nmcli")
	networkdActive := deps.serviceActive("systemd-networkd")

	ifacesRaw, _ := deps.readFile("/etc/network/interfaces")
	hasInterfacesFile := len(ifacesRaw) > 0
	ifupAvailable := hasInterfacesFile && deps.hasBin("ifup")
	ifupManagesIface := false
	if hasInterfacesFile && iface != "" {
		ifupManagesIface = ifupdownDefinesIface(string(ifacesRaw), iface)
	}

	// Detect PVE-managed LXC containers.
	if st.Environment == EnvLXC && hasInterfacesFile && !deps.exists("/etc/network/.pve-ignore.interfaces") && pveInterfacesRe.Match(ifacesRaw) {
		st.Stack = StackIfupdownDhcpcd
		if !deps.hasBin("dhcpcd") && deps.hasBin("dhclient") {
			st.Stack = StackIfupdownDhclient
		}
		st.StackDetail = "PVE 托管 LXC 容器"
		st.Supported = false
		st.Hint = "检测到当前为 Proxmox VE 托管的 LXC 容器，重启后宿主机可能覆盖 /etc/network/interfaces；建议直接在 PVE 面板将网卡 IPv6 设为 DHCP。"
		return
	}

	// Detect netplan first (Ubuntu standard).
	if hasNetplan {
		if netplanUsesNM && nmActive {
			st.Stack = StackNetworkManager
			st.StackDetail = "netplan (renderer: NetworkManager)"
			st.Supported = true
			return
		}
		if netplanUsesNM && !nmActive {
			st.Stack = StackMixed
			st.StackDetail = "netplan 配置了 NetworkManager 渲染器，但 NetworkManager 服务未运行"
			st.Supported = false
			st.Hint = "检测到网络栈状态不一致，为避免断网仅提供只读体检。"
			return
		}
		st.Stack = StackNetplan
		st.StackDetail = "netplan (systemd-networkd)"
		st.Supported = true
		return
	}

	// Detect conflicting dual active managers.
	activeManagers := 0
	var mgrNames []string
	if ifupManagesIface && ifupAvailable {
		activeManagers++
		mgrNames = append(mgrNames, "ifupdown")
	}
	if nmActive {
		activeManagers++
		mgrNames = append(mgrNames, "NetworkManager")
	}
	if networkdActive {
		activeManagers++
		mgrNames = append(mgrNames, "systemd-networkd")
	}
	if activeManagers >= 2 {
		st.Stack = StackMixed
		st.StackDetail = "检测到多个网络栈并存: " + strings.Join(mgrNames, " + ")
		st.Supported = false
		st.Hint = "为避免多个网络管理器互相覆盖导致断网，已自动降级为只读体检。"
		return
	}

	if nmActive {
		st.Stack = StackNetworkManager
		st.StackDetail = "NetworkManager (nmcli)"
		st.Supported = true
		return
	}
	if networkdActive {
		st.Stack = StackSystemdNetworkd
		st.StackDetail = "systemd-networkd"
		st.Supported = true
		return
	}
	if ifupAvailable {
		if deps.hasBin("dhcpcd") {
			st.Stack = StackIfupdownDhcpcd
			st.StackDetail = "ifupdown + dhcpcd-base"
			st.Supported = true
			return
		}
		if deps.hasBin("dhclient") {
			st.Stack = StackIfupdownDhclient
			st.StackDetail = "ifupdown + isc-dhcp-client"
			st.Supported = true
			return
		}
		st.Stack = StackUnknown
		st.StackDetail = "ifupdown（缺少 dhcpcd / dhclient）"
		st.Supported = false
		st.Hint = "未检测到 DHCPv6 客户端（dhcpcd-base 或 isc-dhcp-client），请先执行 apt install -y dhcpcd-base 后重试。"
		return
	}

	st.Stack = StackUnknown
	st.StackDetail = "未识别的网络管理栈"
	st.Supported = false
	st.Hint = "当前系统未匹配受支持的 Debian/Ubuntu 网络栈，仅提供只读体检。"
}

func detectManagedAndConflict(deps ProbeDeps, st *HostIPv6Status, iface string) {
	if iface == "" {
		return
	}
	switch st.Stack {
	case StackIfupdownDhcpcd, StackIfupdownDhclient:
		if raw, err := deps.readFile("/etc/network/interfaces"); err == nil {
			txt := string(raw)
			if strings.Contains(txt, managedBegin(iface)) {
				st.ManagedConfigured = true
			}
			if line := findUnmanagedIfupdownIPv6(txt, iface); line != "" {
				st.UnmanagedIPv6Conflict = true
				st.ConflictDetail = "/etc/network/interfaces 中存在未受管配置: " + line
			}
		}
		if !st.UnmanagedIPv6Conflict {
			extras, _ := filepath.Glob(deps.path("/etc/network/interfaces.d/*"))
			for _, f := range extras {
				if raw, err := os.ReadFile(f); err == nil {
					if line := findUnmanagedIfupdownIPv6(string(raw), iface); line != "" {
						st.UnmanagedIPv6Conflict = true
						st.ConflictDetail = filepath.Base(f) + " 中存在未受管配置: " + line
						break
					}
				}
			}
		}
	case StackNetplan:
		if deps.exists(netplanDropinPath(iface)) {
			st.ManagedConfigured = true
		}
	case StackSystemdNetworkd:
		matches, _ := filepath.Glob(deps.path("/etc/systemd/network/*.d/99-cfnat-ipv6.conf"))
		if len(matches) > 0 {
			st.ManagedConfigured = true
		}
	case StackNetworkManager:
		if deps.exists(RollbackStatePath) {
			st.ManagedConfigured = true
		}
	}
}

func populateCommands(deps ProbeDeps, st *HostIPv6Status, iface string) {
	bin := deps.binPath()
	switch st.Stack {
	case StackOpenWrt:
		st.ManualEnableCmd = `uci set network.wan6=interface && uci set network.wan6.proto='dhcpv6' && uci set network.wan6.device='@wan' && uci commit network && /etc/init.d/network reload`
		st.ManualRenewCmd = `ifup wan6`
		return
	case StackDocker:
		st.ManualEnableCmd = `# 请在宿主机为容器启用 IPv6（如 --network host 或在 /etc/docker/daemon.json 配置 ipv6:true）`
		return
	}
	if iface == "" {
		return
	}
	st.ManualEnableCmd = fmt.Sprintf("sudo %s host-net enable-ipv6 --iface %s --keep-dns=true --prefix-watch=true", bin, iface)
	st.ManualRenewCmd = fmt.Sprintf("sudo %s host-net renew-ipv6 --iface %s", bin, iface)
	st.ManualRollbackCmd = fmt.Sprintf("sudo %s host-net rollback-ipv6", bin)
	if !st.HelperReady && st.Supported {
		st.InstallHelperCmd = fmt.Sprintf("sudo %s host-net install-helper", bin)
	}
}

func ifupdownDefinesIface(content, iface string) bool {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "iface" && fields[1] == iface {
			return true
		}
	}
	return false
}

func findUnmanagedIfupdownIPv6(content, iface string) string {
	begin := managedBegin(iface)
	end := managedEnd(iface)
	inManaged := false
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		line := sc.Text()
		trimmed := strings.TrimSpace(line)
		if trimmed == begin {
			inManaged = true
			continue
		}
		if trimmed == end {
			inManaged = false
			continue
		}
		if inManaged || trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && fields[0] == "iface" && fields[1] == iface && fields[2] == "inet6" {
			return trimmed
		}
	}
	return ""
}

// TestConnectivity performs an on-demand direct IPv6 TCP/TLS/HEAD probe to AWS CloudFront.
func TestConnectivity(ctx context.Context) ConnectivityResult {
	res := ConnectivityResult{
		Target: "https://" + defaultProbeHost + defaultProbePath,
	}
	dialTarget := net.JoinHostPort(defaultProbeHost, "443")
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	t0 := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp6", dialTarget)
	if err != nil {
		// Fallback to direct active CloudFront IPv6 edge address if DNS AAAA fails.
		dialTarget = net.JoinHostPort(fallbackProbeIPv6, "443")
		t0 = time.Now()
		conn, err = dialer.DialContext(ctx, "tcp6", dialTarget)
		if err != nil {
			res.Error = err.Error()
			return res
		}
	}
	defer conn.Close()
	if ra := conn.RemoteAddr(); ra != nil {
		res.RemoteIP = ra.String()
	}

	tlsConn := tls.Client(conn, &tls.Config{
		ServerName: defaultProbeHost,
		MinVersion: tls.VersionTLS12,
	})
	if deadline, ok := ctx.Deadline(); ok {
		_ = tlsConn.SetDeadline(deadline)
	} else {
		_ = tlsConn.SetDeadline(time.Now().Add(6 * time.Second))
	}
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		res.Error = "TLS 握手失败: " + err.Error()
		return res
	}
	reqStr := fmt.Sprintf("HEAD %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: cfnat-hub-hostnet\r\n\r\n", defaultProbePath, defaultProbeHost)
	if _, err := tlsConn.Write([]byte(reqStr)); err != nil {
		res.Error = "发送请求失败: " + err.Error()
		return res
	}
	buf := make([]byte, 2048)
	n, _ := tlsConn.Read(buf)
	res.LatencyMS = time.Since(t0).Milliseconds()
	resp := string(buf[:n])
	lines := strings.Split(resp, "\r\n")
	if len(lines) > 0 && lines[0] != "" {
		fields := strings.Fields(lines[0])
		if len(fields) >= 2 {
			if code, err := strconv.Atoi(fields[1]); err == nil {
				res.HTTPStatus = code
			}
		}
	}
	for _, line := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(line), "x-amz-cf-pop:") {
			res.CfPop = strings.TrimSpace(line[len("x-amz-cf-pop:"):])
			break
		}
	}
	if res.HTTPStatus >= 200 && res.HTTPStatus < 400 {
		res.OK = true
	} else if res.Error == "" {
		res.Error = fmt.Sprintf("非预期 HTTP 状态码: %d", res.HTTPStatus)
	}
	return res
}
