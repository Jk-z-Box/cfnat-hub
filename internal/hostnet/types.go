package hostnet

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

const (
	ActionEnableIPv6   = "enable_ipv6"
	ActionRenewIPv6    = "renew_ipv6"
	ActionRollbackIPv6 = "rollback_ipv6"

	StackIfupdownDhcpcd   = "ifupdown-dhcpcd"
	StackIfupdownDhclient = "ifupdown-dhclient"
	StackNetplan          = "netplan"
	StackNetworkManager   = "networkmanager"
	StackSystemdNetworkd  = "systemd-networkd"
	StackOpenWrt          = "openwrt"
	StackDocker           = "docker"
	StackMixed            = "mixed"
	StackUnknown          = "unknown"

	EnvLinuxSystemd = "linux-systemd"
	EnvOpenWrt      = "openwrt"
	EnvDocker       = "docker"
	EnvLXC          = "lxc"
	EnvLinux        = "linux"
)

var (
	ifaceNameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,32}$`)

	virtualIfaceExact = map[string]bool{
		"lo": true,
	}
	virtualIfacePrefixes = []string{
		"tailscale",
		"wg",
		"tun",
		"tap",
		"docker",
		"br-",
		"veth",
		"virbr",
		"cni",
		"flannel",
		"cali",
		"podman",
	}
)

// IfaceInfo summarizes addresses and link state for a single non-virtual network interface.
type IfaceInfo struct {
	Name            string   `json:"name"`
	Up              bool     `json:"up"`
	IPv4Addrs       []string `json:"ipv4_addrs,omitempty"`
	GlobalV6Addrs   []string `json:"global_v6_addrs,omitempty"`
	ULAV6Addrs      []string `json:"ula_v6_addrs,omitempty"`
	LinkLocalV6Addrs []string `json:"link_local_v6_addrs,omitempty"`
	IsDefault       bool     `json:"is_default,omitempty"`
}

// HostIPv6Status describes the read-only host IPv6 readiness, network stack, and guidance.
type HostIPv6Status struct {
	Supported             bool        `json:"supported"`
	CanAutoApply          bool        `json:"can_auto_apply"`
	HelperReady           bool        `json:"helper_ready"`
	Environment           string      `json:"environment"`
	OSName                string      `json:"os_name,omitempty"`
	Stack                 string      `json:"stack"`
	StackDetail           string      `json:"stack_detail,omitempty"`
	DefaultIface          string      `json:"default_iface,omitempty"`
	Interfaces            []IfaceInfo `json:"interfaces,omitempty"`
	HasGlobalIPv6         bool        `json:"has_global_ipv6"`
	HasDefaultV6Route     bool        `json:"has_default_v6_route"`
	IPv6Ready             bool        `json:"ipv6_ready"`
	GlobalAddrs           []string    `json:"global_addrs,omitempty"`
	ULAAddrs              []string    `json:"ula_addrs,omitempty"`
	DisableIPv6All        int         `json:"disable_ipv6_all"`
	DisableIPv6Iface      int         `json:"disable_ipv6_iface"`
	IPv6DNSInjected       bool        `json:"ipv6_dns_injected"`
	ResolvNameservers     []string    `json:"resolv_nameservers,omitempty"`
	ManagedConfigured     bool        `json:"managed_configured"`
	UnmanagedIPv6Conflict bool        `json:"unmanaged_ipv6_conflict"`
	ConflictDetail        string      `json:"conflict_detail,omitempty"`
	HasBackup             bool        `json:"has_backup"`
	ManualEnableCmd       string      `json:"manual_enable_cmd,omitempty"`
	ManualRenewCmd        string      `json:"manual_renew_cmd,omitempty"`
	ManualRollbackCmd     string      `json:"manual_rollback_cmd,omitempty"`
	InstallHelperCmd      string      `json:"install_helper_cmd,omitempty"`
	Hint                  string      `json:"hint,omitempty"`
}

// ActionRequest represents a strictly validated request sent to the root helper or CLI.
type ActionRequest struct {
	TaskID           string `json:"task_id,omitempty"`
	Action           string `json:"action"`
	Iface            string `json:"iface,omitempty"`
	KeepIPv4DNS      bool   `json:"keep_ipv4_dns"`
	PrefixWatch      bool   `json:"prefix_watch"`
	TakeOverExisting bool   `json:"take_over_existing,omitempty"`
	RequestedAt      string `json:"requested_at,omitempty"`
}

// ActionResult represents the outcome of an enable/renew/rollback operation.
type ActionResult struct {
	TaskID       string          `json:"task_id,omitempty"`
	Action       string          `json:"action"`
	OK           bool            `json:"ok"`
	Message      string          `json:"message,omitempty"`
	Error        string          `json:"error,omitempty"`
	ChangedFiles []string        `json:"changed_files,omitempty"`
	CompletedAt  string          `json:"completed_at,omitempty"`
	Status       *HostIPv6Status `json:"status,omitempty"`
}

// ConnectivityResult summarizes an on-demand direct TCP6/TLS/HEAD probe to AWS CloudFront.
type ConnectivityResult struct {
	OK         bool   `json:"ok"`
	Target     string `json:"target"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	LatencyMS  int64  `json:"latency_ms,omitempty"`
	HTTPStatus int    `json:"http_status,omitempty"`
	CfPop      string `json:"cf_pop,omitempty"`
	Error      string `json:"error,omitempty"`
}

// IsVirtualIface reports whether name belongs to a loopback/VPN/container virtual interface.
func IsVirtualIface(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" || virtualIfaceExact[n] {
		return true
	}
	for _, pfx := range virtualIfacePrefixes {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	return false
}

// ValidateIfaceName enforces a safe allowlist for physical interface names.
func ValidateIfaceName(name string) error {
	name = strings.TrimSpace(name)
	if !ifaceNameRe.MatchString(name) {
		return fmt.Errorf("无效网卡名 %q", name)
	}
	if IsVirtualIface(name) {
		return fmt.Errorf("不支持操作虚拟/隧道网卡 %q", name)
	}
	return nil
}

// ValidateAction ensures only allowlisted host-net actions are accepted.
func ValidateAction(action string) error {
	switch strings.TrimSpace(action) {
	case ActionEnableIPv6, ActionRenewIPv6, ActionRollbackIPv6:
		return nil
	default:
		return fmt.Errorf("不支持的操作 %q", action)
	}
}

// IsPublicGlobalV6 reports whether addr is a real publicly routable global unicast IPv6 address
// (excluding loopback, link-local, multicast, IPv4-mapped, and ULA fc00::/7).
func IsPublicGlobalV6(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.Is6() && !addr.Is4In6() && addr.IsGlobalUnicast() && !addr.IsPrivate()
}
