package hostnet

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	RollbackStatePath    = "/var/lib/cfnat/hostnet-rollback.json"
	interfacesPath       = "/etc/network/interfaces"
	interfacesBackupPath = "/etc/network/interfaces.cfnat-pre-ipv6.bak"
	dhcpcdConfPath       = "/etc/dhcpcd.conf"
	dhcpcdBackupPath     = "/etc/dhcpcd.conf.cfnat-pre-ipv6.bak"
	dhcpcdExitHookPath   = "/etc/dhcpcd.exit-hook"
	dhclientNoDNSHook    = "/etc/dhcp/dhclient-enter-hooks.d/cfnat-no-v6-dns"
	sysctlDropinPath     = "/etc/sysctl.d/99-cfnat-ipv6.conf"
	managedHookHeader    = "# cfnat-hub managed:"
)

func managedBegin(iface string) string {
	return "# BEGIN cfnat-hub managed ipv6 (" + iface + ")"
}

func managedEnd(iface string) string {
	return "# END cfnat-hub managed ipv6 (" + iface + ")"
}

func netplanDropinPath(iface string) string {
	return "/etc/netplan/99-cfnat-ipv6-" + iface + ".yaml"
}

// ExecDeps abstracts privileged command execution and sleeps for unit testing.
type ExecDeps struct {
	Probe ProbeDeps
	Run   func(name string, args ...string) ([]byte, error)
	Sleep func(d time.Duration)
}

// DefaultExecDeps returns ExecDeps wired to the live operating system.
func DefaultExecDeps() ExecDeps {
	return ExecDeps{
		Probe: DefaultDeps(),
		Run: func(name string, args ...string) ([]byte, error) {
			cmd := exec.Command(name, args...)
			return cmd.CombinedOutput()
		},
		Sleep: time.Sleep,
	}
}

// RollbackState records files and properties changed so RollbackIPv6 can cleanly revert them.
type RollbackState struct {
	Stack             string   `json:"stack"`
	Iface             string   `json:"iface"`
	InterfacesBackup  string   `json:"interfaces_backup,omitempty"`
	DhcpcdConfBackup  string   `json:"dhcpcd_conf_backup,omitempty"`
	CreatedFiles      []string `json:"created_files,omitempty"`
	NMConnName        string   `json:"nm_conn_name,omitempty"`
	NMPrevMethod      string   `json:"nm_prev_method,omitempty"`
	NMPrevIgnoreDNS   string   `json:"nm_prev_ignore_dns,omitempty"`
	SysctlCreated     bool     `json:"sysctl_created,omitempty"`
	UpdatedAt         string   `json:"updated_at,omitempty"`
}

func (e ExecDeps) path(abs string) string {
	return e.Probe.path(abs)
}

func (e ExecDeps) run(name string, args ...string) ([]byte, error) {
	if e.Run == nil {
		return nil, fmt.Errorf("未配置命令执行器")
	}
	return e.Run(name, args...)
}

func (e ExecDeps) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
	}
}

func (e ExecDeps) writeFile(abs string, data []byte, perm os.FileMode) error {
	full := e.path(abs)
	if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
		return err
	}
	tmp := full + ".cfnat.tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	return os.Rename(tmp, full)
}

func (e ExecDeps) copyBackupIfAbsent(srcAbs, bakAbs string) (bool, error) {
	bakFull := e.path(bakAbs)
	if _, err := os.Stat(bakFull); err == nil {
		return false, nil
	}
	raw, err := os.ReadFile(e.path(srcAbs))
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(bakFull, raw, 0644); err != nil {
		return false, err
	}
	return true, nil
}

func (e ExecDeps) restoreBackup(bakAbs, dstAbs string) error {
	raw, err := os.ReadFile(e.path(bakAbs))
	if err != nil {
		return err
	}
	return e.writeFile(dstAbs, raw, 0644)
}

func (e ExecDeps) saveRollback(rb RollbackState) error {
	rb.UpdatedAt = time.Now().Format(time.RFC3339)
	b, err := json.MarshalIndent(rb, "", "  ")
	if err != nil {
		return err
	}
	return e.writeFile(RollbackStatePath, append(b, '\n'), 0640)
}

func (e ExecDeps) loadRollback() (*RollbackState, error) {
	raw, err := os.ReadFile(e.path(RollbackStatePath))
	if err != nil {
		return nil, err
	}
	var rb RollbackState
	if err := json.Unmarshal(raw, &rb); err != nil {
		return nil, err
	}
	return &rb, nil
}

func (e ExecDeps) appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// EnableIPv6 configures DHCPv6/RA persistence on the target Debian/Ubuntu interface.
func EnableIPv6(deps ExecDeps, req ActionRequest) ActionResult {
	res := ActionResult{Action: ActionEnableIPv6, TaskID: req.TaskID, CompletedAt: time.Now().Format(time.RFC3339)}
	st := Probe(deps.Probe, req.Iface)
	iface := strings.TrimSpace(req.Iface)
	if iface == "" {
		iface = st.DefaultIface
	}
	if err := ValidateIfaceName(iface); err != nil {
		res.Error = err.Error()
		res.Status = &st
		return res
	}
	if !st.Supported {
		res.Error = "当前环境不支持自动写入 IPv6 配置: " + st.StackDetail
		if st.Hint != "" {
			res.Error += "（" + st.Hint + "）"
		}
		res.Status = &st
		return res
	}

	rb := RollbackState{Stack: st.Stack, Iface: iface}
	if prev, err := deps.loadRollback(); err == nil && prev.Iface == iface {
		rb = *prev
		rb.Stack = st.Stack
	}

	// Ensure kernel IPv6 is enabled if disabled via sysctl.
	if st.DisableIPv6All == 1 || st.DisableIPv6Iface == 1 {
		body := fmt.Sprintf("%s enable ipv6 on %s\nnet.ipv6.conf.all.disable_ipv6 = 0\nnet.ipv6.conf.default.disable_ipv6 = 0\nnet.ipv6.conf.%s.disable_ipv6 = 0\n", managedHookHeader, iface, iface)
		if err := deps.writeFile(sysctlDropinPath, []byte(body), 0644); err != nil {
			res.Error = "写入 sysctl IPv6 配置失败: " + err.Error()
			return res
		}
		rb.SysctlCreated = true
		rb.CreatedFiles = deps.appendUnique(rb.CreatedFiles, sysctlDropinPath)
		res.ChangedFiles = append(res.ChangedFiles, sysctlDropinPath)
		_, _ = deps.run("sysctl", "-p", sysctlDropinPath)
	}

	var err error
	switch st.Stack {
	case StackIfupdownDhcpcd:
		err = enableIfupdownDhcpcd(deps, req, iface, &rb, &res)
	case StackIfupdownDhclient:
		err = enableIfupdownDhclient(deps, req, iface, &rb, &res)
	case StackNetplan:
		err = enableNetplan(deps, req, iface, &rb, &res)
	case StackNetworkManager:
		err = enableNetworkManager(deps, req, iface, &rb, &res)
	case StackSystemdNetworkd:
		err = enableSystemdNetworkd(deps, req, iface, &rb, &res)
	default:
		err = fmt.Errorf("不支持的网络栈: %s", st.Stack)
	}
	if err != nil {
		res.Error = err.Error()
		updated := Probe(deps.Probe, iface)
		res.Status = &updated
		return res
	}

	if err := deps.saveRollback(rb); err != nil {
		res.Error = "配置已应用，但保存回滚记录失败: " + err.Error()
		updated := Probe(deps.Probe, iface)
		res.Status = &updated
		return res
	}

	updated := Probe(deps.Probe, iface)
	res.Status = &updated
	res.OK = true
	if updated.IPv6Ready {
		res.Message = fmt.Sprintf("已在 %s 开启并验证公网 IPv6（%s）", iface, strings.Join(updated.GlobalAddrs, ", "))
	} else {
		res.Message = fmt.Sprintf("已在 %s 写入 IPv6 配置，暂未获取到公网 IPv6 地址（请确认上游路由器已开启 IPv6/DHCPv6）", iface)
	}
	res.CompletedAt = time.Now().Format(time.RFC3339)
	return res
}

func enableIfupdownDhcpcd(deps ExecDeps, req ActionRequest, iface string, rb *RollbackState, res *ActionResult) error {
	raw, err := os.ReadFile(deps.path(interfacesPath))
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", interfacesPath, err)
	}
	content := string(raw)
	if conflict := findUnmanagedIfupdownIPv6(content, iface); conflict != "" && !req.TakeOverExisting {
		return fmt.Errorf("检测到 %s 中存在未受管 IPv6 配置（%s）；如需覆盖请勾选「接管并备份现有手工 IPv6 配置段」", interfacesPath, conflict)
	}
	extras, _ := filepath.Glob(deps.path("/etc/network/interfaces.d/*"))
	for _, f := range extras {
		if eraw, eerr := os.ReadFile(f); eerr == nil {
			if conflict := findUnmanagedIfupdownIPv6(string(eraw), iface); conflict != "" {
				return fmt.Errorf("检测到 %s 中存在未受管 IPv6 配置（%s），请先手动清理避免重复定义", filepath.Base(f), conflict)
			}
		}
	}

	if _, err := deps.copyBackupIfAbsent(interfacesPath, interfacesBackupPath); err != nil {
		return fmt.Errorf("备份 %s 失败: %w", interfacesPath, err)
	}
	rb.InterfacesBackup = interfacesBackupPath

	if req.TakeOverExisting {
		content = removeUnmanagedIfupdownIPv6(content, iface)
	}
	stanza := fmt.Sprintf("%s\niface %s inet6 manual\n    up /usr/sbin/dhcpcd -6 -b -q $IFACE\n    down /usr/sbin/dhcpcd -6 -x $IFACE || true\n%s\n",
		managedBegin(iface), iface, managedEnd(iface))
	nextContent := upsertManagedBlock(content, managedBegin(iface), managedEnd(iface), stanza)
	if err := deps.writeFile(interfacesPath, []byte(nextContent), 0644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", interfacesPath, err)
	}
	res.ChangedFiles = append(res.ChangedFiles, interfacesPath)

	// Dry-run validate ifupdown configuration before proceeding.
	if out, err := deps.run("ifup", "--force", "--no-act", iface); err != nil {
		_ = deps.restoreBackup(interfacesBackupPath, interfacesPath)
		return fmt.Errorf("ifup 预检失败（已自动回滚 %s）: %v %s", interfacesPath, err, strings.TrimSpace(string(out)))
	}

	if req.KeepIPv4DNS {
		if deps.Probe.exists(dhcpcdConfPath) {
			if _, err := deps.copyBackupIfAbsent(dhcpcdConfPath, dhcpcdBackupPath); err != nil {
				return fmt.Errorf("备份 %s 失败: %w", dhcpcdConfPath, err)
			}
			rb.DhcpcdConfBackup = dhcpcdBackupPath
			dRaw, err := os.ReadFile(deps.path(dhcpcdConfPath))
			if err == nil && !hasExactLine(string(dRaw), "nohook resolv.conf") {
				updated := strings.TrimRight(string(dRaw), "\n") + "\n\n" + managedHookHeader + " keep ipv4 dns\nnohook resolv.conf\n"
				if err := deps.writeFile(dhcpcdConfPath, []byte(updated), 0644); err != nil {
					return fmt.Errorf("写入 %s 失败: %w", dhcpcdConfPath, err)
				}
				res.ChangedFiles = append(res.ChangedFiles, dhcpcdConfPath)
			}
		}
		_, _ = deps.run("resolvconf", "-d", iface+".dhcp6")
		_, _ = deps.run("resolvconf", "-d", iface+".ra")
	}

	if req.PrefixWatch {
		hook := buildDHCPCDExitHook(deps.Probe.binPath())
		if err := deps.writeFile(dhcpcdExitHookPath, []byte(hook), 0644); err != nil {
			return fmt.Errorf("写入 %s 失败: %w", dhcpcdExitHookPath, err)
		}
		if out, err := deps.run("sh", "-n", deps.path(dhcpcdExitHookPath)); err != nil {
			_ = os.Remove(deps.path(dhcpcdExitHookPath))
			return fmt.Errorf("dhcpcd.exit-hook 语法检查失败: %v %s", err, strings.TrimSpace(string(out)))
		}
		rb.CreatedFiles = deps.appendUnique(rb.CreatedFiles, dhcpcdExitHookPath)
		res.ChangedFiles = append(res.ChangedFiles, dhcpcdExitHookPath)
	}

	_, _ = deps.run("/usr/sbin/dhcpcd", "-6", "-k", iface)
	deps.sleep(1 * time.Second)
	if out, err := deps.run("/usr/sbin/dhcpcd", "-6", "-b", "-q", iface); err != nil {
		return fmt.Errorf("启动 dhcpcd -6 失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	waitForGlobalIPv6(deps, iface, 5*time.Second)
	return nil
}

func enableIfupdownDhclient(deps ExecDeps, req ActionRequest, iface string, rb *RollbackState, res *ActionResult) error {
	raw, err := os.ReadFile(deps.path(interfacesPath))
	if err != nil {
		return fmt.Errorf("读取 %s 失败: %w", interfacesPath, err)
	}
	content := string(raw)
	if conflict := findUnmanagedIfupdownIPv6(content, iface); conflict != "" && !req.TakeOverExisting {
		return fmt.Errorf("检测到 %s 中存在未受管 IPv6 配置（%s）；如需覆盖请勾选「接管并备份现有手工 IPv6 配置段」", interfacesPath, conflict)
	}
	if _, err := deps.copyBackupIfAbsent(interfacesPath, interfacesBackupPath); err != nil {
		return fmt.Errorf("备份 %s 失败: %w", interfacesPath, err)
	}
	rb.InterfacesBackup = interfacesBackupPath

	if req.TakeOverExisting {
		content = removeUnmanagedIfupdownIPv6(content, iface)
	}
	stanza := fmt.Sprintf("%s\niface %s inet6 dhcp\n    accept_ra 1\n%s\n",
		managedBegin(iface), iface, managedEnd(iface))
	nextContent := upsertManagedBlock(content, managedBegin(iface), managedEnd(iface), stanza)
	if err := deps.writeFile(interfacesPath, []byte(nextContent), 0644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", interfacesPath, err)
	}
	res.ChangedFiles = append(res.ChangedFiles, interfacesPath)

	if req.KeepIPv4DNS {
		hook := managedHookHeader + " keep ipv4 dns\nif [ \"${reason:-}\" = \"BOUND6\" ] || [ \"${reason:-}\" = \"RENEW6\" ] || [ \"${reason:-}\" = \"REBIND6\" ]; then\n    unset new_dhcp6_name_servers new_dhcp6_domain_search\nfi\n"
		if err := deps.writeFile(dhclientNoDNSHook, []byte(hook), 0644); err != nil {
			return fmt.Errorf("写入 %s 失败: %w", dhclientNoDNSHook, err)
		}
		rb.CreatedFiles = deps.appendUnique(rb.CreatedFiles, dhclientNoDNSHook)
		res.ChangedFiles = append(res.ChangedFiles, dhclientNoDNSHook)
	}

	if out, err := deps.run("ifup", "--force", "--no-act", iface); err != nil {
		_ = deps.restoreBackup(interfacesBackupPath, interfacesPath)
		return fmt.Errorf("ifup 预检失败（已自动回滚 %s）: %v %s", interfacesPath, err, strings.TrimSpace(string(out)))
	}
	_, _ = deps.run("ifup", "--force", iface)
	waitForGlobalIPv6(deps, iface, 5*time.Second)
	return nil
}

func enableNetplan(deps ExecDeps, req ActionRequest, iface string, rb *RollbackState, res *ActionResult) error {
	path := netplanDropinPath(iface)
	var b strings.Builder
	b.WriteString(managedHookHeader + " netplan ipv6 drop-in\n")
	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	b.WriteString(fmt.Sprintf("    %s:\n      dhcp6: true\n      accept-ra: true\n", iface))
	if req.KeepIPv4DNS {
		b.WriteString("      dhcp6-overrides:\n        use-dns: false\n")
	}
	if err := deps.writeFile(path, []byte(b.String()), 0600); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	if out, err := deps.run("netplan", "generate"); err != nil {
		_ = os.Remove(deps.path(path))
		return fmt.Errorf("netplan generate 校验失败（已自动删除叠加文件）: %v %s", err, strings.TrimSpace(string(out)))
	}
	rb.CreatedFiles = deps.appendUnique(rb.CreatedFiles, path)
	res.ChangedFiles = append(res.ChangedFiles, path)
	if out, err := deps.run("netplan", "apply"); err != nil {
		return fmt.Errorf("netplan apply 失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	waitForGlobalIPv6(deps, iface, 5*time.Second)
	return nil
}

func enableNetworkManager(deps ExecDeps, req ActionRequest, iface string, rb *RollbackState, res *ActionResult) error {
	out, err := deps.run("nmcli", "-t", "-f", "NAME,DEVICE", "con", "show", "--active")
	if err != nil {
		return fmt.Errorf("读取 NetworkManager 活动连接失败: %v", err)
	}
	connName := ""
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		parts := strings.SplitN(sc.Text(), ":", 2)
		if len(parts) == 2 && strings.TrimSpace(parts[1]) == iface {
			connName = strings.TrimSpace(parts[0])
			break
		}
	}
	if connName == "" {
		return fmt.Errorf("未找到网卡 %s 对应的活动 NetworkManager 连接", iface)
	}
	if rb.NMConnName == "" {
		rb.NMConnName = connName
		if m, err := deps.run("nmcli", "-g", "ipv6.method", "con", "show", connName); err == nil {
			rb.NMPrevMethod = strings.TrimSpace(string(m))
		}
		if d, err := deps.run("nmcli", "-g", "ipv6.ignore-auto-dns", "con", "show", connName); err == nil {
			rb.NMPrevIgnoreDNS = strings.TrimSpace(string(d))
		}
	}
	args := []string{"con", "mod", connName, "ipv6.method", "auto"}
	if req.KeepIPv4DNS {
		args = append(args, "ipv6.ignore-auto-dns", "yes")
	}
	if out, err := deps.run("nmcli", args...); err != nil {
		return fmt.Errorf("修改 NetworkManager 配置失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := deps.run("nmcli", "con", "up", connName); err != nil {
		return fmt.Errorf("应用 NetworkManager 连接失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	waitForGlobalIPv6(deps, iface, 5*time.Second)
	return nil
}

func enableSystemdNetworkd(deps ExecDeps, req ActionRequest, iface string, rb *RollbackState, res *ActionResult) error {
	out, err := deps.run("networkctl", "status", iface)
	if err != nil {
		return fmt.Errorf("查询 networkctl 状态失败: %v", err)
	}
	netFile := ""
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "Network File:") {
			netFile = strings.TrimSpace(strings.TrimPrefix(line, "Network File:"))
			break
		}
	}
	if netFile == "" {
		return fmt.Errorf("未找到网卡 %s 对应的 systemd-networkd .network 文件", iface)
	}
	dropin := "/etc/systemd/network/" + filepath.Base(netFile) + ".d/99-cfnat-ipv6.conf"
	var b strings.Builder
	b.WriteString(managedHookHeader + " systemd-networkd ipv6 drop-in\n")
	b.WriteString("[Network]\nDHCP=ipv6\nIPv6AcceptRA=yes\n")
	if req.KeepIPv4DNS {
		b.WriteString("\n[DHCPv6]\nUseDNS=no\n\n[IPv6AcceptRA]\nUseDNS=no\n")
	}
	if err := deps.writeFile(dropin, []byte(b.String()), 0644); err != nil {
		return fmt.Errorf("写入 %s 失败: %w", dropin, err)
	}
	rb.CreatedFiles = deps.appendUnique(rb.CreatedFiles, dropin)
	res.ChangedFiles = append(res.ChangedFiles, dropin)
	if out, err := deps.run("networkctl", "reload"); err != nil {
		return fmt.Errorf("networkctl reload 失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	_, _ = deps.run("networkctl", "reconfigure", iface)
	waitForGlobalIPv6(deps, iface, 5*time.Second)
	return nil
}

// RenewIPv6 triggers an immediate IPv6 lease refresh on the active network stack.
func RenewIPv6(deps ExecDeps, iface string) ActionResult {
	res := ActionResult{Action: ActionRenewIPv6, CompletedAt: time.Now().Format(time.RFC3339)}
	st := Probe(deps.Probe, iface)
	if iface == "" {
		iface = st.DefaultIface
	}
	if err := ValidateIfaceName(iface); err != nil {
		res.Error = err.Error()
		res.Status = &st
		return res
	}
	var err error
	switch st.Stack {
	case StackIfupdownDhcpcd:
		_, _ = deps.run("/usr/sbin/dhcpcd", "-6", "-n", iface)
		deps.sleep(3 * time.Second)
		if !QuickIPv6ReadyWithDeps(deps.Probe) {
			_, _ = deps.run("/usr/sbin/dhcpcd", "-6", "-k", iface)
			deps.sleep(1 * time.Second)
			if out, rerr := deps.run("/usr/sbin/dhcpcd", "-6", "-b", "-q", iface); rerr != nil {
				err = fmt.Errorf("重启 dhcpcd -6 失败: %v %s", rerr, strings.TrimSpace(string(out)))
			}
			waitForGlobalIPv6(deps, iface, 4*time.Second)
		}
	case StackIfupdownDhclient:
		_, err = deps.run("dhclient", "-6", "-nw", iface)
		deps.sleep(2 * time.Second)
	case StackNetplan:
		_, err = deps.run("netplan", "apply")
		deps.sleep(2 * time.Second)
	case StackNetworkManager:
		_, err = deps.run("nmcli", "dev", "reapply", iface)
		deps.sleep(2 * time.Second)
	case StackSystemdNetworkd:
		_, err = deps.run("networkctl", "reconfigure", iface)
		deps.sleep(2 * time.Second)
	default:
		err = fmt.Errorf("当前网络栈 %s 不支持自动续约", st.Stack)
	}
	updated := Probe(deps.Probe, iface)
	res.Status = &updated
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.OK = true
	res.Message = fmt.Sprintf("已在 %s 触发 IPv6 续约", iface)
	res.CompletedAt = time.Now().Format(time.RFC3339)
	return res
}

// RollbackIPv6 reverts files and properties previously modified by EnableIPv6.
func RollbackIPv6(deps ExecDeps) ActionResult {
	res := ActionResult{Action: ActionRollbackIPv6, CompletedAt: time.Now().Format(time.RFC3339)}
	rb, err := deps.loadRollback()
	if err != nil {
		res.Error = "未找到可还原的 IPv6 配置记录"
		st := Probe(deps.Probe, "")
		res.Status = &st
		return res
	}

	if rb.InterfacesBackup != "" && deps.Probe.exists(rb.InterfacesBackup) {
		if err := deps.restoreBackup(rb.InterfacesBackup, interfacesPath); err != nil {
			res.Error = "还原 " + interfacesPath + " 失败: " + err.Error()
			return res
		}
		res.ChangedFiles = append(res.ChangedFiles, interfacesPath)
	}
	if rb.DhcpcdConfBackup != "" && deps.Probe.exists(rb.DhcpcdConfBackup) {
		if err := deps.restoreBackup(rb.DhcpcdConfBackup, dhcpcdConfPath); err != nil {
			res.Error = "还原 " + dhcpcdConfPath + " 失败: " + err.Error()
			return res
		}
		res.ChangedFiles = append(res.ChangedFiles, dhcpcdConfPath)
	}
	for _, f := range rb.CreatedFiles {
		full := deps.path(f)
		if f == dhcpcdExitHookPath {
			if raw, rerr := os.ReadFile(full); rerr == nil && !strings.HasPrefix(string(raw), managedHookHeader) {
				continue
			}
		}
		if err := os.Remove(full); err == nil {
			res.ChangedFiles = append(res.ChangedFiles, f)
		}
	}

	switch rb.Stack {
	case StackIfupdownDhcpcd:
		_, _ = deps.run("/usr/sbin/dhcpcd", "-6", "-k", rb.Iface)
	case StackNetplan:
		_, _ = deps.run("netplan", "apply")
	case StackNetworkManager:
		if rb.NMConnName != "" {
			args := []string{"con", "mod", rb.NMConnName}
			if rb.NMPrevMethod != "" {
				args = append(args, "ipv6.method", rb.NMPrevMethod)
			}
			if rb.NMPrevIgnoreDNS != "" {
				args = append(args, "ipv6.ignore-auto-dns", rb.NMPrevIgnoreDNS)
			}
			if len(args) > 3 {
				_, _ = deps.run("nmcli", args...)
				_, _ = deps.run("nmcli", "con", "up", rb.NMConnName)
			}
		}
	case StackSystemdNetworkd:
		_, _ = deps.run("networkctl", "reload")
		_, _ = deps.run("networkctl", "reconfigure", rb.Iface)
	}
	if rb.SysctlCreated {
		_, _ = deps.run("sysctl", "--system")
	}

	_ = os.Remove(deps.path(RollbackStatePath))
	updated := Probe(deps.Probe, rb.Iface)
	res.Status = &updated
	res.OK = true
	res.Message = fmt.Sprintf("已还原 %s 的 IPv6 配置改动", rb.Iface)
	res.CompletedAt = time.Now().Format(time.RFC3339)
	return res
}

func waitForGlobalIPv6(deps ExecDeps, iface string, maxWait time.Duration) {
	if deps.Sleep == nil {
		return
	}
	deadline := time.Now().Add(maxWait)
	for time.Now().Before(deadline) {
		if ifaces, err := deps.Probe.Interfaces(); err == nil {
			for _, ifi := range ifaces {
				if ifi.Name != iface {
					continue
				}
				for _, a := range ifi.Addrs {
					if IsPublicGlobalV6(a) {
						return
					}
				}
			}
		}
		deps.sleep(500 * time.Millisecond)
	}
}

func buildDHCPCDExitHook(binPath string) string {
	return fmt.Sprintf(`%s fast DHCPv6 re-acquire on PPPoE prefix change (zero Python dependency)
_cfnat_v6_prefix_guard() {
    [ "${reason:-}" = "ROUTERADVERT" ] || return 0
    [ -n "${interface:-}" ] || return 0
    [ -n "${nd1_prefix_information1_prefix:-}" ] || return 0
    [ -n "${nd1_prefix_information1_length:-}" ] || return 0
    [ "${nd1_prefix_information1_vltime:-0}" != "0" ] || return 0
    [ "${nd1_prefix_information1_pltime:-0}" != "0" ] || return 0
    [ -x "%s" ] || return 0

    _res=$("%s" host-net check-prefix --ra "${nd1_prefix_information1_prefix}/${nd1_prefix_information1_length}" --iface "$interface" 2>/dev/null || echo ignore)
    [ "$_res" = "mismatch" ] || return 0

    _stamp="/run/dhcpcd-v6-rebind-${interface}.ts"
    _now=$(date +%%s)
    if [ -f "$_stamp" ]; then
        _prev=$(cat "$_stamp" 2>/dev/null || echo 0)
        if [ $((_now - _prev)) -lt 30 ]; then
            return 0
        fi
    fi
    echo "$_now" > "$_stamp"

    logger -t dhcpcd-v6-hook "Detected IPv6 RA prefix change on $interface (${nd1_prefix_information1_prefix}/${nd1_prefix_information1_length}); triggering DHCPv6 re-acquire"
    if command -v systemd-run >/dev/null 2>&1; then
        systemd-run --no-block --quiet --collect --unit="dhcpcd-v6-rebind-${interface}-${_now}" /bin/sh -c '
            _iface="$1"; _ra="$2"; _bin="$3"
            /usr/sbin/dhcpcd -6 -n "$_iface" 2>/dev/null || true
            sleep 4
            _check=$("$_bin" host-net check-prefix --ra "$_ra" --iface "$_iface" 2>/dev/null || echo match)
            if [ "$_check" = "mismatch" ]; then
                logger -t dhcpcd-v6-hook "DHCPv6 renew did not switch prefix on $_iface; restarting dhcpcd -6"
                /usr/sbin/dhcpcd -6 -k "$_iface" 2>/dev/null || true
                sleep 1
                /usr/sbin/dhcpcd -6 -b -q "$_iface"
            fi
        ' _ "$interface" "${nd1_prefix_information1_prefix}/${nd1_prefix_information1_length}" "%s" >/dev/null 2>&1 || true
    fi
}
_cfnat_v6_prefix_guard
`, managedHookHeader, binPath, binPath, binPath)
}

func upsertManagedBlock(content, begin, end, block string) string {
	lines := strings.Split(content, "\n")
	var out []string
	inBlock := false
	replaced := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == begin {
			if !replaced {
				out = append(out, strings.TrimRight(block, "\n"))
				replaced = true
			}
			inBlock = true
			continue
		}
		if trimmed == end {
			inBlock = false
			continue
		}
		if !inBlock {
			out = append(out, line)
		}
	}
	res := strings.Join(out, "\n")
	if !replaced {
		res = strings.TrimRight(res, "\n") + "\n\n" + strings.TrimRight(block, "\n") + "\n"
	} else if !strings.HasSuffix(res, "\n") {
		res += "\n"
	}
	return res
}

func removeUnmanagedIfupdownIPv6(content, iface string) string {
	begin := managedBegin(iface)
	end := managedEnd(iface)
	lines := strings.Split(content, "\n")
	var out []string
	inManaged := false
	skippingStanza := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == begin {
			inManaged = true
			skippingStanza = false
			out = append(out, line)
			continue
		}
		if trimmed == end {
			inManaged = false
			out = append(out, line)
			continue
		}
		if inManaged {
			out = append(out, line)
			continue
		}
		if skippingStanza {
			if trimmed == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
				continue
			}
			skippingStanza = false
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 3 && fields[0] == "iface" && fields[1] == iface && fields[2] == "inet6" {
			skippingStanza = true
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "\n")
}

func hasExactLine(content, target string) bool {
	sc := bufio.NewScanner(strings.NewReader(content))
	for sc.Scan() {
		if strings.TrimSpace(sc.Text()) == target {
			return true
		}
	}
	return false
}
