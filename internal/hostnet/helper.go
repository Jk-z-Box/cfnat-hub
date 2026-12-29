package hostnet

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	StateDir           = "/var/lib/cfnat"
	ReqJSONPath        = "/var/lib/cfnat/net-action.req.json"
	ReqMarkerPath      = "/var/lib/cfnat/net-action-request"
	ResJSONPath        = "/var/lib/cfnat/net-action.res.json"
	LockPath           = "/var/lib/cfnat/net-action.lock"
	HelperServicePath  = "/etc/systemd/system/cfnat-hub-net.service"
	HelperPathUnitPath = "/etc/systemd/system/cfnat-hub-net.path"
)

func randomTaskID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// SubmitRequest executes a host-net action directly if running as root, or dispatches it
// via the root-privileged systemd.path helper (cfnat-hub-net.path) when running sandboxed.
func SubmitRequest(ctx context.Context, req ActionRequest) (ActionResult, error) {
	if err := ValidateAction(req.Action); err != nil {
		return ActionResult{Action: req.Action, Error: err.Error()}, err
	}
	if req.Action != ActionRollbackIPv6 && strings.TrimSpace(req.Iface) != "" {
		if err := ValidateIfaceName(req.Iface); err != nil {
			return ActionResult{Action: req.Action, Error: err.Error()}, err
		}
	}
	if req.TaskID == "" {
		req.TaskID = randomTaskID()
	}
	req.RequestedAt = time.Now().Format(time.RFC3339)

	// Direct execution when already root (e.g. CLI or test).
	if os.Geteuid() == 0 {
		return dispatchAction(DefaultExecDeps(), req), nil
	}

	if _, err := os.Stat(HelperPathUnitPath); err != nil {
		return ActionResult{Action: req.Action, Error: "未安装 root 网络助手 cfnat-hub-net.path，请使用页面提供的命令行一键执行"}, errors.New("未安装 root 网络助手")
	}

	if err := os.MkdirAll(StateDir, 0750); err != nil {
		return ActionResult{}, err
	}
	raw, err := json.Marshal(req)
	if err != nil {
		return ActionResult{}, err
	}
	tmpReq := ReqJSONPath + ".tmp"
	if err := os.WriteFile(tmpReq, raw, 0640); err != nil {
		return ActionResult{}, err
	}
	if err := os.Rename(tmpReq, ReqJSONPath); err != nil {
		return ActionResult{}, err
	}
	if err := os.WriteFile(ReqMarkerPath, []byte(req.TaskID+"\n"), 0640); err != nil {
		return ActionResult{}, err
	}

	waitCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-waitCtx.Done():
			return ActionResult{TaskID: req.TaskID, Action: req.Action, Error: "等待 root 网络助手响应超时"}, waitCtx.Err()
		case <-ticker.C:
			data, rerr := os.ReadFile(ResJSONPath)
			if rerr != nil {
				continue
			}
			var res ActionResult
			if json.Unmarshal(data, &res) == nil && res.TaskID == req.TaskID {
				return res, nil
			}
		}
	}
}

func dispatchAction(deps ExecDeps, req ActionRequest) ActionResult {
	switch req.Action {
	case ActionEnableIPv6:
		return EnableIPv6(deps, req)
	case ActionRenewIPv6:
		res := RenewIPv6(deps, req.Iface)
		res.TaskID = req.TaskID
		return res
	case ActionRollbackIPv6:
		res := RollbackIPv6(deps)
		res.TaskID = req.TaskID
		return res
	default:
		return ActionResult{
			TaskID: req.TaskID,
			Action: req.Action,
			Error:  "不支持的操作: " + req.Action,
		}
	}
}

// ApplyPendingRequest is invoked by root systemd unit cfnat-hub-net.service.
func ApplyPendingRequest() error {
	if os.Geteuid() != 0 {
		return errors.New("需要 root 权限运行 apply-request")
	}
	if err := os.MkdirAll(StateDir, 0750); err != nil {
		return err
	}
	lockFile, err := os.OpenFile(LockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer lockFile.Close()
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()

	_ = os.Remove(ReqMarkerPath)
	raw, err := os.ReadFile(ReqJSONPath)
	if err != nil {
		return err
	}
	var req ActionRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		writeResultFile(ActionResult{Error: "请求 JSON 解析失败: " + err.Error()})
		_ = os.Remove(ReqJSONPath)
		return err
	}
	if err := ValidateAction(req.Action); err != nil {
		writeResultFile(ActionResult{TaskID: req.TaskID, Action: req.Action, Error: err.Error()})
		_ = os.Remove(ReqJSONPath)
		return err
	}

	res := dispatchAction(DefaultExecDeps(), req)
	writeResultFile(res)
	_ = os.Remove(ReqJSONPath)
	return nil
}

func writeResultFile(res ActionResult) {
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		return
	}
	tmp := ResJSONPath + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0640); err != nil {
		return
	}
	if u, err := user.Lookup("cfnat"); err == nil {
		uid, _ := strconv.Atoi(u.Uid)
		gid, _ := strconv.Atoi(u.Gid)
		_ = os.Chown(tmp, uid, gid)
	}
	_ = os.Chmod(tmp, 0640)
	_ = os.Rename(tmp, ResJSONPath)
}

// InstallHelper installs and enables cfnat-hub-net.service + cfnat-hub-net.path on systemd hosts.
func InstallHelper() error {
	if os.Geteuid() != 0 {
		return errors.New("请使用 root 或 sudo 运行 install-helper")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		return errors.New("当前系统未运行 systemd，无需安装 cfnat-hub-net.path")
	}
	bin := defaultBinaryPath
	if exe, err := os.Executable(); err == nil && filepath.IsAbs(exe) {
		if realExe, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			bin = realExe
		} else {
			bin = exe
		}
	}
	svc := fmt.Sprintf(`[Unit]
Description=Apply cfnat-hub host IPv6 network request safely

[Service]
Type=oneshot
ExecStart=%s host-net apply-request
`, bin)
	pathUnit := fmt.Sprintf(`[Unit]
Description=Watch cfnat-hub host IPv6 network request

[Path]
PathExists=%s
Unit=cfnat-hub-net.service

[Install]
WantedBy=multi-user.target
`, ReqMarkerPath)

	if err := os.WriteFile(HelperServicePath, []byte(svc), 0644); err != nil {
		return err
	}
	if err := os.WriteFile(HelperPathUnitPath, []byte(pathUnit), 0644); err != nil {
		return err
	}
	if out, err := exec.Command("systemctl", "daemon-reload").CombinedOutput(); err != nil {
		return fmt.Errorf("systemctl daemon-reload 失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("systemctl", "enable", "--now", "cfnat-hub-net.path").CombinedOutput(); err != nil {
		return fmt.Errorf("启用 cfnat-hub-net.path 失败: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UninstallHelper stops, disables, and removes the cfnat-hub-net systemd units.
func UninstallHelper() error {
	if os.Geteuid() != 0 {
		return errors.New("请使用 root 或 sudo 运行 uninstall-helper")
	}
	_ = exec.Command("systemctl", "disable", "--now", "cfnat-hub-net.path").Run()
	_ = os.Remove(HelperServicePath)
	_ = os.Remove(HelperPathUnitPath)
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}
