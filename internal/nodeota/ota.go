package nodeota

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/netutil"
)

const (
	MaxBinaryBytes = 64 << 20 // 64 MiB
	InstallBinPath = "/usr/local/bin/cfnat"
	BackupBinPath  = "/usr/local/bin/cfnat.bak"
)

var (
	elfMagic = []byte{0x7f, 'E', 'L', 'F'}

	// Detection paths (overridable in unit tests).
	openwrtReleasePath = "/etc/openwrt_release"
	systemdWatcherPath = "/etc/systemd/system/cfnat-hub-update.path"
	systemdRuntimeDir  = "/run/systemd/system"
)

// RuntimeInfo describes the node's architecture, init system, and remote OTA readiness.
type RuntimeInfo struct {
	Arch       string
	InitSystem string // "systemd" | "openwrt" | "direct"
	OTAReady   bool
}

// DetectRuntime inspects the local environment to report OTA capability to the management server.
func DetectRuntime() RuntimeInfo {
	info := RuntimeInfo{
		Arch:       runtime.GOARCH,
		InitSystem: "direct",
		OTAReady:   false,
	}
	if fileExists(openwrtReleasePath) {
		info.InitSystem = "openwrt"
		info.OTAReady = os.Geteuid() == 0
		return info
	}
	if fileExists(systemdWatcherPath) {
		info.InitSystem = "systemd"
		info.OTAReady = true
		return info
	}
	if fileExists(systemdRuntimeDir) {
		info.InitSystem = "systemd"
		info.OTAReady = false
		return info
	}
	return info
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// BuildBaseHTTPURL derives the management server HTTP(S) base URL matching BuildWSURL.
func BuildBaseHTTPURL(cfg config.NodeHubConfig) (string, error) {
	host := hubproto.CleanHost(cfg.ServerHost)
	if host == "" {
		return "", errors.New("管理端地址不能为空")
	}
	if cfg.ConnectionMode == "cdn" {
		return (&url.URL{Scheme: "https", Host: host}).String(), nil
	}
	scheme := "http"
	if cfg.UseTLS {
		scheme = "https"
	}
	port := cfg.ServerPort
	if port < 1 || port > 65535 {
		port = 8787
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return (&url.URL{Scheme: scheme, Host: fmt.Sprintf("%s:%d", host, port)}).String(), nil
}

// UpdateRequestFile is written to <stateDir>/update-request.json for the root systemd watcher.
type UpdateRequestFile struct {
	TaskID     string `json:"task_id"`
	Version    string `json:"version"`
	SHA256     string `json:"sha256"`
	StagedBin  string `json:"staged_bin"`
	ConfigPath string `json:"config_path"`
}

// UpdateResult is written to <stateDir>/update-result.json by the root systemd watcher.
type UpdateResult struct {
	TaskID  string `json:"task_id"`
	Status  string `json:"status"` // "success" | "failed"
	Version string `json:"version,omitempty"`
	Error   string `json:"error,omitempty"`
}

// Manager coordinates downloading, verifying, and applying remote OTA updates safely.
type Manager struct {
	stateDir       string
	configPath     string
	currentVersion string
	httpClient     *http.Client
	runtimeFn      func() RuntimeInfo
	applyFn        func(ctx context.Context, req hubproto.NodeUpdatePayload, stagedPath string, rt RuntimeInfo, report func(hubproto.NodeUpdateStatusPayload)) error

	mu         sync.Mutex
	inProgress bool
}

func NewManager(stateDir, configPath, currentVersion string) *Manager {
	if stateDir == "" {
		stateDir = "/var/lib/cfnat"
	}
	if configPath == "" {
		configPath = "/etc/cfnat/config.json"
	}
	return &Manager{
		stateDir:       stateDir,
		configPath:     configPath,
		currentVersion: currentVersion,
		httpClient: &http.Client{
			Timeout:   3 * time.Minute,
			Transport: netutil.NewPreferIPv4Transport(),
		},
		runtimeFn: DetectRuntime,
	}
}

func (m *Manager) stagingDir() string        { return filepath.Join(m.stateDir, "update-staging") }
func (m *Manager) stagedBinPath() string     { return filepath.Join(m.stagingDir(), "cfnat.bin") }
func (m *Manager) requestJSONPath() string   { return filepath.Join(m.stateDir, "update-request.json") }
func (m *Manager) requestMarkerPath() string { return filepath.Join(m.stateDir, "update-request") }
func (m *Manager) resultJSONPath() string    { return filepath.Join(m.stateDir, "update-result.json") }

// ConsumeStartupResult reads and deletes any update-result.json left behind by the systemd watcher.
func ConsumeStartupResult(stateDir string) *UpdateResult {
	if stateDir == "" {
		stateDir = "/var/lib/cfnat"
	}
	path := filepath.Join(stateDir, "update-result.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	_ = os.Remove(path)
	var res UpdateResult
	if json.Unmarshal(data, &res) != nil {
		return nil
	}
	return &res
}

// ConsumeFreshStartupResult reads and deletes update-result.json while discarding stale ghost files
// (older than maxAge) or success reports whose version does not match currentVersion.
func ConsumeFreshStartupResult(stateDir, currentVersion string, maxAge time.Duration) *UpdateResult {
	if stateDir == "" {
		stateDir = "/var/lib/cfnat"
	}
	path := filepath.Join(stateDir, "update-result.json")
	info, err := os.Stat(path)
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	_ = os.Remove(path)
	if maxAge > 0 && time.Since(info.ModTime()) > maxAge {
		return nil
	}
	var res UpdateResult
	if json.Unmarshal(data, &res) != nil {
		return nil
	}
	cur := NormalizeVersion(currentVersion)
	resVer := NormalizeVersion(res.Version)
	if res.Status != "failed" && resVer != "" && cur != "" && cur != "dev" && resVer != cur {
		return nil
	}
	return &res
}

func NormalizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

func emit(report func(hubproto.NodeUpdateStatusPayload), taskID, targetVersion, stage, msg string) {
	if report == nil {
		return
	}
	report(hubproto.NodeUpdateStatusPayload{
		TaskID:        taskID,
		TargetVersion: targetVersion,
		Stage:         stage,
		Message:       msg,
		UpdatedAt:     time.Now().UTC(),
	})
}

// Execute downloads, verifies, and applies a remote update payload, reporting live stage updates.
func (m *Manager) Execute(ctx context.Context, hubCfg config.NodeHubConfig, req hubproto.NodeUpdatePayload, report func(hubproto.NodeUpdateStatusPayload)) {
	targetVer := strings.TrimSpace(req.Version)
	if !req.Force && targetVer != "" && NormalizeVersion(targetVer) == NormalizeVersion(m.currentVersion) {
		emit(report, req.TaskID, targetVer, "success", "当前已是目标版本 "+m.currentVersion)
		return
	}

	m.mu.Lock()
	if m.inProgress {
		m.mu.Unlock()
		emit(report, req.TaskID, targetVer, "failed", "节点正在执行其他更新任务，请稍后再试")
		return
	}
	m.inProgress = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.inProgress = false
		m.mu.Unlock()
	}()

	rt := m.runtimeFn()
	if m.applyFn == nil && !rt.OTAReady {
		emit(report, req.TaskID, targetVer, "failed", "节点尚未安装 systemd OTA 更新器，请先执行一次节点升级脚本")
		return
	}
	if strings.TrimSpace(req.SHA256) == "" {
		emit(report, req.TaskID, targetVer, "failed", "下发的更新指令缺少 SHA256 校验值")
		return
	}

	dlURL, headers, err := buildDownloadRequest(hubCfg, req, rt.Arch)
	if err != nil {
		emit(report, req.TaskID, targetVer, "failed", err.Error())
		return
	}

	emit(report, req.TaskID, targetVer, "downloading", fmt.Sprintf("正在下载 %s (%s)...", targetVer, sourceLabel(req.Source)))

	if err := os.MkdirAll(m.stagingDir(), 0o750); err != nil {
		emit(report, req.TaskID, targetVer, "failed", "创建暂存目录失败: "+err.Error())
		return
	}
	tmpPath := m.stagedBinPath() + ".tmp"
	_ = os.Remove(tmpPath)

	gotSHA, size, err := m.downloadAndHash(ctx, dlURL, headers, tmpPath)
	if err != nil {
		_ = os.Remove(tmpPath)
		emit(report, req.TaskID, targetVer, "failed", "下载失败: "+err.Error())
		return
	}

	emit(report, req.TaskID, targetVer, "verifying", fmt.Sprintf("已下载 %.2f MB，正在校验 SHA256 与文件格式...", float64(size)/(1024*1024)))
	if !strings.EqualFold(gotSHA, strings.TrimSpace(req.SHA256)) {
		_ = os.Remove(tmpPath)
		emit(report, req.TaskID, targetVer, "failed", fmt.Sprintf("SHA256 校验失败: expected=%s got=%s", req.SHA256, gotSHA))
		return
	}
	if err := verifyELFHeader(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		emit(report, req.TaskID, targetVer, "failed", err.Error())
		return
	}
	if err := os.Chmod(tmpPath, 0o755); err != nil {
		_ = os.Remove(tmpPath)
		emit(report, req.TaskID, targetVer, "failed", "设置可执行权限失败: "+err.Error())
		return
	}
	if err := os.Rename(tmpPath, m.stagedBinPath()); err != nil {
		_ = os.Remove(tmpPath)
		emit(report, req.TaskID, targetVer, "failed", "保存暂存安装包失败: "+err.Error())
		return
	}

	emit(report, req.TaskID, targetVer, "applying", "校验通过，正在应用新版本并验证配置...")
	if m.applyFn != nil {
		if err := m.applyFn(ctx, req, m.stagedBinPath(), rt, report); err != nil {
			emit(report, req.TaskID, targetVer, "failed", err.Error())
			return
		}
		return
	}

	switch rt.InitSystem {
	case "systemd":
		m.applySystemd(ctx, req, targetVer, report)
	case "openwrt":
		m.applyOpenWrt(ctx, req, targetVer, report)
	default:
		emit(report, req.TaskID, targetVer, "failed", "当前运行环境不支持自动替换更新")
	}
}

func sourceLabel(src string) string {
	switch src {
	case "github":
		return "直连 GitHub"
	case "custom":
		return "管理端自定义包"
	default:
		return "管理端中转缓存"
	}
}

func buildDownloadRequest(hubCfg config.NodeHubConfig, req hubproto.NodeUpdatePayload, arch string) (string, map[string]string, error) {
	headers := map[string]string{}
	if req.Source == "github" {
		rawURL := strings.TrimSpace(req.DownloadURL)
		if rawURL == "" {
			return "", nil, errors.New("直连 GitHub 模式缺少 download_url")
		}
		u, err := url.Parse(rawURL)
		if err != nil || (u.Scheme != "https" && !isLoopbackHTTP(u)) {
			return "", nil, errors.New("download_url 必须为 HTTPS 地址")
		}
		return rawURL, headers, nil
	}

	baseURL, err := BuildBaseHTTPURL(hubCfg)
	if err != nil {
		return "", nil, err
	}
	dlPath := strings.TrimSpace(req.DownloadPath)
	if dlPath == "" {
		return "", nil, errors.New("缺少管理端 download_path")
	}
	if !strings.HasPrefix(dlPath, "/") {
		dlPath = "/" + dlPath
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := hubproto.ComputeDownloadSig(hubCfg.NodeToken, hubCfg.NodeID, ts, req.Version, arch)
	headers["X-Node-ID"] = hubCfg.NodeID
	headers["X-Node-Timestamp"] = ts
	headers["X-Node-Signature"] = sig
	return strings.TrimRight(baseURL, "/") + dlPath, headers, nil
}

func isLoopbackHTTP(u *url.URL) bool {
	if u.Scheme != "http" {
		return false
	}
	h := u.Hostname()
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func (m *Manager) downloadAndHash(ctx context.Context, dlURL string, headers map[string]string, dstPath string) (string, int64, error) {
	dlCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	httpReq, err := http.NewRequestWithContext(dlCtx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", 0, err
	}
	httpReq.Header.Set("User-Agent", "cfnat-hub-node/"+m.currentVersion)
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	resp, err := m.httpClient.Do(httpReq)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, MaxBinaryBytes+1)
	n, err := io.Copy(io.MultiWriter(f, hasher), limited)
	if err != nil {
		return "", 0, err
	}
	if n > MaxBinaryBytes {
		return "", 0, errors.New("安装包超过 64 MiB 大小限制")
	}
	if n < 1024 {
		return "", 0, errors.New("安装包文件过小，可能不是有效二进制")
	}
	if err := f.Sync(); err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(hasher.Sum(nil)), n, nil
}

func verifyELFHeader(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(f, buf); err != nil {
		return errors.New("读取文件头失败")
	}
	if !bytes.Equal(buf, elfMagic) {
		return errors.New("安装包不是有效的 Linux ELF 可执行文件")
	}
	return nil
}

func (m *Manager) applySystemd(ctx context.Context, req hubproto.NodeUpdatePayload, targetVer string, report func(hubproto.NodeUpdateStatusPayload)) {
	_ = os.Remove(m.resultJSONPath())
	reqFile := UpdateRequestFile{
		TaskID:     req.TaskID,
		Version:    targetVer,
		SHA256:     strings.ToLower(strings.TrimSpace(req.SHA256)),
		StagedBin:  m.stagedBinPath(),
		ConfigPath: m.configPath,
	}
	data, err := json.MarshalIndent(reqFile, "", "  ")
	if err != nil {
		emit(report, req.TaskID, targetVer, "failed", "序列化更新请求失败: "+err.Error())
		return
	}
	if err := os.WriteFile(m.requestJSONPath(), data, 0o640); err != nil {
		emit(report, req.TaskID, targetVer, "failed", "写入更新请求失败: "+err.Error())
		return
	}
	if err := os.WriteFile(m.requestMarkerPath(), []byte(req.TaskID+"\n"), 0o640); err != nil {
		emit(report, req.TaskID, targetVer, "failed", "触发更新监视器失败: "+err.Error())
		return
	}
	emit(report, req.TaskID, targetVer, "restarting", "已校验安装包，正在交由系统更新器替换并重启服务...")

	// If the root watcher rejects the binary before stopping cfnat.service, report the failure right away.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return
		case <-time.After(1 * time.Second):
		}
		if resData, err := os.ReadFile(m.resultJSONPath()); err == nil {
			var res UpdateResult
			if json.Unmarshal(resData, &res) == nil && res.TaskID == req.TaskID && res.Status == "failed" {
				_ = os.Remove(m.resultJSONPath())
				emit(report, req.TaskID, targetVer, "failed", "系统更新器失败: "+res.Error)
				return
			}
		}
	}
}

func (m *Manager) applyOpenWrt(ctx context.Context, req hubproto.NodeUpdatePayload, targetVer string, report func(hubproto.NodeUpdateStatusPayload)) {
	staged := m.stagedBinPath()
	if out, err := exec.CommandContext(ctx, staged, "version").CombinedOutput(); err != nil {
		_ = os.Remove(staged)
		emit(report, req.TaskID, targetVer, "failed", fmt.Sprintf("新版本无法执行: %v (%s)", err, strings.TrimSpace(string(out))))
		return
	}
	if out, err := exec.CommandContext(ctx, staged, "-config", m.configPath, "check-config").CombinedOutput(); err != nil {
		_ = os.Remove(staged)
		emit(report, req.TaskID, targetVer, "failed", fmt.Sprintf("新版本配置校验失败: %v (%s)", err, strings.TrimSpace(string(out))))
		return
	}
	if oldData, err := os.ReadFile(InstallBinPath); err == nil {
		_ = os.WriteFile(BackupBinPath, oldData, 0o755)
	}
	newTmp := InstallBinPath + ".new"
	in, err := os.Open(staged)
	if err != nil {
		emit(report, req.TaskID, targetVer, "failed", "读取暂存包失败: "+err.Error())
		return
	}
	outFile, err := os.OpenFile(newTmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		_ = in.Close()
		emit(report, req.TaskID, targetVer, "failed", "写入目标文件失败: "+err.Error())
		return
	}
	_, copyErr := io.Copy(outFile, in)
	_ = in.Close()
	_ = outFile.Close()
	if copyErr != nil {
		_ = os.Remove(newTmp)
		emit(report, req.TaskID, targetVer, "failed", "复制新版本失败: "+copyErr.Error())
		return
	}
	if err := os.Rename(newTmp, InstallBinPath); err != nil {
		_ = os.Remove(newTmp)
		emit(report, req.TaskID, targetVer, "failed", "替换二进制失败: "+err.Error())
		return
	}
	_ = os.Remove(staged)
	if out, err := exec.CommandContext(ctx, InstallBinPath, "-config", m.configPath, "migrate-config").CombinedOutput(); err != nil {
		// Restore backup immediately if migration fails.
		if bakData, bErr := os.ReadFile(BackupBinPath); bErr == nil {
			_ = os.WriteFile(InstallBinPath, bakData, 0o755)
		}
		emit(report, req.TaskID, targetVer, "failed", fmt.Sprintf("配置迁移失败已回滚: %v (%s)", err, strings.TrimSpace(string(out))))
		return
	}
	emit(report, req.TaskID, targetVer, "restarting", "新版本已就绪，正在重启 OpenWrt cfnat 服务...")
	_ = exec.Command("sh", "-c", "sleep 1; /etc/init.d/cfnat restart >/dev/null 2>&1 &").Start()
}
