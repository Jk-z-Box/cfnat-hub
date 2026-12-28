package server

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
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
)

const (
	defaultUpdateRepo     = "Jk-z-Box/cfnat-hub"
	defaultGitHubAPIBase  = "https://api.github.com"
	maxOTABinaryBytes     = 64 << 20 // 64 MiB
	releaseDownloadMaxAge = 5 * time.Minute
)

var (
	elfMagic     = []byte{0x7f, 'E', 'L', 'F'}
	safeTagRe    = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	validArches  = map[string]bool{"amd64": true, "arm64": true, "386": true}
	pushSemLimit         = 3
	otaSuccessDisplayTTL = 3 * time.Minute
)

func clearNodeOTAStatus(n *NodeRecord) {
	if n == nil {
		return
	}
	n.UpdateTaskID = ""
	n.UpdateTargetVersion = ""
	n.UpdateStage = ""
	n.UpdateMessage = ""
	n.UpdateUpdatedAt = time.Time{}
	n.UpdateRetryAttempt = 0
	n.UpdateRetryMax = 0
	n.UpdateRetryState = ""
}

func isActiveOTAStage(stage string) bool {
	switch stage {
	case "downloading", "verifying", "applying", "restarting":
		return true
	default:
		return false
	}
}

func otaStatusVisible(n *NodeRecord, now time.Time) bool {
	if n == nil || n.UpdateStage == "" {
		return false
	}
	if n.UpdateStage == "success" {
		if n.UpdateTargetVersion != "" && n.Version != "" && normalizeVer(n.Version) != normalizeVer(n.UpdateTargetVersion) {
			return false
		}
		if n.UpdateUpdatedAt.IsZero() || now.Sub(n.UpdateUpdatedAt) > otaSuccessDisplayTTL {
			return false
		}
		return true
	}
	return true
}

func nodeLastOTASuccessTooltip(n *NodeRecord) string {
	if n == nil || n.UpdateStage != "success" || n.UpdateUpdatedAt.IsZero() {
		return ""
	}
	if n.UpdateTargetVersion != "" && n.Version != "" && normalizeVer(n.Version) != normalizeVer(n.UpdateTargetVersion) {
		return ""
	}
	return "最近 OTA 成功: " + fmtTime(n.UpdateUpdatedAt)
}

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	HTMLURL     string    `json:"html_url"`
	PublishedAt string    `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

func (r ghRelease) Manifest() updatecheck.ReleaseManifest {
	names := make([]string, 0, len(r.Assets))
	for _, a := range r.Assets {
		names = append(names, a.Name)
	}
	return updatecheck.ParseReleaseManifestWithAssets(r.TagName, r.Body, names)
}

// CustomPackage describes a user-uploaded node binary cached on the management server.
type CustomPackage struct {
	Tag        string    `json:"tag"`
	Arch       string    `json:"arch"`
	Filename   string    `json:"filename"`
	SHA256     string    `json:"sha256"`
	Size       int64     `json:"size"`
	Note       string    `json:"note,omitempty"`
	UploadedAt time.Time `json:"uploaded_at"`
}

// ReleaseCacheState stores the latest release check snapshot shown in Web UI.
type ReleaseCacheState struct {
	LatestVersion       string      `json:"latest_version,omitempty"`
	LatestServerVersion string      `json:"latest_server_version,omitempty"`
	LatestServerTag     string      `json:"latest_server_tag,omitempty"`
	LatestNodeVersion   string      `json:"latest_node_version,omitempty"`
	LatestNodeTag       string      `json:"latest_node_tag,omitempty"`
	Releases            []ghRelease `json:"releases,omitempty"`
	LastCheckedAt       *time.Time  `json:"last_checked_at,omitempty"`
	LastError           string      `json:"last_error,omitempty"`
}

type PushUpdateRequest struct {
	Source     string // "hub_proxy" | "github" | "custom"
	Version    string // release tag or custom tag
	Force      bool
	MaxRetries int // 0-5 auto retries on retryable failures
}

type otaRetryEntry struct {
	NodeID          string
	TaskID          string
	Req             PushUpdateRequest
	Payload         hubproto.NodeUpdatePayload
	Attempt         int
	MaxRetries      int
	State           string // "running" | "waiting_retry" | "waiting_online"
	Timer           *time.Timer
	RestartTimer    *time.Timer
	WaitOnlineUntil time.Time
}

var (
	otaRetryBackoffs    = []time.Duration{15 * time.Second, 30 * time.Second, 60 * time.Second}
	otaWaitOnlineWindow = 3 * time.Minute
	otaRestartWatchdog  = 90 * time.Second
)

func isNonRetryableOTAError(msg string) bool {
	low := strings.ToLower(msg)
	for _, kw := range []string{"rollback", "回滚", "未装更新器", "未知架构", "已禁用", "不存在", "未启用远程更新"} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

type PushSummary struct {
	TaskID     string
	TargetVer  string
	Source     string
	Dispatched int
	Skipped    []string
	Failed     []string
}

func (p PushSummary) Message() string {
	parts := []string{fmt.Sprintf("已下发 %d 台节点", p.Dispatched)}
	if len(p.Skipped) > 0 {
		parts = append(parts, fmt.Sprintf("跳过 %d 台（%s）", len(p.Skipped), strings.Join(p.Skipped, "；")))
	}
	if len(p.Failed) > 0 {
		parts = append(parts, fmt.Sprintf("失败 %d 台（%s）", len(p.Failed), strings.Join(p.Failed, "；")))
	}
	return strings.Join(parts, "，") + "。"
}

type otaManager struct {
	srv         *Server
	repo        string
	apiBase     string
	rawBase     string
	httpClient  *http.Client
	mu          sync.Mutex
	state       ReleaseCacheState
	cacheLocks  map[string]*sync.Mutex
	selfUpdLock sync.Mutex
	retryMu     sync.Mutex
	retries     map[string]*otaRetryEntry
}

func newOTAManager(srv *Server) *otaManager {
	repo := strings.TrimSpace(srv.opts.UpdateRepo)
	if repo == "" {
		repo = defaultUpdateRepo
	}
	apiBase := strings.TrimRight(strings.TrimSpace(srv.opts.GitHubAPIBase), "/")
	if apiBase == "" {
		apiBase = defaultGitHubAPIBase
	}
	rawBase := strings.TrimRight(strings.TrimSpace(srv.opts.GitHubRawBase), "/")
	if rawBase == "" {
		rawBase = "https://raw.githubusercontent.com"
	}
	m := &otaManager{
		srv:        srv,
		repo:       repo,
		apiBase:    apiBase,
		rawBase:    rawBase,
		httpClient: &http.Client{Timeout: 3 * time.Minute},
		cacheLocks: make(map[string]*sync.Mutex),
		retries:    make(map[string]*otaRetryEntry),
	}
	for _, d := range []string{m.githubDir(), m.customDir(), m.serverDir()} {
		_ = os.MkdirAll(d, 0o700)
	}
	return m
}

func (m *otaManager) releasesRoot() string { return filepath.Join(m.srv.dataDir, "releases") }
func (m *otaManager) githubDir() string    { return filepath.Join(m.releasesRoot(), "github") }
func (m *otaManager) customDir() string    { return filepath.Join(m.releasesRoot(), "custom") }
func (m *otaManager) serverDir() string    { return filepath.Join(m.releasesRoot(), "server") }

func (m *otaManager) lockFor(key string) *sync.Mutex {
	m.mu.Lock()
	defer m.mu.Unlock()
	lk := m.cacheLocks[key]
	if lk == nil {
		lk = &sync.Mutex{}
		m.cacheLocks[key] = lk
	}
	return lk
}

func (m *otaManager) State() ReleaseCacheState {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := m.state
	out.Releases = append([]ghRelease(nil), m.state.Releases...)
	return out
}

func (m *otaManager) HasServerUpdate() (bool, string) {
	st := m.State()
	target := st.LatestServerVersion
	if target == "" {
		target = st.LatestVersion
	}
	if target == "" {
		return false, ""
	}
	if updatecheck.IsNewer(target, m.srv.version) {
		return true, target
	}
	return false, target
}

func sanitizeTag(raw string) string {
	s := strings.TrimSpace(raw)
	s = safeTagRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, ".-")
	if len(s) > 64 {
		s = s[:64]
	}
	return s
}

func normalizeVer(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

func (m *otaManager) CheckReleases(ctx context.Context) (ReleaseCacheState, error) {
	now := time.Now().UTC()
	releases, err := m.fetchReleases(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state.LastCheckedAt = &now
	if err != nil {
		m.state.LastError = err.Error()
		return m.state, err
	}
	m.state.LastError = ""
	m.state.Releases = releases
	if len(releases) > 0 {
		m.state.LatestVersion = normalizeVer(releases[0].TagName)
		bestSrvVer, bestSrvTag := "", ""
		bestNodeVer, bestNodeTag := "", ""
		for _, rel := range releases {
			mf := rel.Manifest()
			if mf.ServerVersion != "" && (bestSrvVer == "" || updatecheck.IsNewer(mf.ServerVersion, bestSrvVer)) {
				bestSrvVer = mf.ServerVersion
				bestSrvTag = mf.ServerTag
			}
			if mf.NodeVersion != "" && (bestNodeVer == "" || updatecheck.IsNewer(mf.NodeVersion, bestNodeVer)) {
				bestNodeVer = mf.NodeVersion
				bestNodeTag = mf.NodeTag
			}
		}
		m.state.LatestServerVersion = bestSrvVer
		m.state.LatestServerTag = bestSrvTag
		m.state.LatestNodeVersion = bestNodeVer
		m.state.LatestNodeTag = bestNodeTag
	}
	out := m.state
	out.Releases = append([]ghRelease(nil), m.state.Releases...)
	return out, nil
}

func (m *otaManager) fetchReleases(ctx context.Context) ([]ghRelease, error) {
	reqURL := fmt.Sprintf("%s/repos/%s/releases?per_page=10", m.apiBase, m.repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cfnat-hub-server/"+m.srv.version)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		var list []ghRelease
		if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
			return nil, err
		}
		if len(list) == 0 {
			return nil, errors.New("未找到任何 GitHub Release")
		}
		return list, nil
	}
	// Fallback to /releases/latest (useful for minimal proxies or mocks).
	if resp.StatusCode == http.StatusNotFound {
		latestURL := fmt.Sprintf("%s/repos/%s/releases/latest", m.apiBase, m.repo)
		lreq, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
		if err != nil {
			return nil, err
		}
		lreq.Header.Set("Accept", "application/vnd.github+json")
		lreq.Header.Set("User-Agent", "cfnat-hub-server/"+m.srv.version)
		lresp, err := m.httpClient.Do(lreq)
		if err != nil {
			return nil, err
		}
		defer lresp.Body.Close()
		if lresp.StatusCode < 200 || lresp.StatusCode >= 300 {
			return nil, fmt.Errorf("GitHub API 返回 HTTP %d", lresp.StatusCode)
		}
		var rel ghRelease
		if err := json.NewDecoder(lresp.Body).Decode(&rel); err != nil {
			return nil, err
		}
		return []ghRelease{rel}, nil
	}
	return nil, fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
}

func (m *otaManager) findReleaseForComponent(ctx context.Context, version, component string) (ghRelease, string, error) {
	want := normalizeVer(version)
	st := m.State()
	if len(st.Releases) == 0 {
		var err error
		st, err = m.CheckReleases(ctx)
		if err != nil {
			return ghRelease{}, "", err
		}
	}
	if want == "" {
		if component == "node" {
			want = st.LatestNodeVersion
		} else {
			want = st.LatestServerVersion
		}
		if want == "" {
			want = st.LatestVersion
		}
	}
	// First, match by component version or tag inside cached releases.
	var matched *ghRelease
	var targetTag, compVer string
	for i := range st.Releases {
		rel := &st.Releases[i]
		mf := rel.Manifest()
		if component == "node" {
			if mf.NodeVersion != "" && (normalizeVer(mf.NodeVersion) == want || normalizeVer(rel.TagName) == want) {
				matched = rel
				compVer = mf.NodeVersion
				targetTag = mf.NodeTag
				break
			}
		} else {
			if mf.ServerVersion != "" && (normalizeVer(mf.ServerVersion) == want || normalizeVer(rel.TagName) == want) {
				matched = rel
				compVer = mf.ServerVersion
				targetTag = mf.ServerTag
				break
			}
		}
	}
	if matched != nil {
		// If the manifest points to an earlier tag that actually contains this component's binary, resolve that tag!
		if targetTag != "" && normalizeVer(targetTag) != normalizeVer(matched.TagName) {
			if targetRel, err := m.findReleaseByTag(ctx, st.Releases, targetTag); err == nil {
				return targetRel, compVer, nil
			}
		}
		return *matched, compVer, nil
	}
	rel, err := m.findReleaseByTag(ctx, st.Releases, want)
	if err != nil {
		return ghRelease{}, "", err
	}
	mf := rel.Manifest()
	if component == "node" {
		if mf.NodeTag != "" && normalizeVer(mf.NodeTag) != normalizeVer(rel.TagName) {
			if targetRel, err := m.findReleaseByTag(ctx, st.Releases, mf.NodeTag); err == nil {
				return targetRel, mf.NodeVersion, nil
			}
		}
		return rel, mf.NodeVersion, nil
	}
	if mf.ServerTag != "" && normalizeVer(mf.ServerTag) != normalizeVer(rel.TagName) {
		if targetRel, err := m.findReleaseByTag(ctx, st.Releases, mf.ServerTag); err == nil {
			return targetRel, mf.ServerVersion, nil
		}
	}
	return rel, mf.ServerVersion, nil
}

func (m *otaManager) findReleaseByTag(ctx context.Context, cached []ghRelease, tag string) (ghRelease, error) {
	want := normalizeVer(tag)
	for _, rel := range cached {
		if normalizeVer(rel.TagName) == want {
			return rel, nil
		}
	}
	// Try fetching specific tag directly from GitHub API.
	if want != "" {
		tagURL := fmt.Sprintf("%s/repos/%s/releases/tags/%s", m.apiBase, m.repo, want)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, tagURL, nil)
		if err == nil {
			req.Header.Set("Accept", "application/vnd.github+json")
			req.Header.Set("User-Agent", "cfnat-hub-server/"+m.srv.version)
			if resp, err := m.httpClient.Do(req); err == nil {
				defer resp.Body.Close()
				if resp.StatusCode >= 200 && resp.StatusCode < 300 {
					var rel ghRelease
					if json.NewDecoder(resp.Body).Decode(&rel) == nil {
						return rel, nil
					}
				}
			}
		}
	}
	return ghRelease{}, fmt.Errorf("未找到 Release 版本 %s", want)
}

func findAsset(rel ghRelease, name string) (ghAsset, bool) {
	for _, a := range rel.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return ghAsset{}, false
}

func parseSHA256Sums(data []byte, filename string) string {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[len(fields)-1], "*")
		if name == filename && len(fields[0]) == 64 {
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

func (m *otaManager) resolveReleaseBinaryURLs(rel ghRelease, binName, subdir string) (binURL string, sumsURLs []string) {
	if a, ok := findAsset(rel, binName); ok && a.BrowserDownloadURL != "" {
		binURL = a.BrowserDownloadURL
	} else {
		binURL = fmt.Sprintf("%s/%s/%s/%s/dist/%s", m.rawBase, m.repo, rel.TagName, subdir, binName)
	}
	if a, ok := findAsset(rel, "SHA256SUMS"); ok && a.BrowserDownloadURL != "" {
		sumsURLs = append(sumsURLs, a.BrowserDownloadURL)
	}
	sumsURLs = append(sumsURLs, fmt.Sprintf("%s/%s/%s/%s/dist/SHA256SUMS", m.rawBase, m.repo, rel.TagName, subdir))
	return binURL, sumsURLs
}

func (m *otaManager) fetchExpectedSHA256(ctx context.Context, urls []string, binName string) (string, error) {
	var lastErr error
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "cfnat-hub-server/"+m.srv.version)
		resp, err := m.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		body, rErr := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 || rErr != nil {
			lastErr = fmt.Errorf("SHA256SUMS HTTP %d", resp.StatusCode)
			continue
		}
		if sum := parseSHA256Sums(body, binName); sum != "" {
			return sum, nil
		}
		lastErr = fmt.Errorf("SHA256SUMS 中未找到 %s", binName)
	}
	if lastErr == nil {
		lastErr = errors.New("无法获取 SHA256SUMS")
	}
	return "", lastErr
}

// ResolveNodeDirectMeta returns the direct GitHub download URL and SHA256 without caching the binary.
func (m *otaManager) ResolveNodeDirectMeta(ctx context.Context, version, arch string) (tag, dlURL, sha256Hex string, err error) {
	if !validArches[arch] {
		return "", "", "", fmt.Errorf("不支持的架构: %s", arch)
	}
	rel, compVer, err := m.findReleaseForComponent(ctx, version, "node")
	if err != nil {
		return "", "", "", err
	}
	binName := "cfnat-linux-" + arch
	binURL, sumsURLs := m.resolveReleaseBinaryURLs(rel, binName, "node")
	expected, err := m.fetchExpectedSHA256(ctx, sumsURLs, binName)
	if err != nil {
		return "", "", "", err
	}
	return compVer, binURL, expected, nil
}

// EnsureNodeRelease downloads & verifies a node binary into the server cache (deduplicated per version+arch).
func (m *otaManager) EnsureNodeRelease(ctx context.Context, version, arch string) (tag, filePath, sha256Hex string, size int64, err error) {
	if !validArches[arch] {
		return "", "", "", 0, fmt.Errorf("不支持的架构: %s", arch)
	}
	rel, compVer, err := m.findReleaseForComponent(ctx, version, "node")
	if err != nil {
		return "", "", "", 0, err
	}
	safeTag := sanitizeTag(compVer)
	if safeTag == "" {
		return "", "", "", 0, errors.New("无效的版本号")
	}
	_, filePath, sha256Hex, size, err = m.ensureCachedBinary(ctx, m.githubDir(), safeTag, rel, "cfnat-linux-"+arch, "node")
	return compVer, filePath, sha256Hex, size, err
}

func (m *otaManager) ensureCachedBinary(ctx context.Context, rootDir, safeTag string, rel ghRelease, binName, subdir string) (tag, filePath, sha256Hex string, size int64, err error) {
	tag = normalizeVer(rel.TagName)
	lk := m.lockFor(rootDir + "/" + safeTag + "/" + binName)
	lk.Lock()
	defer lk.Unlock()

	dir := filepath.Join(rootDir, safeTag)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", 0, err
	}
	dst := filepath.Join(dir, binName)
	shaFile := dst + ".sha256"

	// Reuse verified cached binary if present.
	if fi, statErr := os.Stat(dst); statErr == nil && fi.Size() >= 1024 {
		if savedSHA, rErr := os.ReadFile(shaFile); rErr == nil {
			s := strings.TrimSpace(string(savedSHA))
			if len(s) == 64 {
				return tag, dst, strings.ToLower(s), fi.Size(), nil
			}
		}
	}

	binURL, sumsURLs := m.resolveReleaseBinaryURLs(rel, binName, subdir)
	expected, err := m.fetchExpectedSHA256(ctx, sumsURLs, binName)
	if err != nil {
		return "", "", "", 0, err
	}

	tmp := dst + ".tmp"
	_ = os.Remove(tmp)
	gotSHA, gotSize, err := m.downloadAndVerifyELF(ctx, binURL, expected, tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return "", "", "", 0, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", "", "", 0, err
	}
	_ = os.WriteFile(shaFile, []byte(gotSHA+"\n"), 0o600)
	return tag, dst, gotSHA, gotSize, nil
}

func (m *otaManager) downloadAndVerifyELF(ctx context.Context, dlURL, expectedSHA, dstPath string) (string, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("User-Agent", "cfnat-hub-server/"+m.srv.version)
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", 0, fmt.Errorf("下载 %s 返回 HTTP %d", dlURL, resp.StatusCode)
	}
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(resp.Body, maxOTABinaryBytes+1))
	if err != nil {
		return "", 0, err
	}
	if n > maxOTABinaryBytes {
		return "", 0, errors.New("安装包超过 64 MiB 限制")
	}
	if n < 1024 {
		return "", 0, errors.New("安装包文件过小，不是有效二进制")
	}
	if err := f.Sync(); err != nil {
		return "", 0, err
	}
	gotSHA := hex.EncodeToString(hasher.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(gotSHA, expectedSHA) {
		return "", 0, fmt.Errorf("SHA256 校验失败: expected=%s got=%s", expectedSHA, gotSHA)
	}
	if err := verifyELFFile(dstPath); err != nil {
		return "", 0, err
	}
	return gotSHA, n, nil
}

func verifyELFFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	buf := make([]byte, 4)
	if _, err := io.ReadFull(f, buf); err != nil {
		return errors.New("无法读取二进制文件头")
	}
	if !bytes.Equal(buf, elfMagic) {
		return errors.New("文件不是有效的 Linux ELF 可执行文件")
	}
	return nil
}

// Custom package upload & management.
func (m *otaManager) SaveCustomPackage(tag, arch, filename, note string, r io.Reader) (CustomPackage, error) {
	arch = strings.TrimSpace(arch)
	if !validArches[arch] {
		return CustomPackage{}, fmt.Errorf("不支持的架构: %s（仅支持 amd64/arm64/386）", arch)
	}
	tag = sanitizeTag(tag)
	if tag == "" {
		tag = "custom-" + time.Now().Format("20060102-150405")
	}
	dir := filepath.Join(m.customDir(), tag)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return CustomPackage{}, err
	}
	binPath := filepath.Join(dir, arch+".bin")
	tmpPath := binPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o700)
	if err != nil {
		return CustomPackage{}, err
	}
	hasher := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hasher), io.LimitReader(r, maxOTABinaryBytes+1))
	_ = f.Close()
	if err != nil {
		_ = os.Remove(tmpPath)
		return CustomPackage{}, err
	}
	if n > maxOTABinaryBytes {
		_ = os.Remove(tmpPath)
		return CustomPackage{}, errors.New("上传文件超过 64 MiB 限制")
	}
	if n < 1024 {
		_ = os.Remove(tmpPath)
		return CustomPackage{}, errors.New("上传文件过小，不是有效 Linux 二进制")
	}
	if err := verifyELFFile(tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return CustomPackage{}, err
	}
	if err := os.Rename(tmpPath, binPath); err != nil {
		_ = os.Remove(tmpPath)
		return CustomPackage{}, err
	}
	pkg := CustomPackage{
		Tag:        tag,
		Arch:       arch,
		Filename:   filepath.Base(strings.TrimSpace(filename)),
		SHA256:     hex.EncodeToString(hasher.Sum(nil)),
		Size:       n,
		Note:       strings.TrimSpace(note),
		UploadedAt: time.Now().UTC(),
	}
	metaPath := filepath.Join(dir, arch+".json")
	if err := writeJSONAtomic(metaPath, pkg); err != nil {
		return CustomPackage{}, err
	}
	return pkg, nil
}

func (m *otaManager) GetCustomPackage(tag, arch string) (CustomPackage, string, error) {
	tag = sanitizeTag(tag)
	if tag == "" || !validArches[arch] {
		return CustomPackage{}, "", errors.New("无效的自定义包标识")
	}
	dir := filepath.Join(m.customDir(), tag)
	metaPath := filepath.Join(dir, arch+".json")
	binPath := filepath.Join(dir, arch+".bin")
	data, err := os.ReadFile(metaPath)
	if err != nil {
		return CustomPackage{}, "", fmt.Errorf("未找到自定义包 %s (%s)", tag, arch)
	}
	var pkg CustomPackage
	if err := json.Unmarshal(data, &pkg); err != nil {
		return CustomPackage{}, "", err
	}
	if _, err := os.Stat(binPath); err != nil {
		return CustomPackage{}, "", errors.New("自定义包二进制文件丢失")
	}
	return pkg, binPath, nil
}

func (m *otaManager) ListCustomPackages() []CustomPackage {
	entries, err := os.ReadDir(m.customDir())
	if err != nil {
		return nil
	}
	var out []CustomPackage
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(m.customDir(), e.Name()))
		if err != nil {
			continue
		}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".json") {
				continue
			}
			data, err := os.ReadFile(filepath.Join(m.customDir(), e.Name(), f.Name()))
			if err != nil {
				continue
			}
			var pkg CustomPackage
			if json.Unmarshal(data, &pkg) == nil {
				out = append(out, pkg)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UploadedAt.After(out[j].UploadedAt)
	})
	return out
}

func (m *otaManager) DeleteCustomPackage(tag, arch string) error {
	tag = sanitizeTag(tag)
	if tag == "" || !validArches[arch] {
		return errors.New("无效的自定义包标识")
	}
	dir := filepath.Join(m.customDir(), tag)
	_ = os.Remove(filepath.Join(dir, arch+".bin"))
	_ = os.Remove(filepath.Join(dir, arch+".json"))
	// Remove empty parent dir cleanly.
	if files, err := os.ReadDir(dir); err == nil && len(files) == 0 {
		_ = os.Remove(dir)
	}
	return nil
}

// PushUpdate prepares and dispatches OTA update payloads to selected nodes (max 3 concurrent).
func (m *otaManager) PushUpdate(ctx context.Context, nodeIDs []string, req PushUpdateRequest) PushSummary {
	src := strings.TrimSpace(req.Source)
	if src != "github" && src != "custom" {
		src = "hub_proxy"
	}
	req.Source = src
	if req.MaxRetries < 0 {
		req.MaxRetries = 0
	}
	if req.MaxRetries > 5 {
		req.MaxRetries = 5
	}
	taskID, _ := hubproto.RandomHex(8)
	summary := PushSummary{
		TaskID:    taskID,
		TargetVer: strings.TrimSpace(req.Version),
		Source:    src,
	}

	// Resolve target version up front for github / hub_proxy.
	if (src == "hub_proxy" || src == "github") && summary.TargetVer == "" {
		st := m.State()
		if st.LatestNodeVersion == "" && st.LatestVersion == "" {
			var err error
			st, err = m.CheckReleases(ctx)
			if err != nil {
				summary.Failed = append(summary.Failed, "获取最新版本失败: "+err.Error())
				return summary
			}
		}
		if st.LatestNodeVersion != "" {
			summary.TargetVer = st.LatestNodeVersion
		} else {
			summary.TargetVer = st.LatestVersion
		}
	}
	if summary.TargetVer == "" {
		summary.Failed = append(summary.Failed, "缺少目标版本或自定义包标签")
		return summary
	}

	allNodes := m.srv.hub.store.listNodes()
	nodeMap := make(map[string]*NodeRecord, len(allNodes))
	for _, n := range allNodes {
		nodeMap[n.NodeID] = n
	}

	// When nodeIDs is empty, select all online nodes that are outdated (or all if Force).
	targets := nodeIDs
	if len(targets) == 0 {
		online := m.srv.hub.onlineIDs()
		for _, n := range allNodes {
			if online[n.NodeID] && n.Enabled {
				targets = append(targets, n.NodeID)
			}
		}
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, pushSemLimit)

	for _, id := range targets {
		n := nodeMap[id]
		if n == nil {
			summary.Skipped = append(summary.Skipped, id+"(不存在)")
			continue
		}
		if !m.srv.hub.isOnline(n.NodeID) {
			summary.Skipped = append(summary.Skipped, n.DeviceName+"(离线)")
			continue
		}
		if !n.OTAReady {
			summary.Skipped = append(summary.Skipped, n.DeviceName+"(未装更新器)")
			continue
		}
		if !validArches[n.Arch] {
			summary.Skipped = append(summary.Skipped, n.DeviceName+"(未知架构)")
			continue
		}
		if !req.Force && src != "custom" && normalizeVer(n.Version) == normalizeVer(summary.TargetVer) {
			summary.Skipped = append(summary.Skipped, n.DeviceName+"(已是最新)")
			continue
		}

		wg.Add(1)
		sem <- struct{}{}
		go func(node *NodeRecord) {
			defer wg.Done()
			defer func() { <-sem }()

			var payload hubproto.NodeUpdatePayload
			payload.TaskID = taskID
			payload.Source = src
			payload.Force = req.Force

			switch src {
			case "custom":
				pkg, _, err := m.GetCustomPackage(summary.TargetVer, node.Arch)
				if err != nil {
					mu.Lock()
					summary.Failed = append(summary.Failed, node.DeviceName+"("+err.Error()+")")
					mu.Unlock()
					return
				}
				payload.Version = pkg.Tag
				payload.SHA256 = pkg.SHA256
				payload.Size = pkg.Size
				payload.DownloadPath = fmt.Sprintf("/api/node/release?source=custom&version=%s&arch=%s", pkg.Tag, node.Arch)

			case "github":
				tag, dlURL, sha, err := m.ResolveNodeDirectMeta(ctx, summary.TargetVer, node.Arch)
				if err != nil {
					mu.Lock()
					summary.Failed = append(summary.Failed, node.DeviceName+"("+err.Error()+")")
					mu.Unlock()
					return
				}
				payload.Version = tag
				payload.DownloadURL = dlURL
				payload.SHA256 = sha

			default: // hub_proxy
				tag, _, sha, size, err := m.EnsureNodeRelease(ctx, summary.TargetVer, node.Arch)
				if err != nil {
					mu.Lock()
					summary.Failed = append(summary.Failed, node.DeviceName+"("+err.Error()+")")
					mu.Unlock()
					return
				}
				payload.Version = tag
				payload.SHA256 = sha
				payload.Size = size
				payload.DownloadPath = fmt.Sprintf("/api/node/release?source=hub_proxy&version=%s&arch=%s", tag, node.Arch)
			}

			m.registerRetryEntry(node.NodeID, taskID, req, payload, 0)
			now := time.Now().UTC()
			_, _ = m.srv.hub.store.updateNode(node.NodeID, func(rec *NodeRecord) {
				rec.UpdateTaskID = taskID
				rec.UpdateTargetVersion = payload.Version
				rec.UpdateStage = "downloading"
				rec.UpdateMessage = "已下发更新指令，等待节点下载..."
				rec.UpdateUpdatedAt = now
				rec.UpdateRetryAttempt = 0
				rec.UpdateRetryMax = req.MaxRetries
				rec.UpdateRetryState = ""
			})
			if !m.srv.hub.sendNodeUpdate(node.NodeID, payload) {
				m.HandleNodeStatus(node.NodeID, hubproto.NodeUpdateStatusPayload{
					TaskID:        taskID,
					TargetVersion: payload.Version,
					Stage:         "failed",
					Message:       "WebSocket 发送失败（节点可能刚断开）",
					UpdatedAt:     time.Now().UTC(),
				})
				mu.Lock()
				summary.Failed = append(summary.Failed, node.DeviceName+"(发送失败)")
				mu.Unlock()
				return
			}
			m.srv.notifyAdminState()
			mu.Lock()
			summary.Dispatched++
			mu.Unlock()
		}(n)
	}
	wg.Wait()
	return summary
}

func (m *otaManager) registerRetryEntry(nodeID, taskID string, req PushUpdateRequest, payload hubproto.NodeUpdatePayload, attempt int) {
	m.retryMu.Lock()
	if old := m.retries[nodeID]; old != nil {
		if old.Timer != nil {
			old.Timer.Stop()
		}
		if old.RestartTimer != nil {
			old.RestartTimer.Stop()
		}
	}
	m.retries[nodeID] = &otaRetryEntry{
		NodeID:     nodeID,
		TaskID:     taskID,
		Req:        req,
		Payload:    payload,
		Attempt:    attempt,
		MaxRetries: req.MaxRetries,
		State:      "running",
	}
	m.retryMu.Unlock()
}

func (m *otaManager) clearRetryLocked(nodeID string) {
	if old := m.retries[nodeID]; old != nil {
		if old.Timer != nil {
			old.Timer.Stop()
		}
		if old.RestartTimer != nil {
			old.RestartTimer.Stop()
		}
		delete(m.retries, nodeID)
	}
}

func (m *otaManager) CancelRetry(nodeID string) bool {
	m.retryMu.Lock()
	_, existed := m.retries[nodeID]
	m.clearRetryLocked(nodeID)
	m.retryMu.Unlock()
	if existed {
		_, _ = m.srv.hub.store.updateNode(nodeID, func(rec *NodeRecord) {
			rec.UpdateRetryState = "cancelled"
			rec.UpdateMessage = "已手动取消自动重试"
			rec.UpdateUpdatedAt = time.Now().UTC()
		})
		m.srv.notifyAdminState()
	}
	return existed
}

func (m *otaManager) stopAllRetries() {
	m.retryMu.Lock()
	for id := range m.retries {
		m.clearRetryLocked(id)
	}
	m.retryMu.Unlock()
}

func (m *otaManager) scheduleRetry(nodeID, taskID, reason string) {
	m.retryMu.Lock()
	entry := m.retries[nodeID]
	if entry == nil || entry.TaskID != taskID {
		m.retryMu.Unlock()
		return
	}
	if entry.RestartTimer != nil {
		entry.RestartTimer.Stop()
		entry.RestartTimer = nil
	}
	if entry.MaxRetries <= 0 || entry.Attempt >= entry.MaxRetries {
		m.clearRetryLocked(nodeID)
		m.retryMu.Unlock()
		rec, _ := m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
			n.UpdateRetryState = "exhausted"
			n.UpdateUpdatedAt = time.Now().UTC()
		})
		if rec != nil {
			m.srv.emitAdminAlert("error", fmt.Sprintf("节点 %s OTA 更新失败（重试已用尽）：%s", rec.DeviceName, reason))
		}
		m.srv.notifyAdminState()
		return
	}
	nextAttempt := entry.Attempt + 1
	entry.Attempt = nextAttempt
	entry.State = "waiting_retry"
	idx := nextAttempt - 1
	if idx >= len(otaRetryBackoffs) {
		idx = len(otaRetryBackoffs) - 1
	}
	delay := otaRetryBackoffs[idx]
	expectedTask := entry.TaskID
	if entry.Timer != nil {
		entry.Timer.Stop()
	}
	entry.Timer = time.AfterFunc(delay, func() {
		m.executeRetry(nodeID, expectedTask)
	})
	maxRetries := entry.MaxRetries
	m.retryMu.Unlock()

	rec, _ := m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
		n.UpdateRetryAttempt = nextAttempt
		n.UpdateRetryMax = maxRetries
		n.UpdateRetryState = "waiting_retry"
		n.UpdateMessage = fmt.Sprintf("%s（%s 后自动进行第 %d/%d 次重试）", reason, delay, nextAttempt, maxRetries)
		n.UpdateUpdatedAt = time.Now().UTC()
	})
	if rec != nil {
		m.srv.emitAdminAlert("warn", fmt.Sprintf("节点 %s 更新失败，将在 %s 后进行第 %d/%d 次自动重试", rec.DeviceName, delay, nextAttempt, maxRetries))
	}
	m.srv.notifyAdminState()
}

func (m *otaManager) executeRetry(nodeID, expectedTask string) {
	m.retryMu.Lock()
	entry := m.retries[nodeID]
	if entry == nil || entry.TaskID != expectedTask {
		m.retryMu.Unlock()
		return
	}
	entry.Timer = nil
	node, ok := m.srv.hub.store.getNode(nodeID)
	if !ok || !node.Enabled || !node.OTAReady {
		m.clearRetryLocked(nodeID)
		m.retryMu.Unlock()
		return
	}
	if !m.srv.hub.isOnline(nodeID) {
		entry.State = "waiting_online"
		entry.WaitOnlineUntil = time.Now().Add(otaWaitOnlineWindow)
		m.retryMu.Unlock()
		_, _ = m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
			n.UpdateRetryState = "waiting_online"
			n.UpdateMessage = fmt.Sprintf("节点离线，等待重连后执行第 %d/%d 次重试", entry.Attempt, entry.MaxRetries)
			n.UpdateUpdatedAt = time.Now().UTC()
		})
		m.srv.notifyAdminState()
		return
	}
	newTaskID, _ := hubproto.RandomHex(8)
	entry.TaskID = newTaskID
	entry.State = "running"
	payload := entry.Payload
	payload.TaskID = newTaskID
	entry.Payload = payload
	attempt := entry.Attempt
	maxRetries := entry.MaxRetries
	m.retryMu.Unlock()

	_, _ = m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
		n.UpdateTaskID = newTaskID
		n.UpdateTargetVersion = payload.Version
		n.UpdateStage = "downloading"
		n.UpdateRetryAttempt = attempt
		n.UpdateRetryMax = maxRetries
		n.UpdateRetryState = "running"
		n.UpdateMessage = fmt.Sprintf("正在执行第 %d/%d 次自动重试...", attempt, maxRetries)
		n.UpdateUpdatedAt = time.Now().UTC()
	})
	m.srv.notifyAdminState()
	if !m.srv.hub.sendNodeUpdate(nodeID, payload) {
		m.scheduleRetry(nodeID, newTaskID, "重试发送失败（连接已断开）")
	}
}

// HandleNodeStatus processes live OTA progress updates reported by a node.
func (m *otaManager) HandleNodeStatus(nodeID string, st hubproto.NodeUpdateStatusPayload) {
	var alreadySameSuccess bool
	if prev, ok := m.srv.hub.store.getNode(nodeID); ok && st.Stage == "success" && prev.UpdateStage == "success" {
		if st.TargetVersion != "" && normalizeVer(prev.UpdateTargetVersion) == normalizeVer(st.TargetVersion) {
			alreadySameSuccess = true
		}
	}
	if alreadySameSuccess {
		m.retryMu.Lock()
		m.clearRetryLocked(nodeID)
		m.retryMu.Unlock()
		return
	}
	rec, _ := m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
		if st.TaskID != "" {
			n.UpdateTaskID = st.TaskID
		}
		if st.TargetVersion != "" {
			n.UpdateTargetVersion = st.TargetVersion
		}
		n.UpdateStage = st.Stage
		n.UpdateMessage = st.Message
		n.UpdateUpdatedAt = m.srv.hub.store.now()
	})
	m.srv.notifyAdminState()

	switch st.Stage {
	case "success":
		m.retryMu.Lock()
		m.clearRetryLocked(nodeID)
		m.retryMu.Unlock()
		_, _ = m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
			n.UpdateRetryState = ""
		})
		if rec != nil {
			m.srv.emitAdminAlert("ok", fmt.Sprintf("节点 %s 已成功更新至 %s", rec.DeviceName, orDash(st.TargetVersion)))
		}
		m.srv.notifyAdminState()

	case "restarting":
		m.retryMu.Lock()
		if entry := m.retries[nodeID]; entry != nil && (st.TaskID == "" || entry.TaskID == st.TaskID) {
			if entry.RestartTimer != nil {
				entry.RestartTimer.Stop()
			}
			expectedTask := entry.TaskID
			entry.RestartTimer = time.AfterFunc(otaRestartWatchdog, func() {
				m.retryMu.Lock()
				cur := m.retries[nodeID]
				if cur == nil || cur.TaskID != expectedTask {
					m.retryMu.Unlock()
					return
				}
				cur.RestartTimer = nil
				m.retryMu.Unlock()
				if n, ok := m.srv.hub.store.getNode(nodeID); ok && n.UpdateStage == "restarting" {
					m.scheduleRetry(nodeID, expectedTask, "重启等待超时")
				}
			})
		}
		m.retryMu.Unlock()

	case "failed":
		if isNonRetryableOTAError(st.Message) {
			m.retryMu.Lock()
			m.clearRetryLocked(nodeID)
			m.retryMu.Unlock()
			state := "stopped"
			if strings.Contains(strings.ToLower(st.Message), "rollback") || strings.Contains(st.Message, "回滚") {
				state = "stopped_rollback"
			}
			_, _ = m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
				n.UpdateRetryState = state
				n.UpdateUpdatedAt = m.srv.hub.store.now()
			})
			if rec != nil {
				m.srv.emitAdminAlert("error", fmt.Sprintf("节点 %s 更新中止（不可自动重试）：%s", rec.DeviceName, st.Message))
			}
			m.srv.notifyAdminState()
			return
		}
		m.retryMu.Lock()
		entry := m.retries[nodeID]
		taskMatch := entry != nil && (st.TaskID == "" || entry.TaskID == st.TaskID)
		targetTask := ""
		if entry != nil {
			targetTask = entry.TaskID
		}
		m.retryMu.Unlock()
		if taskMatch {
			m.scheduleRetry(nodeID, targetTask, st.Message)
		} else if rec != nil {
			m.srv.emitAdminAlert("error", fmt.Sprintf("节点 %s 更新失败：%s", rec.DeviceName, st.Message))
		}
	}
}

// OnNodeConnected reconciles pending OTA retries or restarting tasks when a node reconnects.
func (m *otaManager) OnNodeConnected(nodeID, currentVersion string) {
	m.retryMu.Lock()
	entry := m.retries[nodeID]
	if entry == nil {
		m.retryMu.Unlock()
		return
	}
	targetVer := entry.Payload.Version
	source := entry.Payload.Source
	state := entry.State
	taskID := entry.TaskID
	waitUntil := entry.WaitOnlineUntil
	m.retryMu.Unlock()

	if targetVer != "" && normalizeVer(currentVersion) == normalizeVer(targetVer) {
		m.HandleNodeStatus(nodeID, hubproto.NodeUpdateStatusPayload{
			TaskID:        taskID,
			TargetVersion: targetVer,
			Stage:         "success",
			Message:       "已成功升级至 " + currentVersion,
			UpdatedAt:     time.Now().UTC(),
		})
		return
	}
	if state == "waiting_online" {
		if waitUntil.IsZero() || time.Now().Before(waitUntil) {
			go m.executeRetry(nodeID, taskID)
		} else {
			m.retryMu.Lock()
			m.clearRetryLocked(nodeID)
			m.retryMu.Unlock()
			_, _ = m.srv.hub.store.updateNode(nodeID, func(n *NodeRecord) {
				n.UpdateRetryState = "exhausted"
				n.UpdateMessage = "等待节点上线超时，已停止自动重试"
				n.UpdateUpdatedAt = time.Now().UTC()
			})
			m.srv.notifyAdminState()
		}
		return
	}
	// If node came back after "restarting" with the old version (without explicit rollback report), retry if budget remains.
	// For custom uploaded binaries, the upload tag may not match the binary's compiled version string, so treat clean reconnect as success.
	if n, ok := m.srv.hub.store.getNode(nodeID); ok && n.UpdateStage == "restarting" {
		if source == "custom" {
			m.HandleNodeStatus(nodeID, hubproto.NodeUpdateStatusPayload{
				TaskID:        taskID,
				TargetVersion: targetVer,
				Stage:         "success",
				Message:       "自定义包重启上线（当前版本 " + currentVersion + "）",
				UpdatedAt:     time.Now().UTC(),
			})
			return
		}
		m.scheduleRetry(nodeID, taskID, "节点重连后仍为旧版本 "+currentVersion)
	}
}

// SelfUpdate downloads and verifies the management server binary for runtime.GOARCH, replaces it atomically, and restarts.
func (m *otaManager) SelfUpdate(ctx context.Context, targetVersion string, force bool) (string, error) {
	if !m.selfUpdLock.TryLock() {
		return "", errors.New("管理端正在执行升级，请稍候")
	}
	defer m.selfUpdLock.Unlock()

	arch := runtime.GOARCH
	if !validArches[arch] {
		return "", fmt.Errorf("当前架构 %s 不支持自动升级", arch)
	}
	rel, tag, err := m.findReleaseForComponent(ctx, targetVersion, "server")
	if err != nil {
		return "", err
	}
	if !force && !updatecheck.IsNewer(tag, m.srv.version) {
		return tag, fmt.Errorf("当前管理端版本 %s 已是最新（目标 %s）", m.srv.version, tag)
	}
	safeTag := sanitizeTag(tag)
	_, stagedPath, _, _, err := m.ensureCachedBinary(ctx, m.serverDir(), safeTag, rel, "cfnat-hub-server-linux-"+arch, "server")
	if err != nil {
		return tag, err
	}
	if err := os.Chmod(stagedPath, 0o755); err != nil {
		return tag, err
	}
	if out, err := exec.CommandContext(ctx, stagedPath, "--version").CombinedOutput(); err != nil {
		return tag, fmt.Errorf("新版本可执行性校验失败: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	exePath, err := os.Executable()
	if err != nil {
		return tag, fmt.Errorf("无法定位当前管理端程序路径: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	if oldData, err := os.ReadFile(exePath); err == nil {
		_ = os.WriteFile(exePath+".bak", oldData, 0o755)
	}
	newTmp := exePath + ".new"
	if err := copyFile(stagedPath, newTmp, 0o755); err != nil {
		_ = os.Remove(newTmp)
		return tag, fmt.Errorf("写入新二进制失败: %w", err)
	}
	if err := os.Rename(newTmp, exePath); err != nil {
		_ = os.Remove(newTmp)
		return tag, fmt.Errorf("替换管理端二进制失败: %w", err)
	}
	m.srv.restartServiceSoon()
	return tag, nil
}

func copyFile(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

// HTTP handlers for node release download and admin OTA management.

func (s *Server) handleNodeReleaseDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	nodeID := strings.TrimSpace(r.Header.Get("X-Node-ID"))
	tsStr := strings.TrimSpace(r.Header.Get("X-Node-Timestamp"))
	sig := strings.TrimSpace(r.Header.Get("X-Node-Signature"))
	source := strings.TrimSpace(r.URL.Query().Get("source"))
	version := strings.TrimSpace(r.URL.Query().Get("version"))
	arch := strings.TrimSpace(r.URL.Query().Get("arch"))

	if nodeID == "" || tsStr == "" || sig == "" || version == "" || !validArches[arch] {
		http.Error(w, "missing parameters", http.StatusBadRequest)
		return
	}
	ts, err := strconv.ParseInt(tsStr, 10, 64)
	if err != nil {
		http.Error(w, "invalid timestamp", http.StatusUnauthorized)
		return
	}
	diff := time.Since(time.Unix(ts, 0))
	if diff > releaseDownloadMaxAge || diff < -releaseDownloadMaxAge {
		http.Error(w, "signature expired", http.StatusUnauthorized)
		return
	}
	node, ok := s.hub.store.getNode(nodeID)
	if !ok || !node.Enabled {
		http.Error(w, "node unauthorized", http.StatusForbidden)
		return
	}
	if !hubproto.VerifyDownloadSig(node.Token, nodeID, tsStr, version, arch, sig) {
		http.Error(w, "invalid signature", http.StatusUnauthorized)
		return
	}

	var filePath, sha string
	var size int64
	if source == "custom" {
		pkg, p, err := s.ota.GetCustomPackage(version, arch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		filePath, sha, size = p, pkg.SHA256, pkg.Size
	} else {
		_, p, sum, sz, err := s.ota.EnsureNodeRelease(r.Context(), version, arch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		filePath, sha, size = p, sum, sz
	}

	f, err := os.Open(filePath)
	if err != nil {
		http.Error(w, "file unavailable", http.StatusNotFound)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Checksum-SHA256", sha)
	if size > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="cfnat-linux-%s"`, arch))
	_, _ = io.Copy(w, f)
}

func (s *Server) handleHubOTACheck(w http.ResponseWriter, r *http.Request) {
	st, err := s.ota.CheckReleases(r.Context())
	if err != nil {
		s.flashRedirect(w, r, "检查 GitHub 新版本失败："+err.Error(), "/?tab=nodes")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("检查完成：管理端最新 %s · 节点端最新 %s（共获取 %d 个 Release）。", orDash(st.LatestServerVersion), orDash(st.LatestNodeVersion), len(st.Releases)), "/?tab=nodes")
}

func (s *Server) handleHubOTAPush(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	source := strings.TrimSpace(r.FormValue("source"))
	version := strings.TrimSpace(r.FormValue("version"))
	if customVer := strings.TrimSpace(r.FormValue("version_custom")); customVer != "" {
		version = customVer
	}
	if source == "custom" {
		if cv := strings.TrimSpace(r.FormValue("custom_tag")); cv != "" {
			version = cv
		}
	}
	force := r.FormValue("force") == "1"
	maxRetries := 2
	if rawR := strings.TrimSpace(r.FormValue("max_retries")); rawR != "" {
		if n, err := strconv.Atoi(rawR); err == nil {
			maxRetries = n
		}
	}
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	var ids []string
	if nodeID != "" {
		ids = []string{nodeID}
	}
	summary := s.ota.PushUpdate(r.Context(), ids, PushUpdateRequest{
		Source:     source,
		Version:    version,
		Force:      force,
		MaxRetries: maxRetries,
	})
	s.flashTabRedirect(w, r, "OTA 下发结果："+summary.Message(), "nodes", "")
}

func (s *Server) handleHubOTACancelRetry(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	if s.ota.CancelRetry(nodeID) {
		s.flashTabRedirect(w, r, "已取消该节点的 OTA 自动重试。", "nodes", "")
		return
	}
	s.flashTabRedirect(w, r, "该节点当前没有进行中的重试任务。", "nodes", "")
}

func (s *Server) handleHubOTAUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxOTABinaryBytes+(2<<20))
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		s.flashRedirect(w, r, "上传失败（文件可能超过 64 MiB）："+err.Error(), "/?tab=nodes")
		return
	}
	file, hdr, err := r.FormFile("package_file")
	if err != nil {
		s.flashRedirect(w, r, "请选择要上传的 Linux 节点二进制文件。", "/?tab=nodes")
		return
	}
	defer file.Close()
	pkg, err := s.ota.SaveCustomPackage(
		r.FormValue("tag"),
		r.FormValue("arch"),
		hdr.Filename,
		r.FormValue("note"),
		file,
	)
	if err != nil {
		s.flashRedirect(w, r, "上传自定义更新包失败："+err.Error(), "/?tab=nodes")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("已上传自定义更新包：%s (%s，%.2f MB，SHA256 前缀 %s)。", pkg.Tag, pkg.Arch, float64(pkg.Size)/(1024*1024), pkg.SHA256[:12]), "/?tab=nodes")
}

func (s *Server) handleHubOTACustomDelete(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	if err := s.ota.DeleteCustomPackage(r.FormValue("tag"), r.FormValue("arch")); err != nil {
		s.flashRedirect(w, r, "删除自定义包失败："+err.Error(), "/?tab=nodes")
		return
	}
	s.flashRedirect(w, r, "已删除自定义更新包。", "/?tab=nodes")
}

func (s *Server) handlePanelCheckUpdate(w http.ResponseWriter, r *http.Request) {
	st, err := s.ota.CheckReleases(r.Context())
	if err != nil {
		s.flashRedirect(w, r, "检查管理端新版本失败："+err.Error(), "/?tab=settings")
		return
	}
	if has, latest := s.ota.HasServerUpdate(); has {
		s.flashRedirect(w, r, fmt.Sprintf("发现管理端新版本：%s（当前 %s，节点端最新 %s），可点击一键升级。", latest, s.version, orDash(st.LatestNodeVersion)), "/?tab=settings")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("当前管理端版本 %s 已是最新（管理端最新：%s · 节点端最新：%s）。", s.version, orDash(st.LatestServerVersion), orDash(st.LatestNodeVersion)), "/?tab=settings")
}

func (s *Server) handlePanelSelfUpdate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	target := strings.TrimSpace(r.FormValue("version"))
	force := r.FormValue("force") == "1"
	ver, err := s.ota.SelfUpdate(r.Context(), target, force)
	if err != nil {
		s.flashRedirect(w, r, "管理端升级失败："+err.Error(), "/?tab=settings")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("管理端已更新至 %s，正在自动重启服务，请几秒后刷新页面。", ver), "/?tab=settings")
}

func (s *Server) handleHubOTADismiss(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	wantJSON := strings.Contains(r.Header.Get("Accept"), "application/json") || r.Header.Get("X-Requested-With") == "fetch"
	if nodeID == "" {
		if wantJSON {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少 node_id"})
			return
		}
		s.flashRedirect(w, r, "缺少节点 ID。", "/?tab=nodes")
		return
	}
	cur, ok := s.hub.store.getNode(nodeID)
	if !ok {
		if wantJSON {
			writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "节点不存在"})
			return
		}
		s.flashRedirect(w, r, "节点不存在。", "/?tab=nodes")
		return
	}
	if isActiveOTAStage(cur.UpdateStage) {
		if wantJSON {
			writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "更新正在进行中，无法清除"})
			return
		}
		s.flashRedirect(w, r, "更新正在进行中，无法清除状态。", "/?tab=nodes")
		return
	}
	_, _ = s.hub.store.updateNode(nodeID, func(n *NodeRecord) {
		clearNodeOTAStatus(n)
	})
	s.notifyAdminState()
	if wantJSON {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	s.flashRedirect(w, r, "已清除节点 OTA 状态提示。", "/?tab=nodes")
}
