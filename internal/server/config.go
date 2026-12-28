package server

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const (
	DefaultAppDir      = "/opt/shodan-ip-panel"
	DefaultDataDir     = "/var/lib/shodan-ip-panel"
	DefaultServiceFile = "/etc/systemd/system/shodan-ip-panel.service"
	DefaultBind        = "0.0.0.0"
	DefaultPort        = 8787
)

type Config struct {
	PanelUsername     string              `json:"panel_username"`
	PanelPasswordSalt string              `json:"panel_password_salt"`
	PanelPasswordHash string              `json:"panel_password_hash"`
	PanelPort         int                 `json:"panel_port"`
	ActiveProfile     string              `json:"active_profile"`
	Profiles          map[string]*Profile `json:"profiles"`
}

type Profile struct {
	Name               string `json:"name"`
	Provider           string `json:"provider,omitempty"`    // "cloudflare" (default) | "cloudfront" | "gcore"
	SourceType         string `json:"source_type,omitempty"` // "shodan" (default) | "official_cdn"
	APIKey             string `json:"api_key"`
	Ports              string `json:"ports"`
	Countries          string `json:"countries"`
	ASNs               string `json:"asns"`
	Keywords           string `json:"keywords"`
	ExtraFilters       string `json:"extra_filters"`
	RawQuery           string `json:"raw_query"`
	FetchCount         int    `json:"fetch_count"`
	DownloadEnabled    bool   `json:"download_enabled"`
	NodeShareEnabled   bool   `json:"node_share_enabled"`
	ScheduleEnabled    bool   `json:"schedule_enabled"`
	ScheduleFrequency  string `json:"schedule_frequency"`
	ScheduleTime       string `json:"schedule_time"`
	ScheduleWeekday    string `json:"schedule_weekday"`
	ScheduleMonthday   string `json:"schedule_monthday"`
	NextRunAt          string `json:"next_run_at"`
	LastScheduleRunAt  string `json:"last_schedule_run_at"`
	LastSuccessAt      string `json:"last_success_at"`
	ReportedTotal      *int   `json:"reported_total"`
	UniqueIPsWritten   int    `json:"unique_ips_written"`
	LastFile           string `json:"last_file"`
	LastQuery          string `json:"last_query"`

	// CDN node capability pre-cleaning (Option A: aligned to a single target port).
	VerifyEnabled               bool   `json:"verify_enabled,omitempty"`
	VerifyPort                  int    `json:"verify_port,omitempty"`
	VerifyL2SNI                 bool   `json:"verify_l2_sni,omitempty"`
	VerifyL2Host                string `json:"verify_l2_host,omitempty"`
	VerifyL3Host                string `json:"verify_l3_host,omitempty"`
	VerifyL3Path                string `json:"verify_l3_path,omitempty"`
	VerifyL3WebSocket           bool   `json:"verify_l3_websocket,omitempty"`
	VerifyL3ExpectStatus        string `json:"verify_l3_expect_status,omitempty"`
	VerifyIdentityFilter        string `json:"verify_identity_filter,omitempty"`
	VerifyColoFilter            string `json:"verify_colo_filter,omitempty"`
	VerifyExcludeColos          string `json:"verify_exclude_colos,omitempty"`
	VerifyConcurrency           int    `json:"verify_concurrency,omitempty"`
	VerifyTimeoutSec            int    `json:"verify_timeout_sec,omitempty"`
	VerifyScheduleEnabled       bool   `json:"verify_schedule_enabled,omitempty"`
	VerifyScheduleIntervalHours int    `json:"verify_schedule_interval_hours,omitempty"`
	NextVerifyRunAt             string `json:"next_verify_run_at,omitempty"`

	// Summary stats of latest raw fetch & verification run.
	RawIPsCount             int    `json:"raw_ips_count,omitempty"`
	LastVerifyAt            string `json:"last_verify_at,omitempty"`
	LastVerifyRaw           int    `json:"last_verify_raw,omitempty"`
	LastVerifyPassed        int    `json:"last_verify_passed,omitempty"`
	LastVerifyProxyCount    int    `json:"last_verify_proxy_count,omitempty"`
	LastVerifyOfficialCount int    `json:"last_verify_official_count,omitempty"`
	LastVerifyTopColos      string `json:"last_verify_top_colos,omitempty"`
	LastVerifyWarning       string `json:"last_verify_warning,omitempty"`
}

type Status struct {
	State             string `json:"state"`
	LastRunAt         string `json:"last_run_at"`
	LastSuccessAt     string `json:"last_success_at"`
	LastQuery         string `json:"last_query"`
	ActiveProfile     string `json:"active_profile,omitempty"`
	Scheduled         bool   `json:"scheduled,omitempty"`
	ReportedTotal     *int   `json:"reported_total"`
	RawMatchesFetched int    `json:"raw_matches_fetched"`
	UniqueIPsWritten  int    `json:"unique_ips_written"`
	LastFile          string `json:"last_file"`
	LastError         string `json:"last_error"`
	DownloadEnabled   bool   `json:"download_enabled"`
}

func defaultProfile(name string) *Profile {
	if name == "" {
		name = "default"
	}
	return &Profile{
		Name:              name,
		Ports:             "443",
		Countries:         "SG",
		ASNs:              "AS16509",
		Keywords:          "cloudflare\nForbidden",
		FetchCount:        200,
		ScheduleFrequency: "daily",
		ScheduleTime:      "03:00",
		ScheduleWeekday:   "1",
		ScheduleMonthday:  "1",
	}
}

func defaultConfig() Config {
	return Config{
		PanelUsername: "admin",
		PanelPort:     DefaultPort,
		ActiveProfile: "default",
		Profiles: map[string]*Profile{
			"default": defaultProfile("default"),
		},
	}
}

func validatePort(v int) (int, error) {
	if v < 1 || v > 65535 {
		return 0, fmt.Errorf("panel port must be between 1 and 65535")
	}
	return v, nil
}

func parsePortString(s string, fallback int) (int, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback, nil
	}
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, errors.New("端口必须是数字。")
	}
	return validatePort(p)
}

var (
	nonSlugRe  = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)
	schedTimeR = regexp.MustCompile(`^\d{2}:\d{2}$`)
)

func ProfileSlug(name string) string {
	s := strings.Trim(nonSlugRe.ReplaceAllString(strings.TrimSpace(name), "-"), "-")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "default"
	}
	return s
}

func normalizeProfile(name string, p *Profile) *Profile {
	if p == nil {
		p = defaultProfile(name)
	}
	out := *p
	if name != "" {
		out.Name = name
	} else if out.Name == "" {
		out.Name = "default"
	}
	if out.FetchCount <= 0 {
		out.FetchCount = 200
	}
	if out.FetchCount > 10000 {
		out.FetchCount = 10000
	}
	switch out.ScheduleFrequency {
	case "daily", "weekly", "monthly":
	default:
		out.ScheduleFrequency = "daily"
	}
	if !schedTimeR.MatchString(out.ScheduleTime) {
		out.ScheduleTime = "03:00"
	}
	if out.ScheduleWeekday == "" {
		out.ScheduleWeekday = "1"
	}
	if out.ScheduleMonthday == "" {
		out.ScheduleMonthday = "1"
	}
	out.Provider = hubproto.NormalizeProvider(out.Provider)
	switch strings.ToLower(strings.TrimSpace(out.SourceType)) {
	case "official_cdn":
		out.SourceType = "official_cdn"
	default:
		out.SourceType = "shodan"
	}
	if out.VerifyPort < 0 || out.VerifyPort > 65535 {
		out.VerifyPort = 0
	}
	out.VerifyL2Host = strings.TrimSpace(out.VerifyL2Host)
	if out.VerifyL2Host == "" {
		switch out.Provider {
		case hubproto.ProviderCloudFront, hubproto.ProviderCloudFrontV6:
			out.VerifyL2Host = "awscli.amazonaws.com"
		case hubproto.ProviderGcore:
			out.VerifyL2Host = "assets.gcore.pro"
		default:
			out.VerifyL2Host = "speed.cloudflare.com"
		}
	}
	out.VerifyL3Host = strings.TrimSpace(out.VerifyL3Host)
	out.VerifyL3Path = strings.TrimSpace(out.VerifyL3Path)
	out.VerifyL3ExpectStatus = strings.TrimSpace(out.VerifyL3ExpectStatus)
	switch out.VerifyIdentityFilter {
	case "proxy_only", "official_only":
	default:
		out.VerifyIdentityFilter = "all"
	}
	out.VerifyColoFilter = normalizeColoListForProvider(out.Provider, out.VerifyColoFilter)
	out.VerifyExcludeColos = normalizeColoListForProvider(out.Provider, out.VerifyExcludeColos)
	if out.VerifyConcurrency <= 0 {
		out.VerifyConcurrency = 15
	} else if out.VerifyConcurrency > 50 {
		out.VerifyConcurrency = 50
	}
	if out.VerifyTimeoutSec <= 0 {
		out.VerifyTimeoutSec = 4
	} else if out.VerifyTimeoutSec > 15 {
		out.VerifyTimeoutSec = 15
	}
	if out.VerifyScheduleIntervalHours <= 0 {
		out.VerifyScheduleIntervalHours = 24
	} else if out.VerifyScheduleIntervalHours > 720 {
		out.VerifyScheduleIntervalHours = 720
	}
	return &out
}

func normalizeColoList(raw string) string {
	return normalizeColoListForProvider(hubproto.ProviderCloudflare, raw)
}

func normalizeColoListForProvider(provider, raw string) string {
	p := hubproto.NormalizeProvider(provider)
	seen := map[string]bool{}
	var out []string
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' || r == ';'
	}) {
		c := strings.ToUpper(strings.TrimSpace(part))
		if !isValidColoForProvider(p, c) {
			continue
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	return strings.Join(out, ",")
}

func isValidColoForProvider(provider, c string) bool {
	if hubproto.NormalizeProvider(provider) == hubproto.ProviderGcore {
		if len(c) < 2 || len(c) > 6 {
			return false
		}
		alpha := 0
		digitStarted := false
		for i := 0; i < len(c); i++ {
			ch := c[i]
			if ch >= 'A' && ch <= 'Z' {
				if digitStarted {
					return false
				}
				alpha++
			} else if ch >= '0' && ch <= '9' {
				digitStarted = true
			} else {
				return false
			}
		}
		return alpha >= 2 && alpha <= 4
	}
	if len(c) != 3 {
		return false
	}
	for i := 0; i < 3; i++ {
		if c[i] < 'A' || c[i] > 'Z' {
			return false
		}
	}
	return true
}

// EffectiveVerifyPort returns the explicit VerifyPort if set, else the first valid port from Ports, else 443.
func EffectiveVerifyPort(p *Profile) int {
	if p == nil {
		return 443
	}
	if p.VerifyPort >= 1 && p.VerifyPort <= 65535 {
		return p.VerifyPort
	}
	for _, part := range strings.FieldsFunc(p.Ports, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\n' || r == '\r'
	}) {
		if port, err := strconv.Atoi(strings.TrimSpace(part)); err == nil && port >= 1 && port <= 65535 {
			return port
		}
	}
	return 443
}

func writeJSONAtomic(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	_ = os.Chmod(path, 0o600)
	return nil
}

func readConfigFile(path string, envPort int) (Config, error) {
	cfg := defaultConfig()
	if envPort >= 1 && envPort <= 65535 {
		cfg.PanelPort = envPort
	}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return cfg, nil
		}
		return cfg, err
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return cfg, err
	}
	// Clear pre-populated default profile so json.Unmarshal does not merge
	// "default" back into configs where it was deleted.
	cfg.Profiles = nil
	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, err
	}
	// Legacy single-profile migration matching deploy_shodan_panel 2.sh.
	rawProfiles, hasProfiles := raw["profiles"].(map[string]any)
	if !hasProfiles || len(rawProfiles) == 0 {
		legacy := defaultProfile("default")
		if err := json.Unmarshal(data, legacy); err != nil {
			// keep defaults for invalid fields
		}
		legacy.Name = "default"
		cfg.Profiles = map[string]*Profile{"default": normalizeProfile("default", legacy)}
	} else {
		legacyKey, _ := raw["api_key"].(string)
		norm := make(map[string]*Profile, len(cfg.Profiles))
		for k, v := range cfg.Profiles {
			p := normalizeProfile(k, v)
			if legacyKey != "" && p.APIKey == "" {
				p.APIKey = legacyKey
			}
			norm[k] = p
		}
		cfg.Profiles = norm
	}
	if cfg.ActiveProfile == "" || cfg.Profiles[cfg.ActiveProfile] == nil {
		keys := sortedKeys(cfg.Profiles)
		cfg.ActiveProfile = keys[0]
	}
	if cfg.PanelPort < 1 || cfg.PanelPort > 65535 {
		if envPort >= 1 && envPort <= 65535 {
			cfg.PanelPort = envPort
		} else {
			cfg.PanelPort = DefaultPort
		}
	}
	if cfg.PanelUsername == "" {
		cfg.PanelUsername = "admin"
	}
	return cfg, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (s *Server) profileDownloadPath(name string) string {
	return filepath.Join(s.dataDir, "shodan_ips_"+ProfileSlug(name)+".txt")
}

func (s *Server) profileRawPath(name string) string {
	return filepath.Join(s.dataDir, "shodan_ips_"+ProfileSlug(name)+"_raw.txt")
}

func (s *Server) profileVerifyReportPath(name string) string {
	return filepath.Join(s.dataDir, "shodan_verify_"+ProfileSlug(name)+".json")
}

func (s *Server) configPath() string { return filepath.Join(s.dataDir, "config.json") }
func (s *Server) statusPath() string { return filepath.Join(s.dataDir, "status.json") }
func (s *Server) resultsDir() string { return filepath.Join(s.dataDir, "results") }
func (s *Server) backupsDir() string { return filepath.Join(s.dataDir, "backups") }

type configStore struct {
	mu      sync.Mutex
	path    string
	envPort int
}

func (c *configStore) get() Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg, err := readConfigFile(c.path, c.envPort)
	if err != nil {
		return defaultConfig()
	}
	return cfg
}

func (c *configStore) update(fn func(*Config) error) (Config, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cfg, err := readConfigFile(c.path, c.envPort)
	if err != nil {
		return cfg, err
	}
	if err := fn(&cfg); err != nil {
		return cfg, err
	}
	if cfg.ActiveProfile == "" || cfg.Profiles[cfg.ActiveProfile] == nil {
		keys := sortedKeys(cfg.Profiles)
		if len(keys) > 0 {
			cfg.ActiveProfile = keys[0]
		}
	}
	if err := writeJSONAtomic(c.path, cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Backup management (includes legacy files AND new hub files).
func (s *Server) listBackups() []os.FileInfo {
	_ = os.MkdirAll(s.backupsDir(), 0o700)
	entries, err := os.ReadDir(s.backupsDir())
	if err != nil {
		return nil
	}
	var infos []os.FileInfo
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		if fi, err := e.Info(); err == nil {
			infos = append(infos, fi)
		}
	}
	sort.Slice(infos, func(i, j int) bool {
		return infos[i].ModTime().After(infos[j].ModTime())
	})
	return infos
}

func (s *Server) createBackup() (string, error) {
	return s.createBackupWithPrefix("shodan-ip-panel-backup")
}

func (s *Server) createBackupWithPrefix(prefix string) (string, error) {
	if err := os.MkdirAll(s.backupsDir(), 0o700); err != nil {
		return "", err
	}
	name := fmt.Sprintf("%s-%s.tar.gz", prefix, time.Now().Format("20060102-150405.000"))
	path := filepath.Join(s.backupsDir(), name)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", err
	}
	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	addFile := func(full string) error {
		info, err := os.Stat(full)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		rel, err := filepath.Rel(s.dataDir, full)
		if err != nil {
			return err
		}
		hdr, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		in, err := os.Open(full)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(tw, in)
		return err
	}

	candidates := []string{
		s.configPath(),
		s.statusPath(),
		filepath.Join(s.dataDir, "hub_auth.json"),
		filepath.Join(s.dataDir, "hub_nodes.json"),
		filepath.Join(s.dataDir, "hub_regions.json"),
	}
	for _, c := range candidates {
		if err := addFile(c); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return "", err
		}
	}
	if _, err := os.Stat(s.resultsDir()); err == nil {
		_ = filepath.Walk(s.resultsDir(), func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return nil
			}
			return addFile(p)
		})
	}
	matches, _ := filepath.Glob(filepath.Join(s.dataDir, "shodan_ips_*.txt"))
	for _, m := range matches {
		if err := addFile(m); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return "", err
		}
	}
	vMatches, _ := filepath.Glob(filepath.Join(s.dataDir, "shodan_verify_*.json"))
	for _, m := range vMatches {
		if err := addFile(m); err != nil {
			_ = tw.Close()
			_ = gz.Close()
			_ = f.Close()
			return "", err
		}
	}

	if err := tw.Close(); err != nil {
		_ = gz.Close()
		_ = f.Close()
		return "", err
	}
	if err := gz.Close(); err != nil {
		_ = f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	return path, nil
}

func (s *Server) safeRestoreBackup(backupName string) (string, error) {
	clean := filepath.Base(backupName)
	backupPath := filepath.Join(s.backupsDir(), clean)
	if !strings.HasSuffix(clean, ".tar.gz") {
		return "", errors.New("备份文件必须为 .tar.gz 格式。")
	}
	if _, err := os.Stat(backupPath); err != nil {
		return "", errors.New("备份文件不存在。")
	}
	prePath, err := s.createBackupWithPrefix("pre-restore-backup")
	if err != nil {
		return "", fmt.Errorf("创建恢复前备份失败: %w", err)
	}
	f, err := os.Open(backupPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	baseAbs, _ := filepath.Abs(s.dataDir)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return "", err
		}
		target := filepath.Join(baseAbs, filepath.Clean(hdr.Name))
		rel, err := filepath.Rel(baseAbs, target)
		if err != nil || strings.HasPrefix(rel, "..") {
			return "", errors.New("检测到不安全的备份路径。")
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return "", err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return "", err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return "", err
			}
			if _, err := io.Copy(out, io.LimitReader(tr, 256<<20)); err != nil {
				_ = out.Close()
				return "", err
			}
			_ = out.Close()
		}
	}
	if s.hub != nil {
		_ = s.hub.reloadFromDisk()
		// Kick nodes that were disabled or removed in the restored backup, and push restored state.
		for id := range s.hub.onlineIDs() {
			n, ok := s.hub.store.getNode(id)
			if !ok || !n.Enabled {
				s.hub.kickNode(id, "node_removed")
				continue
			}
			_ = s.hub.pushRegionConfigToNode(id)
		}
		s.hub.BroadcastAllRegionLists()
		s.hub.BroadcastProfilesCatalog()
		s.notifyAdminState()
	}
	return filepath.Base(prePath), nil
}
