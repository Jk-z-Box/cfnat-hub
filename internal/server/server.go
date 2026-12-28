package server

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

// Options configures a management Server instance.
type Options struct {
	DataDir       string
	Bind          string
	Port          int
	ServiceFile   string
	TLSCertFile   string
	TLSKeyFile    string
	ShodanBaseURL string // defaults to https://api.shodan.io
	UpdateRepo    string // defaults to Jk-z-Box/cfnat-hub
	GitHubAPIBase string // defaults to https://api.github.com
	GitHubRawBase string // defaults to https://raw.githubusercontent.com
	DisableSched  bool
	Version       string
}

type Server struct {
	opts          Options
	dataDir       string
	serviceFile   string
	shodanBaseURL string
	version       string

	cfgStore *configStore
	sessions *sessionStore
	hub      *wsHub
	adminWS  *adminWSHub
	ota      *otaManager
	verifier *verifyManager

	statusMu  sync.Mutex
	fetchMu   sync.Mutex
	loginMu   sync.Mutex
	loginFail map[string]*rateLimitEntry

	mux     *http.ServeMux
	stopCh  chan struct{}
	stopOne sync.Once
}

func New(opts Options) (*Server, error) {
	if opts.DataDir == "" {
		opts.DataDir = DefaultDataDir
	}
	if opts.Bind == "" {
		opts.Bind = DefaultBind
	}
	if opts.Port < 1 || opts.Port > 65535 {
		opts.Port = DefaultPort
	}
	if opts.ServiceFile == "" {
		opts.ServiceFile = DefaultServiceFile
	}
	if opts.ShodanBaseURL == "" {
		opts.ShodanBaseURL = "https://api.shodan.io"
	}
	if opts.Version == "" {
		opts.Version = "dev"
	}

	s := &Server{
		opts:          opts,
		dataDir:       opts.DataDir,
		serviceFile:   opts.ServiceFile,
		shodanBaseURL: strings.TrimRight(opts.ShodanBaseURL, "/"),
		version:       opts.Version,
		cfgStore: &configStore{
			path:    filepath.Join(opts.DataDir, "config.json"),
			envPort: opts.Port,
		},
		sessions:  newSessionStore(),
		loginFail: make(map[string]*rateLimitEntry),
		stopCh:    make(chan struct{}),
	}
	if err := s.ensureFiles(); err != nil {
		return nil, err
	}
	s.hub = newWSHub(s, s.dataDir)
	s.adminWS = newAdminWSHub(s)
	s.ota = newOTAManager(s)
	s.verifier = newVerifyManager(s)
	s.mux = http.NewServeMux()
	s.registerRoutes()
	if !opts.DisableSched {
		go s.schedulerLoop(s.stopCh)
	}
	s.verifier.Start(s.stopCh)
	return s, nil
}

func (s *Server) ensureFiles() error {
	for _, d := range []string{s.dataDir, s.resultsDir(), s.backupsDir()} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.configPath()); os.IsNotExist(err) {
		cfg := defaultConfig()
		cfg.PanelPort = s.opts.Port
		if err := writeJSONAtomic(s.configPath(), cfg); err != nil {
			return err
		}
	}
	if _, err := os.Stat(s.statusPath()); os.IsNotExist(err) {
		if err := writeJSONAtomic(s.statusPath(), Status{State: "idle"}); err != nil {
			return err
		}
	}
	return nil
}

// Handler returns the HTTP handler (including WebSocket upgrade route /ws/node).
func (s *Server) Handler() http.Handler {
	return s.mux
}

// Close stops background goroutines (scheduler, admin WS, OTA retries).
func (s *Server) Close() {
	s.stopOne.Do(func() {
		close(s.stopCh)
		if s.ota != nil {
			s.ota.stopAllRetries()
		}
		if s.adminWS != nil {
			s.adminWS.closeAll()
		}
	})
}

// ListenAndServe starts the HTTP (or HTTPS if TLS cert/key configured) server.
func (s *Server) ListenAndServe() error {
	addr := fmt.Sprintf("%s:%d", s.opts.Bind, s.opts.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           s.mux,
		ReadHeaderTimeout: 15 * time.Second,
	}
	if s.opts.TLSCertFile != "" && s.opts.TLSKeyFile != "" {
		fmt.Printf("cfnat-hub server listening on https://%s (ws path: %s)\n", addr, hubproto.DefaultWSPath)
		return srv.ListenAndServeTLS(s.opts.TLSCertFile, s.opts.TLSKeyFile)
	}
	fmt.Printf("cfnat-hub server listening on http://%s (ws path: %s)\n", addr, hubproto.DefaultWSPath)
	return srv.ListenAndServe()
}

func (s *Server) registerRoutes() {
	m := s.mux
	// WebSocket endpoints (same port as Web UI).
	m.HandleFunc(hubproto.DefaultWSPath, s.hub.handleWS)
	m.HandleFunc("/ws/admin", s.handleAdminWS)
	m.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	})

	// Public auth & Shodan download routes.
	m.HandleFunc("/login", s.handleLogin)
	m.HandleFunc("/logout", s.handleLogout)
	m.HandleFunc("/switch_tab", s.handleSwitchTab)
	m.HandleFunc("/download/", s.handleDownload)
	m.HandleFunc("/download_raw/", s.handleDownloadRawPublic)

	// Main Web UI.
	m.HandleFunc("/", s.handleIndex)

	// Shodan profile routes.
	m.HandleFunc("/save", s.requireAuth(s.requirePost(s.handleSaveProfile)))
	m.HandleFunc("/new_profile", s.requireAuth(s.requirePost(s.handleNewProfile)))
	m.HandleFunc("/delete_profile", s.requireAuth(s.requirePost(s.handleDeleteProfile)))
	m.HandleFunc("/switch_profile", s.requireAuth(s.requirePost(s.handleSwitchProfile)))
	m.HandleFunc("/fetch", s.requireAuth(s.requirePost(s.handleFetch)))
	m.HandleFunc("/toggle_download", s.requireAuth(s.requirePost(s.handleToggleDownload)))
	m.HandleFunc("/toggle_node_share", s.requireAuth(s.requirePost(s.handleToggleNodeShare)))
	m.HandleFunc("/verify_profile", s.requireAuth(s.requirePost(s.handleVerifyProfile)))
	m.HandleFunc("/verify_report", s.requireAuth(s.handleVerifyReport))
	m.HandleFunc("/download_raw", s.requireAuth(s.handleDownloadRaw))
	m.HandleFunc("/verify_adhoc", s.requireAuth(s.requirePost(s.handleVerifyAdHoc)))

	// Backup & panel settings.
	m.HandleFunc("/backup/create", s.requireAuth(s.requirePost(s.handleBackupCreate)))
	m.HandleFunc("/backup/download/", s.requireAuth(s.handleBackupDownload))
	m.HandleFunc("/backup/restore", s.requireAuth(s.requirePost(s.handleBackupRestore)))
	m.HandleFunc("/backup/import_restore", s.requireAuth(s.requirePost(s.handleBackupImportRestore)))
	m.HandleFunc("/panel_settings", s.requireAuth(s.requirePost(s.handlePanelSettings)))

	// Hub management: nodes.
	m.HandleFunc("/hub/node/toggle", s.requireAuth(s.requirePost(s.handleHubNodeToggle)))
	m.HandleFunc("/hub/node/kick", s.requireAuth(s.requirePost(s.handleHubNodeKick)))
	m.HandleFunc("/hub/node/delete", s.requireAuth(s.requirePost(s.handleHubNodeDelete)))
	m.HandleFunc("/hub/node/note", s.requireAuth(s.requirePost(s.handleHubNodeNote)))
	m.HandleFunc("/hub/node/remote_config", s.requireAuth(s.handleHubNodeRemoteConfig))
	m.HandleFunc("/hub/node/remote_config_file", s.requireAuth(s.handleHubNodeRemoteConfigFile))
	m.HandleFunc("/hub/node/remote_runtime", s.requireAuth(s.handleHubNodeRemoteRuntime))
	m.HandleFunc("/hub/node/remote_action", s.requireAuth(s.requirePost(s.handleHubNodeRemoteAction)))

	// Hub management: pairing passcodes (fixed / TOTP / one-time).
	m.HandleFunc("/hub/auth/fixed", s.requireAuth(s.requirePost(s.handleHubAuthFixed)))
	m.HandleFunc("/hub/auth/totp/generate", s.requireAuth(s.requirePost(s.handleHubTOTPGenerate)))
	m.HandleFunc("/hub/auth/totp/confirm", s.requireAuth(s.requirePost(s.handleHubTOTPConfirm)))
	m.HandleFunc("/hub/auth/totp/toggle", s.requireAuth(s.requirePost(s.handleHubTOTPToggle)))
	m.HandleFunc("/hub/auth/totp/reset", s.requireAuth(s.requirePost(s.handleHubTOTPReset)))
	m.HandleFunc("/hub/auth/otp/create", s.requireAuth(s.requirePost(s.handleHubOTPCreate)))
	m.HandleFunc("/hub/auth/otp/revoke", s.requireAuth(s.requirePost(s.handleHubOTPRevoke)))

	// Hub management: region lists.
	m.HandleFunc("/hub/lists/policy", s.requireAuth(s.requirePost(s.handleHubListsSettings)))
	m.HandleFunc("/hub/lists/settings", s.requireAuth(s.requirePost(s.handleHubListsSettings)))
	m.HandleFunc("/hub/lists/add", s.requireAuth(s.requirePost(s.handleHubListsAdd)))
	m.HandleFunc("/hub/lists/delete", s.requireAuth(s.requirePost(s.handleHubListsDelete)))
	m.HandleFunc("/hub/lists/move", s.requireAuth(s.requirePost(s.handleHubListsMove)))
	m.HandleFunc("/hub/lists/lock", s.requireAuth(s.requirePost(s.handleHubListsLock)))
	m.HandleFunc("/hub/lists/clear", s.requireAuth(s.requirePost(s.handleHubListsClear)))
	m.HandleFunc("/hub/lists/clear_all", s.requireAuth(s.requirePost(s.handleHubListsClearAll)))
	m.HandleFunc("/hub/lists/region_config", s.requireAuth(s.requirePost(s.handleHubRegionConfigSave)))
	m.HandleFunc("/hub/lists/export", s.requireAuth(s.handleHubListsExport))

	// OTA release relay & server self-update.
	m.HandleFunc("/api/node/release", s.handleNodeReleaseDownload)
	m.HandleFunc("/hub/ota/check", s.requireAuth(s.requirePost(s.handleHubOTACheck)))
	m.HandleFunc("/hub/ota/push", s.requireAuth(s.requirePost(s.handleHubOTAPush)))
	m.HandleFunc("/hub/ota/cancel_retry", s.requireAuth(s.requirePost(s.handleHubOTACancelRetry)))
	m.HandleFunc("/hub/ota/dismiss", s.requireAuth(s.requirePost(s.handleHubOTADismiss)))
	m.HandleFunc("/hub/ota/upload", s.requireAuth(s.requirePost(s.handleHubOTAUpload)))
	m.HandleFunc("/hub/ota/custom/delete", s.requireAuth(s.requirePost(s.handleHubOTACustomDelete)))
	m.HandleFunc("/panel/check_update", s.requireAuth(s.requirePost(s.handlePanelCheckUpdate)))
	m.HandleFunc("/panel/self_update", s.requireAuth(s.requirePost(s.handlePanelSelfUpdate)))
}

func (s *Server) isAuthed(r *http.Request) bool {
	c, err := r.Cookie(sessionCookieName)
	if err != nil {
		return false
	}
	return s.sessions.valid(c.Value)
}

func isJSONAPIRequest(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/hub/node/remote_") {
		return true
	}
	if r.URL.Path == "/verify_report" || r.URL.Path == "/verify_adhoc" {
		return true
	}
	return strings.Contains(r.Header.Get("Accept"), "application/json")
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthed(r) {
			if isJSONAPIRequest(r) {
				writeJSON(w, http.StatusUnauthorized, map[string]any{"ok": false, "error": "登录会话已过期，请刷新页面重新登录"})
				return
			}
			s.renderLogin(w, "请先登录。", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}

func (s *Server) flashRedirect(w http.ResponseWriter, r *http.Request, msg, target string) {
	if target == "" {
		target = "/"
	}
	if u, err := url.Parse(target); err == nil && (u.Path == "" || u.Path == "/") && u.RawQuery != "" {
		q := u.Query()
		tab := q.Get("tab")
		openReg := q.Get("open")
		if tab != "" {
			setCookieSimple(w, tabCookieName, normalizeTab(tab), 86400*7)
		}
		if q.Has("open") {
			setOpenRegion(w, openReg)
		}
		target = "/"
	}
	setFlash(w, msg)
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) updateServicePort(port int) error {
	if _, err := os.Stat(s.serviceFile); err != nil {
		return fmt.Errorf("systemd service file not found: %w", err)
	}
	data, err := os.ReadFile(s.serviceFile)
	if err != nil {
		return err
	}
	text := string(data)
	re := regexp.MustCompile(`Environment=SHODAN_PANEL_PORT=\d+`)
	if re.MatchString(text) {
		text = re.ReplaceAllString(text, fmt.Sprintf("Environment=SHODAN_PANEL_PORT=%d", port))
	} else {
		text = strings.Replace(text, "[Service]\n", fmt.Sprintf("[Service]\nEnvironment=SHODAN_PANEL_PORT=%d\n", port), 1)
	}
	if err := os.WriteFile(s.serviceFile, []byte(text), 0o644); err != nil {
		return err
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	return nil
}

func (s *Server) restartServiceSoon() {
	go func() {
		time.Sleep(1 * time.Second)
		_ = exec.Command("systemctl", "restart", "shodan-ip-panel.service").Start()
	}()
}

// Handlers
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.isAuthed(r) {
		s.renderLogin(w, "", http.StatusOK)
		return
	}
	q := r.URL.Query()
	tab := q.Get("tab")
	if tab != "" {
		tab = normalizeTab(tab)
		setCookieSimple(w, tabCookieName, tab, 86400*7)
	} else {
		tab = normalizeTab(getCookieValue(r, tabCookieName))
	}
	search := q.Get("q")
	if q.Has("q") {
		if strings.TrimSpace(search) == "" {
			setCookieSimple(w, listsSearchCookie, "", -1)
		} else {
			setCookieSimple(w, listsSearchCookie, strings.TrimSpace(search), 3600)
		}
	} else if tab == "lists" {
		search = getCookieValue(r, listsSearchCookie)
	}
	var openRegion string
	if q.Has("open") {
		openRegion = strings.TrimSpace(q.Get("open"))
		if _, err := r.Cookie(openRegionCookieName); err == nil {
			setOpenRegion(w, "")
		}
	} else if tab == "lists" {
		openRegion = popOpenRegion(w, r)
	} else if _, err := r.Cookie(openRegionCookieName); err == nil {
		setOpenRegion(w, "")
	}
	s.renderDashboard(w, popFlash(w, r), tab, search, openRegion)
}

func listsRedirect(regionKey string) string {
	regionKey = strings.TrimSpace(regionKey)
	if regionKey == "" {
		return "/?tab=lists"
	}
	return "/?tab=lists&open=" + url.QueryEscape(regionKey)
}

func (s *Server) requirePost(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			if isJSONAPIRequest(r) {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "请使用 POST 请求"})
				return
			}
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		next(w, r)
	}
}

func (s *Server) isLoginRateLimited(ip string) bool {
	if ip == "" {
		return false
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	e := s.loginFail[ip]
	if e == nil {
		return false
	}
	if time.Now().After(e.BlockedUntil) {
		if e.Fails >= 10 {
			delete(s.loginFail, ip)
		}
		return false
	}
	return e.Fails >= 10
}

func (s *Server) recordLoginFailure(ip string) {
	if ip == "" {
		return
	}
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	e := s.loginFail[ip]
	if e == nil {
		e = &rateLimitEntry{}
		s.loginFail[ip] = e
	}
	e.Fails++
	if e.Fails >= 10 {
		e.BlockedUntil = time.Now().Add(5 * time.Minute)
	}
}

func (s *Server) clearLoginFailures(ip string) {
	if ip == "" {
		return
	}
	s.loginMu.Lock()
	delete(s.loginFail, ip)
	s.loginMu.Unlock()
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	ip := clientIPFromRequest(r)
	if s.isLoginRateLimited(ip) {
		s.renderLogin(w, "登录失败次数过多，请 5 分钟后再试。", http.StatusTooManyRequests)
		return
	}
	_ = r.ParseForm()
	cfg := s.cfgStore.get()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")
	if username == cfg.PanelUsername && VerifyPassword(password, cfg.PanelPasswordSalt, cfg.PanelPasswordHash) {
		s.clearLoginFailures(ip)
		sid := s.sessions.create(username)
		http.SetCookie(w, &http.Cookie{
			Name:     sessionCookieName,
			Value:    sid,
			Path:     "/",
			MaxAge:   86400,
			HttpOnly: true,
			SameSite: http.SameSiteLaxMode,
		})
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	s.recordLoginFailure(ip)
	s.renderLogin(w, "用户名或密码不正确。", http.StatusForbidden)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookieName); err == nil {
		s.sessions.delete(c.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, ".txt") {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimSuffix(filepath.Base(r.URL.Path), ".txt")
	cfg := s.cfgStore.get()
	for name, p := range cfg.Profiles {
		if ProfileSlug(name) == slug {
			if !p.DownloadEnabled {
				http.Error(w, "Download link disabled", http.StatusNotFound)
				return
			}
			path := s.profileDownloadPath(name)
			data, err := os.ReadFile(path)
			if err != nil {
				http.Error(w, "File not found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="shodan_ips_%s.txt"`, slug))
			_, _ = w.Write(data)
			return
		}
	}
	http.Error(w, "Profile download not found", http.StatusNotFound)
}

func (s *Server) handleDownloadRawPublic(w http.ResponseWriter, r *http.Request) {
	if !strings.HasSuffix(r.URL.Path, ".txt") {
		http.NotFound(w, r)
		return
	}
	slug := strings.TrimSuffix(filepath.Base(r.URL.Path), ".txt")
	cfg := s.cfgStore.get()
	for name, p := range cfg.Profiles {
		if ProfileSlug(name) == slug {
			if !p.DownloadEnabled {
				http.Error(w, "Download link disabled", http.StatusNotFound)
				return
			}
			data, err := os.ReadFile(s.profileRawPath(name))
			if err != nil {
				data, err = os.ReadFile(s.profileDownloadPath(name))
				if err != nil {
					http.Error(w, "File not found", http.StatusNotFound)
					return
				}
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="shodan_ips_%s_raw.txt"`, slug))
			_, _ = w.Write(data)
			return
		}
	}
	http.Error(w, "Profile download not found", http.StatusNotFound)
}

func (s *Server) handleSaveProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("profile_name")
	var exists bool
	_, err := s.cfgStore.update(func(c *Config) error {
		if name == "" {
			name = c.ActiveProfile
		}
		p := c.Profiles[name]
		if p == nil {
			return nil
		}
		exists = true
		p.APIKey = strings.TrimSpace(r.FormValue("api_key"))
		p.Ports = strings.TrimSpace(r.FormValue("ports"))
		p.Countries = strings.TrimSpace(r.FormValue("countries"))
		p.ASNs = strings.TrimSpace(r.FormValue("asns"))
		p.Keywords = strings.TrimSpace(r.FormValue("keywords"))
		p.ExtraFilters = strings.TrimSpace(r.FormValue("extra_filters"))
		p.RawQuery = strings.TrimSpace(r.FormValue("raw_query"))
		if n, err := strconv.Atoi(strings.TrimSpace(r.FormValue("fetch_count"))); err == nil {
			p.FetchCount = n
		}
		p.DownloadEnabled = r.FormValue("download_enabled") == "1"
		p.NodeShareEnabled = r.FormValue("node_share_enabled") == "1"
		p.ScheduleEnabled = r.FormValue("schedule_enabled") == "1"
		p.ScheduleFrequency = r.FormValue("schedule_frequency")
		p.ScheduleTime = r.FormValue("schedule_time")
		p.ScheduleWeekday = r.FormValue("schedule_weekday")
		p.ScheduleMonthday = r.FormValue("schedule_monthday")

		prevVerifySchedEnabled := p.VerifyEnabled && p.VerifyScheduleEnabled
		prevVerifyInterval := p.VerifyScheduleIntervalHours
		prevNextVerifyRunAt := p.NextVerifyRunAt

		p.VerifyEnabled = r.FormValue("verify_enabled") == "1"
		if vp, err := strconv.Atoi(strings.TrimSpace(r.FormValue("verify_port"))); err == nil && vp >= 0 && vp <= 65535 {
			p.VerifyPort = vp
		} else {
			p.VerifyPort = 0
		}
		p.VerifyL2SNI = r.FormValue("verify_l2_sni") == "1"
		p.VerifyL2Host = strings.TrimSpace(r.FormValue("verify_l2_host"))
		p.VerifyL3Host = strings.TrimSpace(r.FormValue("verify_l3_host"))
		p.VerifyL3Path = strings.TrimSpace(r.FormValue("verify_l3_path"))
		p.VerifyL3WebSocket = r.FormValue("verify_l3_websocket") == "1"
		p.VerifyL3ExpectStatus = strings.TrimSpace(r.FormValue("verify_l3_expect_status"))
		if pv := strings.TrimSpace(r.FormValue("provider")); pv != "" {
			oldProv := hubproto.NormalizeProvider(p.Provider)
			newProv := hubproto.NormalizeProvider(pv)
			p.Provider = newProv
			if oldProv != newProv {
				l2 := strings.TrimSpace(p.VerifyL2Host)
				if l2 == "" || l2 == "speed.cloudflare.com" || l2 == "awscli.amazonaws.com" || l2 == "assets.gcore.pro" {
					switch newProv {
					case hubproto.ProviderCloudFront, hubproto.ProviderCloudFrontV6:
						p.VerifyL2Host = "awscli.amazonaws.com"
					case hubproto.ProviderGcore:
						p.VerifyL2Host = "assets.gcore.pro"
					default:
						p.VerifyL2Host = "speed.cloudflare.com"
					}
				}
			}
		}
		if st := strings.TrimSpace(r.FormValue("source_type")); st != "" {
			p.SourceType = st
		}
		if strings.EqualFold(strings.TrimSpace(p.SourceType), "official_cdn") {
			p.VerifyEnabled = false
			p.VerifyScheduleEnabled = false
		}
		p.VerifyIdentityFilter = strings.TrimSpace(r.FormValue("verify_identity_filter"))
		p.VerifyColoFilter = strings.TrimSpace(r.FormValue("verify_colo_filter"))
		p.VerifyExcludeColos = strings.TrimSpace(r.FormValue("verify_exclude_colos"))
		if vc, err := strconv.Atoi(strings.TrimSpace(r.FormValue("verify_concurrency"))); err == nil {
			p.VerifyConcurrency = vc
		}
		if vt, err := strconv.Atoi(strings.TrimSpace(r.FormValue("verify_timeout_sec"))); err == nil {
			p.VerifyTimeoutSec = vt
		}
		p.VerifyScheduleEnabled = r.FormValue("verify_schedule_enabled") == "1"
		if vi, err := strconv.Atoi(strings.TrimSpace(r.FormValue("verify_schedule_interval_hours"))); err == nil {
			p.VerifyScheduleIntervalHours = vi
		}

		p = normalizeProfile(name, p)
		if p.ScheduleEnabled {
			p.NextRunAt = nextScheduleAfter(p, time.Now()).Format(time.RFC3339)
		} else {
			p.NextRunAt = ""
		}
		if p.VerifyEnabled && p.VerifyScheduleEnabled {
			preserve := false
			if prevVerifySchedEnabled && prevVerifyInterval == p.VerifyScheduleIntervalHours && prevNextVerifyRunAt != "" {
				if t, err := time.Parse(time.RFC3339, prevNextVerifyRunAt); err == nil && t.After(time.Now()) {
					preserve = true
				}
			}
			if preserve {
				p.NextVerifyRunAt = prevNextVerifyRunAt
			} else {
				p.NextVerifyRunAt = time.Now().Add(time.Duration(p.VerifyScheduleIntervalHours) * time.Hour).Format(time.RFC3339)
			}
		} else {
			p.NextVerifyRunAt = ""
		}
		c.Profiles[name] = p
		return nil
	})
	if err != nil {
		s.flashRedirect(w, r, "保存失败："+err.Error(), "/?tab=profiles")
		return
	}
	if !exists {
		s.flashRedirect(w, r, "配置不存在。", "/?tab=profiles")
		return
	}
	s.hub.BroadcastProfilesCatalog()
	s.flashRedirect(w, r, "配置已保存："+name, "/?tab=profiles")
}

func (s *Server) handleNewProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	raw := strings.TrimSpace(r.FormValue("profile_name"))
	if raw == "" {
		s.flashRedirect(w, r, "配置名不可为空。", "/?tab=profiles")
		return
	}
	name := ProfileSlug(raw)
	var dup bool
	_, err := s.cfgStore.update(func(c *Config) error {
		if c.Profiles[name] != nil {
			dup = true
			return nil
		}
		c.Profiles[name] = defaultProfile(name)
		return nil
	})
	if err != nil {
		s.flashRedirect(w, r, "新增失败："+err.Error(), "/?tab=profiles")
		return
	}
	if dup {
		s.flashRedirect(w, r, "配置名已存在。", "/?tab=profiles")
		return
	}
	s.flashRedirect(w, r, "已新增配置："+name, "/?tab=profiles")
}

func (s *Server) handleDeleteProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("profile_name")
	var msg string
	var deleted, slugInUse bool
	_, err := s.cfgStore.update(func(c *Config) error {
		if c.Profiles[name] == nil {
			msg = "配置不存在。"
			return nil
		}
		if len(c.Profiles) <= 1 {
			msg = "至少需要保留一个配置。"
			return nil
		}
		delete(c.Profiles, name)
		deleted = true
		targetSlug := ProfileSlug(name)
		for k := range c.Profiles {
			if ProfileSlug(k) == targetSlug {
				slugInUse = true
				break
			}
		}
		if c.ActiveProfile == name {
			c.ActiveProfile = sortedKeys(c.Profiles)[0]
		}
		msg = "已删除配置：" + name
		return nil
	})
	if err != nil {
		s.flashRedirect(w, r, "删除失败："+err.Error(), "/?tab=profiles")
		return
	}
	if deleted && !slugInUse {
		_ = os.Remove(s.profileDownloadPath(name))
		_ = os.Remove(s.profileRawPath(name))
		_ = os.Remove(s.profileVerifyReportPath(name))
	}
	s.hub.BroadcastProfilesCatalog()
	s.flashRedirect(w, r, msg, "/?tab=profiles")
}

func (s *Server) handleSwitchProfile(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("profile_name")
	var ok bool
	_, _ = s.cfgStore.update(func(c *Config) error {
		if c.Profiles[name] != nil {
			c.ActiveProfile = name
			ok = true
		}
		return nil
	})
	if ok {
		s.flashRedirect(w, r, "已切换到配置："+name, "/?tab=profiles")
	} else {
		s.flashRedirect(w, r, "配置不存在。", "/?tab=profiles")
	}
}

func (s *Server) handleFetch(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	cfg := s.cfgStore.get()
	name := r.FormValue("profile_name")
	if name == "" {
		name = cfg.ActiveProfile
	}
	if cfg.Profiles[name] == nil {
		s.flashRedirect(w, r, "配置不存在。", "/?tab=profiles")
		return
	}
	go s.runFetch(name, false)
	s.flashRedirect(w, r, fmt.Sprintf("已开始获取配置 %s 的最新数据，稍后刷新页面查看状态。", name), "/?tab=profiles")
}

func (s *Server) handleToggleDownload(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("profile_name")
	var enabled bool
	_, _ = s.cfgStore.update(func(c *Config) error {
		if name == "" {
			name = c.ActiveProfile
		}
		p := c.Profiles[name]
		if p != nil {
			p.DownloadEnabled = !p.DownloadEnabled
			enabled = p.DownloadEnabled
		}
		return nil
	})
	s.setStatus(func(st *Status) { st.DownloadEnabled = enabled })
	s.flashRedirect(w, r, "下载链接状态已切换。", "/?tab=profiles")
}

func (s *Server) handleToggleNodeShare(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("profile_name")
	var enabled bool
	_, _ = s.cfgStore.update(func(c *Config) error {
		p := c.Profiles[name]
		if p != nil {
			p.NodeShareEnabled = !p.NodeShareEnabled
			enabled = p.NodeShareEnabled
		}
		return nil
	})
	s.hub.BroadcastProfilesCatalog()
	if enabled {
		s.hub.PushProfileIPsToSubscribers(name)
		s.flashRedirect(w, r, fmt.Sprintf("已开启节点共享：%s", name), "/?tab=profiles")
	} else {
		s.flashRedirect(w, r, fmt.Sprintf("已关闭节点共享：%s", name), "/?tab=profiles")
	}
}

func (s *Server) handleBackupCreate(w http.ResponseWriter, r *http.Request) {
	path, err := s.createBackup()
	if err != nil {
		s.flashRedirect(w, r, "创建备份失败："+err.Error(), "/?tab=backup")
		return
	}
	s.flashRedirect(w, r, "已创建备份："+filepath.Base(path), "/?tab=backup")
}

func (s *Server) handleBackupDownload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(r.URL.Path)
	path := filepath.Join(s.backupsDir(), name)
	data, err := os.ReadFile(path)
	if err != nil {
		http.Error(w, "Backup not found", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	_, _ = w.Write(data)
}

func (s *Server) handleBackupRestore(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	name := r.FormValue("backup_name")
	pre, err := s.safeRestoreBackup(name)
	if err != nil {
		s.flashRedirect(w, r, "恢复失败："+err.Error(), "/?tab=backup")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("已恢复备份：%s。恢复前数据已另存为：%s", name, pre), "/?tab=backup")
}

func (s *Server) handleBackupImportRestore(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		s.flashRedirect(w, r, "上传解析失败："+err.Error(), "/?tab=backup")
		return
	}
	file, hdr, err := r.FormFile("backup_file")
	if err != nil {
		s.flashRedirect(w, r, "未选择备份文件。", "/?tab=backup")
		return
	}
	defer file.Close()
	if !strings.HasSuffix(hdr.Filename, ".tar.gz") {
		s.flashRedirect(w, r, "备份文件必须为 .tar.gz 格式。", "/?tab=backup")
		return
	}
	_ = os.MkdirAll(s.backupsDir(), 0o700)
	safeName := fmt.Sprintf("imported-shodan-ip-panel-backup-%s.tar.gz", time.Now().Format("20060102-150405"))
	dst := filepath.Join(s.backupsDir(), safeName)
	data, err := io.ReadAll(io.LimitReader(file, 128<<20))
	if err != nil || len(data) == 0 {
		s.flashRedirect(w, r, "读取备份文件失败或文件为空。", "/?tab=backup")
		return
	}
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		s.flashRedirect(w, r, "保存备份文件失败："+err.Error(), "/?tab=backup")
		return
	}
	pre, err := s.safeRestoreBackup(safeName)
	if err != nil {
		s.flashRedirect(w, r, "导入恢复失败："+err.Error(), "/?tab=backup")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("已导入并恢复备份：%s。恢复前数据已另存为：%s", safeName, pre), "/?tab=backup")
}

func (s *Server) handlePanelSettings(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	oldCfg := s.cfgStore.get()
	newPort, err := parsePortString(r.FormValue("panel_port"), oldCfg.PanelPort)
	if err != nil {
		s.flashRedirect(w, r, err.Error(), "/?tab=settings")
		return
	}
	username := strings.TrimSpace(r.FormValue("panel_username"))
	if username == "" {
		s.flashRedirect(w, r, "用户名不可为空。", "/?tab=settings")
		return
	}
	newPass := r.FormValue("panel_password")
	_, err = s.cfgStore.update(func(c *Config) error {
		c.PanelUsername = username
		c.PanelPort = newPort
		if newPass != "" {
			salt, hash, err := HashPassword(newPass, "")
			if err != nil {
				return err
			}
			c.PanelPasswordSalt = salt
			c.PanelPasswordHash = hash
		}
		return nil
	})
	if err != nil {
		s.flashRedirect(w, r, "保存失败："+err.Error(), "/?tab=settings")
		return
	}
	if newPass != "" {
		curSID := ""
		if c, cerr := r.Cookie(sessionCookieName); cerr == nil {
			curSID = c.Value
		}
		revoked := s.sessions.deleteExcept(curSID)
		if s.adminWS != nil && len(revoked) > 0 {
			revSet := make(map[string]bool, len(revoked))
			for _, id := range revoked {
				revSet[id] = true
			}
			var toClose []*adminWSClient
			s.adminWS.mu.Lock()
			for c := range s.adminWS.clients {
				if revSet[c.sid] {
					toClose = append(toClose, c)
				}
			}
			s.adminWS.mu.Unlock()
			for _, c := range toClose {
				c.close()
			}
		}
	}
	msg := "面板设置已保存。"
	if newPort != oldCfg.PanelPort {
		if err := s.updateServicePort(newPort); err == nil {
			msg = fmt.Sprintf("面板设置已保存，服务即将重启到端口 %d。", newPort)
			s.restartServiceSoon()
		} else {
			msg = fmt.Sprintf("端口已写入配置（%d），请手动重启服务生效。", newPort)
		}
	}
	s.flashRedirect(w, r, msg, "/?tab=settings")
}

// Hub Node Management Handlers
func (s *Server) handleHubNodeToggle(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	field := strings.TrimSpace(r.FormValue("field"))
	updated, err := s.hub.store.updateNode(nodeID, func(n *NodeRecord) {
		switch field {
		case "enabled":
			n.Enabled = !n.Enabled
		case "allow_upload":
			n.AllowUpload = !n.AllowUpload
		case "allow_download":
			n.AllowDownload = !n.AllowDownload
		case "allow_ip_sources":
			n.AllowIPSources = !n.AllowIPSources
		case "allow_region_config":
			next := !n.RegionConfigAllowed()
			n.AllowRegionConfig = &next
		}
	})
	if err != nil {
		s.flashRedirect(w, r, "操作失败："+err.Error(), "/?tab=nodes")
		return
	}
	switch field {
	case "enabled":
		if !updated.Enabled {
			s.hub.kickNode(nodeID, "node_disabled")
		}
	case "allow_download":
		if updated.AllowDownload {
			s.hub.pushRegionListsToNode(nodeID)
		}
	case "allow_ip_sources":
		s.hub.pushCatalogToNode(nodeID)
	case "allow_region_config":
		if updated.RegionConfigAllowed() {
			s.hub.pushRegionConfigToNode(nodeID)
		}
	}
	s.notifyAdminState()
	s.flashRedirect(w, r, fmt.Sprintf("已更新节点 %s 的权限设置。", updated.DeviceName), "/?tab=nodes")
}

func (s *Server) handleHubNodeKick(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	s.hub.kickNode(nodeID, "kicked_by_admin")
	s.notifyAdminState()
	s.flashRedirect(w, r, "已断开该节点连接（节点可使用凭证自动重连）。", "/?tab=nodes")
}

func (s *Server) handleHubNodeDelete(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	s.hub.kickNode(nodeID, "node_removed")
	if err := s.hub.store.deleteNode(nodeID); err != nil {
		s.flashRedirect(w, r, "移除失败："+err.Error(), "/?tab=nodes")
		return
	}
	s.notifyAdminState()
	s.flashRedirect(w, r, "已移除节点并吊销其凭证。", "/?tab=nodes")
}

func (s *Server) handleHubNodeNote(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	nodeID := strings.TrimSpace(r.FormValue("node_id"))
	note := strings.TrimSpace(r.FormValue("note"))
	if _, err := s.hub.store.updateNode(nodeID, func(n *NodeRecord) { n.Note = note }); err != nil {
		s.flashRedirect(w, r, "备注保存失败："+err.Error(), "/?tab=nodes")
		return
	}
	s.flashRedirect(w, r, "节点备注已保存。", "/?tab=nodes")
}

// Hub Pairing Auth Handlers
func (s *Server) handleHubAuthFixed(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	enabled := r.FormValue("fixed_enabled") == "1"
	passcode := strings.TrimSpace(r.FormValue("fixed_passcode"))
	if r.FormValue("action") == "generate" {
		passcode = GenerateFixedPasscode()
		enabled = true
	}
	if enabled && passcode == "" {
		s.flashRedirect(w, r, "启用固定口令时口令不能为空。", "/?tab=auth")
		return
	}
	if err := s.hub.store.saveFixedPasscode(enabled, passcode); err != nil {
		s.flashRedirect(w, r, "保存固定口令失败："+err.Error(), "/?tab=auth")
		return
	}
	s.flashRedirect(w, r, "固定口令设置已保存。", "/?tab=auth")
}

func (s *Server) handleHubTOTPGenerate(w http.ResponseWriter, r *http.Request) {
	if _, err := s.hub.store.startTOTPPending(); err != nil {
		s.flashRedirect(w, r, "生成 TOTP 密钥失败："+err.Error(), "/?tab=auth")
		return
	}
	s.flashRedirect(w, r, "已生成新的 Google Authenticator 二维码，请扫码并输入 6 位动态码完成绑定。", "/?tab=auth")
}

func (s *Server) handleHubTOTPConfirm(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	code := strings.TrimSpace(r.FormValue("totp_code"))
	if err := s.hub.store.confirmTOTP(code); err != nil {
		s.flashRedirect(w, r, "绑定失败："+err.Error(), "/?tab=auth")
		return
	}
	s.flashRedirect(w, r, "Google Authenticator 轮动口令已绑定并启用！", "/?tab=auth")
}

func (s *Server) handleHubTOTPToggle(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	cur := s.hub.store.getAuth()
	if err := s.hub.store.setTOTPEnabled(!cur.TOTPEnabled); err != nil {
		s.flashRedirect(w, r, err.Error(), "/?tab=auth")
		return
	}
	s.flashRedirect(w, r, "轮动口令开关已切换。", "/?tab=auth")
}

func (s *Server) handleHubTOTPReset(w http.ResponseWriter, r *http.Request) {
	_ = s.hub.store.resetTOTP()
	s.flashRedirect(w, r, "已解绑并清空轮动口令。", "/?tab=auth")
}

func (s *Server) handleHubOTPCreate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	ttl, _ := strconv.Atoi(r.FormValue("ttl_minutes"))
	if ttl <= 0 {
		ttl = 10
	}
	otc, err := s.hub.store.createOneTimeCode(ttl)
	if err != nil {
		s.flashRedirect(w, r, "生成一次性口令失败："+err.Error(), "/?tab=auth")
		return
	}
	s.flashRedirect(w, r, fmt.Sprintf("已生成一次性口令：%s（有效期 %d 分钟，用后即焚）", otc.Code, ttl), "/?tab=auth")
}

func (s *Server) handleHubOTPRevoke(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	_ = s.hub.store.revokeOneTimeCode(r.FormValue("otp_id"))
	s.flashRedirect(w, r, "已作废该一次性口令。", "/?tab=auth")
}

// Hub Region Lists Handlers
func (s *Server) handleHubListsSettings(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	cur := s.hub.store.getAuth()
	policy := r.FormValue("conflict_policy")
	if policy == "" {
		policy = cur.ConflictPolicy
	}
	quorum := cur.BlacklistQuorum
	if qRaw := strings.TrimSpace(r.FormValue("blacklist_quorum")); qRaw != "" {
		if q, err := strconv.Atoi(qRaw); err == nil {
			quorum = q
		}
	}
	cooldown := cur.RecoverCooldownMinutes
	if cRaw := strings.TrimSpace(r.FormValue("recover_cooldown_minutes")); cRaw != "" {
		if c, err := strconv.Atoi(cRaw); err == nil {
			cooldown = c
		}
	}
	updated, err := s.hub.store.setListSettings(policy, quorum, cooldown)
	if err != nil {
		s.flashRedirect(w, r, "保存策略失败："+err.Error(), "/?tab=lists")
		return
	}
	s.hub.BroadcastAllRegionLists()
	s.notifyAdminState()
	s.flashRedirect(w, r, fmt.Sprintf("三表协同策略已更新：%s · 拉黑门槛 %d 台 · 恢复冷却 %d 分钟，已广播给所有在线节点。", conflictPolicyLabel(updated.ConflictPolicy), updated.BlacklistQuorum, updated.RecoverCooldownMinutes), "/?tab=lists")
}

func (s *Server) handleHubListsLock(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	locked, err := s.hub.store.manualToggleLock(regionKey, ip)
	if err != nil {
		s.flashRedirect(w, r, "切换锁定失败："+err.Error(), listsRedirect(regionKey))
		return
	}
	s.notifyAdminState()
	if locked {
		s.flashRedirect(w, r, fmt.Sprintf("已锁定 %s（节点自动/手动操作均不可覆盖）。", ip), listsRedirect(regionKey))
	} else {
		s.flashRedirect(w, r, fmt.Sprintf("已解锁 %s（恢复随测速生命周期自动演进）。", ip), listsRedirect(regionKey))
	}
}

func (s *Server) handleHubListsAdd(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	listType := strings.TrimSpace(r.FormValue("list_type"))
	raw := r.FormValue("ips")
	ips := splitValues(raw)
	n, err := s.hub.store.manualAddIPs(regionKey, listType, ips)
	if err != nil {
		s.flashRedirect(w, r, "添加失败："+err.Error(), listsRedirect(regionKey))
		return
	}
	s.hub.BroadcastRegionLists(regionKey)
	s.notifyAdminState()
	s.flashRedirect(w, r, fmt.Sprintf("已向地区 %s 添加 %d 条记录并推送至同地区节点。", regionKey, n), listsRedirect(regionKey))
}

func (s *Server) handleHubListsDelete(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	if err := s.hub.store.manualDeleteIP(regionKey, ip); err != nil {
		s.flashRedirect(w, r, "删除失败："+err.Error(), listsRedirect(regionKey))
		return
	}
	s.hub.BroadcastRegionLists(regionKey)
	s.notifyAdminState()
	s.flashRedirect(w, r, fmt.Sprintf("已从 %s 删除 %s 并通知同地区节点（已强制同步清理，未来新测速仍可重新收集）。", regionKey, ip), listsRedirect(regionKey))
}

func (s *Server) handleHubListsMove(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	toType := strings.TrimSpace(r.FormValue("to_type"))
	if _, err := s.hub.store.manualAddIPs(regionKey, toType, []string{ip}); err != nil {
		s.flashRedirect(w, r, "移动失败："+err.Error(), listsRedirect(regionKey))
		return
	}
	s.hub.BroadcastRegionLists(regionKey)
	s.notifyAdminState()
	s.flashRedirect(w, r, fmt.Sprintf("已将 %s 移动到%s。", ip, listTypeLabel(toType)), listsRedirect(regionKey))
}

func (s *Server) handleHubListsClear(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	regionKey := strings.TrimSpace(r.FormValue("region_key"))
	listType := strings.TrimSpace(r.FormValue("list_type"))
	includeLocked := r.FormValue("include_locked") == "1"
	if !s.hub.store.hasRegionKey(regionKey) {
		s.flashRedirect(w, r, "当前分组暂无数据，无需清空。", listsRedirect(regionKey))
		return
	}
	if _, err := s.hub.store.manualClearGroup(regionKey, listType, includeLocked); err != nil {
		s.flashRedirect(w, r, "清空失败："+err.Error(), listsRedirect(regionKey))
		return
	}
	s.hub.BroadcastRegionLists(regionKey)
	s.notifyAdminState()
	s.flashRedirect(w, r, "已清空该地区对应名单并通知在线节点。", listsRedirect(regionKey))
}

func (s *Server) handleHubListsExport(w http.ResponseWriter, r *http.Request) {
	regionKey := strings.TrimSpace(r.URL.Query().Get("region_key"))
	listType := strings.TrimSpace(r.URL.Query().Get("list_type"))
	data := s.hub.store.exportRegionLists(regionKey)
	var lines []string
	switch listType {
	case listTypeForceTest:
		lines = data.ForceTest
	case listTypeExempt:
		lines = data.Exempt
	default:
		listType = listTypeBlacklist
		lines = data.Blacklist
	}
	fname := fmt.Sprintf("%s_%s.txt", ProfileSlug(regionKey), listType)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = io.WriteString(w, strings.Join(lines, "\n"))
	if len(lines) > 0 {
		_, _ = io.WriteString(w, "\n")
	}
}
