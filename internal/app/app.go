package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/cloudflare"
	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/nodeota"
	"github.com/Jk-z-Box/cfnat-hub/internal/proxy"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
)

var errScanInProgress = errors.New("scan already in progress")

const syntheticLatencyThresholdMS int64 = 1 << 60

type ScanState struct {
	InProgress  bool       `json:"in_progress"`
	Completed   bool       `json:"completed"`
	Reason      string     `json:"reason,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
}

type TargetState struct {
	IP          netip.Addr `json:"ip"`
	LatencyMS   int64      `json:"latency_ms"`
	HandshakeMS int64      `json:"handshake_ms,omitempty"`
	JitterMS    int64      `json:"jitter_ms,omitempty"`
	ScoreMS     int64      `json:"score_ms,omitempty"`
	SpeedMBps   float64    `json:"speed_mbps,omitempty"`
	Colo        string     `json:"colo,omitempty"`
	Status      string     `json:"status"`
	CheckedAt   time.Time  `json:"checked_at"`
	LastError   string     `json:"last_error,omitempty"`
}

type DNSState struct {
	Enabled      bool       `json:"enabled"`
	RecordName   string     `json:"record_name,omitempty"`
	Synced       bool       `json:"synced"`
	SyncedIPs    []string   `json:"synced_ips,omitempty"`
	LastSyncedAt *time.Time `json:"last_synced_at,omitempty"`
	LastError    string     `json:"last_error,omitempty"`
}

type UpdateState struct {
	CheckEnabled      bool       `json:"check_enabled"`
	AutoUpdateEnabled bool       `json:"auto_update_enabled"`
	CurrentVersion    string     `json:"current_version,omitempty"`
	LatestVersion     string     `json:"latest_version,omitempty"`
	UpdateAvailable   bool       `json:"update_available"`
	ReleaseURL        string     `json:"release_url,omitempty"`
	PackageURL        string     `json:"package_url,omitempty"`
	LastCheckedAt     *time.Time `json:"last_checked_at,omitempty"`
	LastError         string     `json:"last_error,omitempty"`
}

type DailyScanState struct {
	Date  string `json:"date"`
	Count int    `json:"count"`
}

type PostPoolSpeedState struct {
	Enabled    bool       `json:"enabled"`
	InProgress bool       `json:"in_progress"`
	Completed  bool       `json:"completed"`
	CurrentIP  string     `json:"current_ip,omitempty"`
	Checked    int        `json:"checked"`
	Total      int        `json:"total"`
	Skipped    int        `json:"skipped"`
	Removed    int        `json:"removed"`
	MinMBps    float64    `json:"min_mbps,omitempty"`
	LastSpeed  float64    `json:"last_speed_mbps,omitempty"`
	StartedAt  *time.Time `json:"started_at,omitempty"`
	UpdatedAt  *time.Time `json:"updated_at,omitempty"`
	LastError  string     `json:"last_error,omitempty"`
}

type PinnedPoolState struct {
	Enabled      bool     `json:"enabled"`
	Total        int      `json:"total"`
	Active       int      `json:"active"`
	Standby      int      `json:"standby"`
	Cooling      int      `json:"cooling"`
	Evicted      int      `json:"evicted"`
	LastEvicted  []string `json:"last_evicted,omitempty"`
	Window       string   `json:"window,omitempty"`
	MaxRatio     float64  `json:"max_ratio,omitempty"`
	MinSamples   int      `json:"min_samples,omitempty"`
	ActiveLimit  int      `json:"active_limit,omitempty"`
	DynamicLimit int      `json:"dynamic_limit"`
}

type PinnedHealthState struct {
	WindowStartedAt     time.Time `json:"window_started_at"`
	Observations        int       `json:"observations"`
	CoolingObservations int       `json:"cooling_observations"`
}

type RuntimeState struct {
	UpdatedAt     time.Time                    `json:"updated_at"`
	Status        string                       `json:"status"`
	Listen        string                       `json:"listen"`
	MaxLatency    string                       `json:"max_latency"`
	PrimaryIP     string                       `json:"primary_ip,omitempty"`
	DailyScan     DailyScanState               `json:"daily_scan"`
	Scan          ScanState                    `json:"scan"`
	PostPoolSpeed PostPoolSpeedState           `json:"post_pool_speed"`
	PinnedPool    PinnedPoolState              `json:"pinned_pool"`
	PinnedHealth  map[string]PinnedHealthState `json:"pinned_health,omitempty"`
	Targets       []TargetState                `json:"targets,omitempty"`
	Recovery      []TargetState                `json:"recovery,omitempty"`
	DNS           DNSState                     `json:"dns"`
	Update        UpdateState                  `json:"update"`
	ProxyStats    *proxy.StatsSnapshot         `json:"proxy_stats,omitempty"`
}

type lowSpeedStrike struct {
	Count   int
	FirstAt time.Time
	LastAt  time.Time
}

type App struct {
	parent                 *App
	isSecondary            bool
	channelID              string
	channelsMu             sync.Mutex
	configFileMu           sync.Mutex
	channels               map[string]*App
	chanCancel             context.CancelFunc
	chanRunning            bool
	speedSem               chan struct{}
	cfg                    config.Config
	sysLogger              *slog.Logger
	logHub                 *ChannelLogHub
	logger                 *slog.Logger
	scanner                *scanner.Scanner
	proxy                  *proxy.Server
	dns                    *cloudflare.Client
	hubClient              *hubclient.Client
	liveWatch              *nodeLiveWatch
	otaMgr                 *nodeota.Manager
	processCtx             context.Context
	runCtx                 context.Context
	version                string
	configPath             string
	mu                     sync.Mutex
	scanMu                 sync.Mutex
	eventMu                sync.Mutex
	eventCond              *sync.Cond
	eventSeq               uint64
	pool                   []scanner.Result
	recovery               []scanner.Result
	recoveryAt             map[netip.Addr]time.Time
	recoveryOK             map[netip.Addr]int
	failures               map[netip.Addr]int
	ewmaLatency            map[netip.Addr]float64
	ewmaHandshake          map[netip.Addr]float64
	ewmaJitter             map[netip.Addr]float64
	jitterPenalty          map[netip.Addr]float64
	dialPenalty            map[netip.Addr]float64
	lastHedgePenaltyAt     map[netip.Addr]time.Time
	consecutiveBreakers    int
	lowSpeedStrikes        map[netip.Addr]lowSpeedStrike
	pinnedEligible         map[netip.Addr]scanner.Result
	pinnedStandbyFails     map[netip.Addr]int
	roundDynamicIPs        map[netip.Addr]struct{}
	scanPaused             bool
	nextBlacklistSpeedTest time.Time
	maintainWakeCh         chan struct{}
	state                  RuntimeState
}

var errScanPaused = errors.New("scan paused")

func New(cfg config.Config, logger *slog.Logger, s *scanner.Scanner, version, configPath string) *App {
	state := RuntimeState{
		Status: "starting", Listen: cfg.Listen, MaxLatency: cfg.MaxLatency.Value().String(),
		DNS: DNSState{Enabled: cfg.DNS.Enabled, RecordName: cfg.DNS.RecordName},
		Update: UpdateState{
			CheckEnabled: cfg.Update.CheckEnabled, AutoUpdateEnabled: cfg.Update.AutoUpdateEnabled,
			CurrentVersion: version,
		},
	}
	if previous, err := ReadState(cfg.StateFile); err == nil {
		today := time.Now().Format("2006-01-02")
		if previous.DailyScan.Date == today {
			state.DailyScan = previous.DailyScan
		}
		state.Update = previous.Update
		state.Update.CheckEnabled = cfg.Update.CheckEnabled
		state.Update.AutoUpdateEnabled = cfg.Update.AutoUpdateEnabled
		state.Update.CurrentVersion = version
		state.PinnedHealth = previous.PinnedHealth
	}
	if state.PinnedHealth == nil {
		state.PinnedHealth = map[string]PinnedHealthState{}
	}
	var cfLogger *slog.Logger
	if logger != nil {
		cfLogger = logger.With("channel", hubproto.ProviderCloudflare)
	}
	app := &App{
		channelID:      hubproto.ProviderCloudflare,
		speedSem:       make(chan struct{}, 1),
		channels:       make(map[string]*App),
		cfg:            cfg, sysLogger: logger, logger: cfLogger, scanner: s,
		proxy:          proxy.New(cfg.Listen, cfg.TargetPort, cfg.DialTimeout.Value(), cfLogger),
		dns:            cloudflare.New(cfg.DNS),
		liveWatch:      newNodeLiveWatch(),
		otaMgr:         nodeota.NewManager(filepath.Dir(cfg.StateFile), configPath, version),
		version:        version,
		configPath:     configPath,
		recoveryAt:      make(map[netip.Addr]time.Time),
		recoveryOK:      make(map[netip.Addr]int),
		failures:        make(map[netip.Addr]int),
		ewmaLatency:        make(map[netip.Addr]float64),
		ewmaHandshake:      make(map[netip.Addr]float64),
		ewmaJitter:         make(map[netip.Addr]float64),
		jitterPenalty:      make(map[netip.Addr]float64),
		dialPenalty:        make(map[netip.Addr]float64),
		lastHedgePenaltyAt: make(map[netip.Addr]time.Time),
		lowSpeedStrikes:    make(map[netip.Addr]lowSpeedStrike),
		pinnedEligible:     make(map[netip.Addr]scanner.Result),
		pinnedStandbyFails: make(map[netip.Addr]int),
		roundDynamicIPs:    make(map[netip.Addr]struct{}),
		maintainWakeCh:     make(chan struct{}, 1),
		state:              state,
	}
	app.proxy.UpdateOptions(proxyOptionsFromConfig(cfg))
	app.proxy.SetDialObserver(app.onProxyDialEvent)
	app.eventCond = sync.NewCond(&app.eventMu)
	app.hubClient = hubclient.New(logger, version, hubclient.Callbacks{
		GetConfig: func() config.Config {
			app.mu.Lock()
			defer app.mu.Unlock()
			return app.cfg
		},
		SaveToken: func(token string) error {
			return app.saveHubToken(token)
		},
		GetLocalLists: func(ch string) ([]string, []string, []string) {
			target := app.channel(ch)
			target.mu.Lock()
			defer target.mu.Unlock()
			return append([]string(nil), target.cfg.IPBlacklist...),
				append([]string(nil), target.cfg.PostPoolSpeedTest.ForceTestList...),
				append([]string(nil), target.cfg.PostPoolSpeedTest.ExemptList...)
		},
		ApplySyncLists: func(syncPayload hubproto.RegionListsSyncPayload) error {
			return app.applyHubSyncLists(context.Background(), syncPayload)
		},
		ApplyRegionConfig: func(syncPayload hubproto.RegionConfigSyncPayload) error {
			return app.applyHubRegionConfig(syncPayload)
		},
		HandleNodeRPC: func(ctx context.Context, req hubproto.NodeRPCRequestPayload) hubproto.NodeRPCResponsePayload {
			return app.handleHubNodeRPC(ctx, req)
		},
		OnWatchControl: func(ctrl hubproto.NodeWatchControlPayload) {
			app.handleHubWatchControl(ctrl)
		},
		OnProfilesCatalog: func() {
			app.broadcastState()
		},
		OnIPSources: func(updatedProfiles []string) {
			app.logger.Info("已从管理端更新共享 IP 源缓存", "profiles", updatedProfiles)
			app.broadcastState()
			if len(updatedProfiles) > 0 {
				for _, chApp := range app.allChannelApps() {
					chApp.mu.Lock()
					needScan := chApp.chanRunning && (len(chApp.pool) == 0 || !chApp.state.Scan.Completed) && !chApp.scanPaused
					rctx := chApp.runCtx
					chApp.mu.Unlock()
					if needScan && rctx != nil {
						target := chApp
						go func() {
							if err := target.rescan(rctx, "hub_ip_sources"); err != nil && !errors.Is(err, errScanInProgress) && !errors.Is(err, errScanPaused) {
								target.logger.Warn("收到管理端 IP 源后自动扫描失败", "error", err)
							}
						}()
					}
				}
			}
		},
		OnNodeUpdate: func(ctx context.Context, req hubproto.NodeUpdatePayload) {
			app.mu.Lock()
			hubCfg := app.cfg.NodeHub
			app.mu.Unlock()
			app.logger.Info("收到管理端远程更新指令", "task_id", req.TaskID, "version", req.Version, "source", req.Source)
			app.otaMgr.Execute(ctx, hubCfg, req, func(st hubproto.NodeUpdateStatusPayload) {
				if app.hubClient != nil {
					app.hubClient.ReportUpdateStatus(st)
				}
				app.broadcastState()
			})
		},
	})
	app.initSecondaryChannels()
	return app
}

func (a *App) handleStartupOTAResult(res *nodeota.UpdateResult) {
	if res == nil {
		return
	}
	now := time.Now().UTC()
	if res.Status == "failed" {
		a.logger.Error("上次远程 OTA 更新失败（已回滚）", "task_id", res.TaskID, "error", res.Error)
		if a.hubClient != nil {
			a.hubClient.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
				TaskID:        res.TaskID,
				TargetVersion: res.Version,
				Stage:         "failed",
				Message:       "更新失败已回滚: " + res.Error,
				UpdatedAt:     now,
			})
		}
		a.broadcastState()
		return
	}
	a.logger.Info("远程 OTA 更新完成", "task_id", res.TaskID, "version", res.Version)
	if a.hubClient != nil {
		a.hubClient.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
			TaskID:        res.TaskID,
			TargetVersion: res.Version,
			Stage:         "success",
			Message:       "已成功升级至 " + a.version,
			UpdatedAt:     now,
		})
	}
	a.broadcastState()
	time.AfterFunc(3*time.Minute+time.Second, a.broadcastState)
}

func (a *App) Run(ctx context.Context) error {
	a.mu.Lock()
	a.processCtx = ctx
	a.runCtx = ctx
	a.mu.Unlock()
	a.ensureNodeIdentity()
	stateDir := filepath.Dir(a.cfg.StateFile)
	if res := nodeota.ConsumeFreshStartupResult(stateDir, a.version, 5*time.Minute); res != nil {
		a.handleStartupOTAResult(res)
	} else {
		// Older apply-update.sh scripts sleep 3s after starting the service before writing update-result.json.
		// Poll briefly so post-restart success/rollback results are never missed or left stale on disk.
		go func() {
			ticker := time.NewTicker(1 * time.Second)
			defer ticker.Stop()
			deadline := time.Now().Add(15 * time.Second)
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if res := nodeota.ConsumeFreshStartupResult(stateDir, a.version, 5*time.Minute); res != nil {
						a.handleStartupOTAResult(res)
						return
					}
					if time.Now().After(deadline) {
						return
					}
				}
			}
		}()
	}
	if a.hubClient != nil {
		a.hubClient.Start(ctx)
		defer a.hubClient.Stop()
	}
	errCh := make(chan error, 4)
	if a.cfg.Web.Enabled {
		webReady := make(chan error, 1)
		go func() { errCh <- a.serveWeb(ctx, webReady) }()
		if err := <-webReady; err != nil {
			a.setStatus("error")
			return err
		}
	}
	a.initSecondaryChannels()
	if a.cfg.Update.CheckEnabled {
		go func() {
			ticker := time.NewTicker(a.cfg.Update.CheckInterval.Value())
			defer ticker.Stop()
			a.checkUpdate(ctx)
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					a.checkUpdate(ctx)
				}
			}
		}()
	}

	stagger := time.Duration(0)
	for _, chApp := range a.allChannelApps() {
		ch := chApp.channelIDName()
		if !a.cfg.ChannelEnabled(ch) {
			chApp.mu.Lock()
			chApp.state.Status = "disabled"
			chApp.mu.Unlock()
			chApp.saveState()
			continue
		}
		if err := chApp.startChannelRuntime(ctx, stagger); err != nil {
			chApp.logger.Error("通道启动失败", "error", err)
			if ch == hubproto.ProviderCloudflare {
				return err
			}
			continue
		}
		stagger += 3 * time.Second
	}
	select {
	case <-ctx.Done():
		for _, chApp := range a.allChannelApps() {
			chApp.stopChannelRuntime("stopped")
		}
		return nil
	case err := <-errCh:
		for _, chApp := range a.allChannelApps() {
			chApp.stopChannelRuntime("error")
		}
		return err
	}
}

func (a *App) signalMaintainConfigChanged() {
	if a == nil || a.maintainWakeCh == nil {
		return
	}
	select {
	case a.maintainWakeCh <- struct{}{}:
	default:
	}
}

func stopAndDrainTimer(t *time.Timer) {
	if t == nil {
		return
	}
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
}

func (a *App) maintain(ctx context.Context) {
	a.mu.Lock()
	scanIntervalEnabled := a.cfg.ScanIntervalEnabled
	scanInterval := a.cfg.ScanInterval.Value()
	monitorInterval := a.cfg.LatencyMonitorInterval.Value()
	healthInterval := a.cfg.HealthInterval.Value()
	standbyInit := a.cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value()
	a.mu.Unlock()
	if scanInterval <= 0 {
		scanInterval = 6 * time.Hour
	}
	if healthInterval <= 0 {
		healthInterval = 60 * time.Second
	}
	if monitorInterval < time.Second {
		monitorInterval = time.Second
	}
	if standbyInit <= 0 {
		standbyInit = time.Minute
	}

	scanTimer := time.NewTimer(scanInterval)
	var scanC <-chan time.Time
	if scanIntervalEnabled {
		scanC = scanTimer.C
	} else {
		stopAndDrainTimer(scanTimer)
	}
	monitorTimer := time.NewTimer(monitorInterval)
	healthTimer := time.NewTimer(healthInterval)
	blacklistSpeedTicker := time.NewTicker(time.Minute)
	standbyTimer := time.NewTimer(standbyInit)
	defer stopAndDrainTimer(scanTimer)
	defer stopAndDrainTimer(monitorTimer)
	defer stopAndDrainTimer(healthTimer)
	defer blacklistSpeedTicker.Stop()
	defer stopAndDrainTimer(standbyTimer)
	for {
		select {
		case <-ctx.Done():
			return
		case <-a.maintainWakeCh:
			a.mu.Lock()
			sEn := a.cfg.ScanIntervalEnabled
			sIv := a.cfg.ScanInterval.Value()
			hIv := a.cfg.HealthInterval.Value()
			mIv := a.cfg.LatencyMonitorInterval.Value()
			stIv := a.cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value()
			a.mu.Unlock()
			if sIv <= 0 {
				sIv = 6 * time.Hour
			}
			stopAndDrainTimer(scanTimer)
			if sEn {
				scanTimer.Reset(sIv)
				scanC = scanTimer.C
			} else {
				scanC = nil
			}
			if hIv <= 0 {
				hIv = 60 * time.Second
			}
			stopAndDrainTimer(healthTimer)
			healthTimer.Reset(hIv)
			if mIv < time.Second {
				mIv = time.Second
			}
			stopAndDrainTimer(monitorTimer)
			monitorTimer.Reset(mIv)
			if stIv <= 0 {
				stIv = time.Minute
			}
			stopAndDrainTimer(standbyTimer)
			standbyTimer.Reset(stIv)
		case <-standbyTimer.C:
			a.mu.Lock()
			siv := a.cfg.PostPoolSpeedTest.ExemptStandbyRefreshInterval.Value()
			a.mu.Unlock()
			if siv > 0 {
				a.refreshStandbyPinnedPool(ctx)
				standbyTimer.Reset(siv)
			} else {
				standbyTimer.Reset(time.Minute)
			}
		case <-scanC:
			a.mu.Lock()
			sEn := a.cfg.ScanIntervalEnabled
			sIv := a.cfg.ScanInterval.Value()
			a.mu.Unlock()
			if sIv <= 0 {
				sIv = 6 * time.Hour
			}
			if sEn {
				scanTimer.Reset(sIv)
				scanC = scanTimer.C
			} else {
				scanC = nil
				continue
			}
			if a.scansPaused() {
				continue
			}
			if err := a.rescan(ctx, "scheduled"); err != nil {
				if !errors.Is(err, errScanInProgress) {
					a.logger.Error("定时扫描失败，继续使用原池", "error", err)
				}
			}
		case <-blacklistSpeedTicker.C:
			a.maybeRunBlacklistSpeedTest(ctx)
		case <-healthTimer.C:
			a.mu.Lock()
			empty := len(a.pool) == 0
			scanning := a.state.Scan.InProgress
			hIv := a.cfg.HealthInterval.Value()
			a.mu.Unlock()
			if hIv <= 0 {
				hIv = 60 * time.Second
			}
			healthTimer.Reset(hIv)
			if scanning {
				continue
			}
			if empty {
				if a.scansPaused() {
					continue
				}
				if err := a.rescan(ctx, "retry"); err != nil {
					if !errors.Is(err, errScanInProgress) {
						a.logger.Error("后台重试失败", "error", err)
					}
				}
				continue
			}
		case <-monitorTimer.C:
			resetMonitor := func() {
				a.mu.Lock()
				iv := a.cfg.LatencyMonitorInterval.Value()
				a.mu.Unlock()
				if iv < time.Second {
					iv = time.Second
				}
				monitorTimer.Reset(iv)
			}
			a.mu.Lock()
			empty := len(a.pool) == 0 && len(a.recovery) == 0
			a.mu.Unlock()
			if empty {
				resetMonitor()
				continue
			}
			status := a.checkAndPrunePool(ctx)
			recoveryStatus := a.checkRecoveryPool(ctx)
			if recoveryStatus.dnsNeedsSync {
				status.dnsNeedsSync = true
			}
			if status.dnsNeedsSync {
				a.mu.Lock()
				scanning := a.state.Scan.InProgress
				a.mu.Unlock()
				if scanning && !status.dnsImmediate {
					a.logger.Debug("扫描进行中，非保护性 DNS 同步延后至最终扫描完成")
				} else {
					a.syncDNS(ctx)
				}
			}
			if status.healthyCount < a.cfg.MinHealthyCount {
				if a.scansPaused() {
					resetMonitor()
					continue
				}
				a.mu.Lock()
				scanning := a.state.Scan.InProgress
				a.mu.Unlock()
				if scanning {
					a.logger.Debug("健康 IP 数低于阈值，但已有扫描正在进行，跳过重复重选", "healthy", status.healthyCount, "min_healthy_count", a.cfg.MinHealthyCount)
					resetMonitor()
					continue
				}
				a.logger.Warn("健康 IP 数低于阈值，触发整池重选", "healthy", status.healthyCount, "min_healthy_count", a.cfg.MinHealthyCount)
				if err := a.rescan(ctx, "health"); err != nil {
					if !errors.Is(err, errScanInProgress) {
						a.logger.Error("故障重选失败，继续使用原池", "error", err)
					}
				}
				resetMonitor()
				continue
			}
			if status.allHealthy || status.removed == 0 {
				resetMonitor()
				continue
			}
			a.logger.Warn("目标池健康检查发现异常 IP，已保留健康 IP 继续转发", "healthy", status.healthyCount, "removed", status.removed)
			resetMonitor()
		}
	}
}

func (a *App) checkUpdate(ctx context.Context) {
	checkCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	result, err := updatecheck.Check(checkCtx, updatecheck.Config{Repository: a.cfg.Update.Repository}, a.version)
	a.mu.Lock()
	a.state.Update.CheckEnabled = a.cfg.Update.CheckEnabled
	a.state.Update.AutoUpdateEnabled = a.cfg.Update.AutoUpdateEnabled
	a.state.Update.CurrentVersion = result.CurrentVersion
	if err != nil {
		now := time.Now().UTC()
		a.state.Update.LastCheckedAt = &now
		a.state.Update.LastError = err.Error()
		a.mu.Unlock()
		a.saveState()
		a.logger.Warn("检查更新失败", "error", err)
		return
	}
	a.state.Update.LatestVersion = result.LatestVersion
	a.state.Update.UpdateAvailable = result.UpdateAvailable
	a.state.Update.ReleaseURL = result.ReleaseURL
	a.state.Update.PackageURL = result.PackageURL
	a.state.Update.LastCheckedAt = result.CheckedAt
	a.state.Update.LastError = ""
	a.mu.Unlock()
	a.saveState()
	if result.UpdateAvailable {
		a.logger.Info("发现新版本", "current", result.CurrentVersion, "latest", result.LatestVersion, "auto_update", a.cfg.Update.AutoUpdateEnabled)
	}
}

func (a *App) rescan(ctx context.Context, reason string) error {
	if a.scansPaused() {
		a.logger.Info("跳过优选，扫描已暂停", "reason", reason)
		return errScanPaused
	}
	if !a.scanMu.TryLock() {
		a.logger.Debug("跳过优选，已有扫描正在进行", "reason", reason)
		return errScanInProgress
	}
	defer a.scanMu.Unlock()
	a.logger.Info("触发优选", "reason", reason, "max_latency", a.cfg.MaxLatency.Value())
	now := time.Now().UTC()
	a.mu.Lock()
	if reason == "web" {
		a.recovery = nil
		a.recoveryAt = make(map[netip.Addr]time.Time)
		a.recoveryOK = make(map[netip.Addr]int)
		a.state.Recovery = nil
	}
	a.incrementDailyScanLocked(now)
	a.state.Status = "scanning"
	a.state.Scan = ScanState{InProgress: true, Completed: false, Reason: reason, StartedAt: &now}
	a.mu.Unlock()
	a.refreshPinnedPool(ctx, reason)
	a.mu.Lock()
	scanBaseHealthy := a.currentHealthyDynamicPoolLocked()
	scanCfg := a.cfg
	for ip := range a.configuredPinnedExactSetLocked() {
		scanCfg.IPBlacklist = append(scanCfg.IPBlacklist, ip.String())
	}
	scannerRef := scanner.New(scanCfg, a.logger)
	pool := a.composeForwardPoolLocked(a.dynamicPoolLocked())
	a.pool = pool
	a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
	a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
	a.mu.Unlock()
	if len(pool) > 0 {
		a.proxy.Update(pool)
	}
	a.saveState()

	var scanResults []scanner.Result
	var scanErr error
	if scanCfg.SpeedTest.Enabled {
		releaseSpeed, lockErr := a.acquireSpeedSlot(ctx)
		if lockErr != nil {
			scanErr = lockErr
		} else {
			scanResults, scanErr = scannerRef.ScanProgress(ctx, func(partial []scanner.Result) {
				a.applyScanProgress(reason, partial)
			})
			releaseSpeed()
		}
	} else {
		scanResults, scanErr = scannerRef.ScanProgress(ctx, func(partial []scanner.Result) {
			a.applyScanProgress(reason, partial)
		})
	}
	results, err := scanResults, scanErr
	if err != nil {
		a.mu.Lock()
		a.state.Scan.InProgress = false
		a.state.Scan.LastError = err.Error()
		if len(a.pool) > 0 {
			a.state.Status = "degraded"
		} else {
			a.state.Status = "error"
		}
		a.mu.Unlock()
		a.saveState()
		return err
	}
	results = a.filterRecoveryResults(results)
	results = a.filterPinnedResults(results)
	if len(results) == 0 {
		a.mu.Lock()
		availPinned := a.activePinnedResultsLocked()
		recoveringSet := make(map[netip.Addr]struct{}, len(a.recovery))
		for _, r := range a.recovery {
			recoveringSet[r.IP] = struct{}{}
		}
		hasUsablePinned := false
		for _, r := range availPinned {
			if _, ok := recoveringSet[r.IP]; !ok {
				hasUsablePinned = true
				break
			}
		}
		if hasUsablePinned {
			a.roundDynamicIPs = make(map[netip.Addr]struct{})
			pool := a.composeForwardPoolLocked(nil)
			completed := time.Now().UTC()
			targets := make([]TargetState, 0, len(pool))
			for _, result := range pool {
				targets = append(targets, TargetState{IP: result.IP, LatencyMS: result.LatencyMS, SpeedMBps: result.SpeedMBps, Colo: result.Colo, Status: "healthy", CheckedAt: result.CheckedAt})
			}
			a.pool = pool
			a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
			a.failures = make(map[netip.Addr]int)
			a.state.Status = "running"
			a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
			a.state.Targets = targets
			a.state.Scan.InProgress = false
			a.state.Scan.Completed = true
			a.state.Scan.CompletedAt = &completed
			a.state.Scan.LastError = ""
			dnsNeedsSync := a.shouldSyncDNSAfterFinalScanLocked()
			if dnsNeedsSync {
				a.state.DNS.Synced = false
				a.state.DNS.LastError = "同步中"
			}
			a.mu.Unlock()
			a.proxy.Update(pool)
			a.logger.Info("本轮未发现新的非免测 IP，已由免测池维持转发", "targets", len(pool), "primary_ip", valueOr(a.primaryIP(pool), "暂无"))
			a.saveState()
			if dnsNeedsSync {
				a.syncDNS(ctx)
			}
			return nil
		}
		err := errors.New("扫描结果均在冷却恢复池中，等待冷却后再参与转发")
		a.state.Scan.InProgress = false
		a.state.Scan.LastError = err.Error()
		if len(a.pool) > 0 {
			a.state.Status = "degraded"
		} else {
			a.state.Status = "error"
		}
		a.mu.Unlock()
		a.saveState()
		return err
	}
	if len(results) < a.cfg.PoolSize {
		a.logger.Warn("有效 IP 少于目标池大小", "valid", len(results), "wanted", a.cfg.PoolSize)
	}
	size := min(len(results), a.cfg.PoolSize)
	dynamicPool, strategy := selectPoolAfterScan(reason, scanBaseHealthy, results, size)
	a.mu.Lock()
	a.roundDynamicIPs = make(map[netip.Addr]struct{}, len(dynamicPool))
	pool, keptDyn := a.composeForwardPoolWithDynamicLocked(dynamicPool)
	for _, r := range keptDyn {
		a.roundDynamicIPs[r.IP] = struct{}{}
	}
	a.mu.Unlock()
	completed := time.Now().UTC()
	targets := make([]TargetState, 0, len(pool))
	for _, result := range pool {
		targets = append(targets, TargetState{IP: result.IP, LatencyMS: result.LatencyMS, SpeedMBps: result.SpeedMBps, Colo: result.Colo, Status: "healthy", CheckedAt: result.CheckedAt})
	}
	a.mu.Lock()
	a.pool = pool
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	a.failures = make(map[netip.Addr]int)
	a.state.Status = "running"
	a.state.PrimaryIP = pool[0].IP.String()
	a.state.Targets = targets
	a.state.Scan.InProgress = false
	a.state.Scan.Completed = true
	a.state.Scan.CompletedAt = &completed
	a.state.Scan.LastError = ""
	a.mu.Unlock()
	a.proxy.Update(pool)
	if strategy == "keep_healthy_fill" {
		a.logger.Info("健康重选完成，保留现有健康 IP 并补齐转发池", "strategy", strategy, "targets", len(pool), "primary_ip", pool[0].IP.String())
	} else {
		a.logger.Info("重选完成，转发池已热替换", "strategy", strategy, "targets", len(pool), "primary_ip", pool[0].IP.String())
	}
	a.saveState()

	postSpeedDNSNeedsSync := a.runPostPoolSpeedTest(ctx)
	a.mu.Lock()
	dnsNeedsSync := postSpeedDNSNeedsSync || a.shouldSyncDNSAfterFinalScanLocked()
	if dnsNeedsSync {
		a.state.DNS.Synced = false
		a.state.DNS.LastError = "同步中"
	}
	a.mu.Unlock()
	if dnsNeedsSync {
		a.saveState()
	}
	if dnsNeedsSync {
		a.syncDNS(ctx)
	}
	return nil
}

func (a *App) applyScanProgress(reason string, results []scanner.Result) {
	results = a.filterRecoveryResults(results)
	results = a.filterPinnedResults(results)
	if len(results) == 0 {
		return
	}
	a.mu.Lock()
	currentHealthy := a.currentHealthyDynamicPoolLocked()
	dynamicPool := selectProgressPool(currentHealthy, results, a.cfg.PoolSize)
	pool := a.composeForwardPoolLocked(dynamicPool)
	a.mu.Unlock()
	if len(pool) == 0 {
		return
	}
	targets := make([]TargetState, 0, len(pool))
	for _, result := range pool {
		targets = append(targets, TargetState{IP: result.IP, LatencyMS: result.LatencyMS, SpeedMBps: result.SpeedMBps, Colo: result.Colo, Status: "healthy", CheckedAt: result.CheckedAt})
	}
	a.mu.Lock()
	a.pool = pool
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	for _, result := range results {
		a.failures[result.IP] = 0
	}
	a.state.Status = "running"
	a.state.PrimaryIP = pool[0].IP.String()
	a.state.Targets = targets
	a.state.Scan.InProgress = true
	a.state.Scan.Completed = false
	a.state.Scan.LastError = ""
	a.mu.Unlock()
	a.proxy.Update(pool)
	a.logger.Info("分批扫描已有合格 IP，已热更新转发池", "reason", reason, "valid", len(results), "targets", len(pool), "primary_ip", pool[0].IP.String())
	a.saveState()
}

func (a *App) scansPaused() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.scanPaused
}

func (a *App) ToggleScanPause() bool {
	a.mu.Lock()
	a.scanPaused = !a.scanPaused
	paused := a.scanPaused
	a.mu.Unlock()
	a.saveState()
	return paused
}

func (a *App) currentHealthyPoolLocked() []scanner.Result {
	healthy := make(map[netip.Addr]bool, len(a.state.Targets))
	if len(a.state.Targets) == 0 {
		for _, result := range a.pool {
			healthy[result.IP] = true
		}
	} else {
		for _, target := range a.state.Targets {
			if target.Status == "healthy" {
				healthy[target.IP] = true
			}
		}
	}
	pool := make([]scanner.Result, 0, len(a.pool))
	for _, result := range a.pool {
		if healthy[result.IP] {
			pool = append(pool, result)
		}
	}
	sortResults(pool)
	return pool
}

func (a *App) currentHealthyDynamicPoolLocked() []scanner.Result {
	pinned := a.configuredPinnedExactSetLocked()
	healthy := a.currentHealthyPoolLocked()
	if len(pinned) == 0 {
		return healthy
	}
	dynamic := make([]scanner.Result, 0, len(healthy))
	for _, result := range healthy {
		if _, ok := pinned[result.IP]; ok {
			continue
		}
		dynamic = append(dynamic, result)
	}
	return dynamic
}

func (a *App) configuredPinnedExactSetLocked() map[netip.Addr]struct{} {
	if !a.cfg.PostPoolSpeedTest.ExemptEnabled || !a.cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled {
		return nil
	}
	set := map[netip.Addr]struct{}{}
	for _, item := range a.cfg.PostPoolSpeedTest.ExemptList {
		item = strings.TrimSpace(item)
		if item == "" || strings.Contains(item, "/") {
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		if blacklistedAddr(ip, a.cfg.IPBlacklist) || blacklistedAddr(ip, a.cfg.PostPoolSpeedTest.ForceTestList) {
			continue
		}
		set[ip] = struct{}{}
	}
	return set
}

func (a *App) activePinnedResultsLocked() []scanner.Result {
	configured := a.configuredPinnedExactSetLocked()
	if len(configured) == 0 {
		return nil
	}
	existing := make(map[netip.Addr]scanner.Result, len(a.pool))
	for _, result := range a.pool {
		existing[result.IP] = result
	}
	if !a.cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled {
		results := make([]scanner.Result, 0, len(configured))
		for ip := range configured {
			result, ok := existing[ip]
			if !ok {
				result = scanner.Result{IP: ip, LatencyMS: 1 << 61, CheckedAt: time.Now().UTC()}
			}
			results = append(results, result)
		}
		sortResults(results)
		return results
	}
	results := make([]scanner.Result, 0, len(configured))
	for ip := range configured {
		if old, ok := existing[ip]; ok {
			a.pinnedEligible[ip] = old
			results = append(results, old)
			continue
		}
		if result, ok := a.pinnedEligible[ip]; ok {
			results = append(results, result)
		}
	}
	for ip := range a.pinnedEligible {
		if _, ok := configured[ip]; !ok {
			delete(a.pinnedEligible, ip)
		}
	}
	sortResults(results)
	return results
}

const standbyEvictFailThreshold = 5

func selectPinnedForActivePool(avail []scanner.Result, maxPerSubnet, capLimit int) []scanner.Result {
	if capLimit <= 0 || len(avail) <= capLimit {
		return avail
	}
	if maxPerSubnet <= 0 {
		return avail[:capLimit]
	}
	picked := make([]scanner.Result, 0, capLimit)
	overflow := make([]scanner.Result, 0)
	bucketCnt := make(map[netip.Prefix]int)
	for _, r := range avail {
		var b netip.Prefix
		if r.IP.Is4() {
			b = netip.PrefixFrom(r.IP, 24).Masked()
		} else {
			b = netip.PrefixFrom(r.IP, 48).Masked()
		}
		if bucketCnt[b] < maxPerSubnet {
			bucketCnt[b]++
			if len(picked) < capLimit {
				picked = append(picked, r)
			}
		} else {
			overflow = append(overflow, r)
		}
	}
	if len(picked) < capLimit && len(overflow) > 0 {
		for _, r := range overflow {
			if len(picked) >= capLimit {
				break
			}
			picked = append(picked, r)
		}
		sortResults(picked)
	}
	return picked
}

func (a *App) composeForwardPoolLocked(dynamic []scanner.Result) []scanner.Result {
	merged, _ := a.composeForwardPoolWithDynamicLocked(dynamic)
	return merged
}

func (a *App) composeForwardPoolWithDynamicLocked(dynamic []scanner.Result) ([]scanner.Result, []scanner.Result) {
	allPinned := a.activePinnedResultsLocked()
	recovering := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, result := range a.recovery {
		recovering[result.IP] = struct{}{}
	}
	availPinned := make([]scanner.Result, 0, len(allPinned))
	allPinnedSet := make(map[netip.Addr]struct{}, len(allPinned))
	for _, result := range allPinned {
		allPinnedSet[result.IP] = struct{}{}
		if _, ok := recovering[result.IP]; ok {
			continue
		}
		availPinned = append(availPinned, result)
	}
	pinLimit := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize
	if pinLimit <= 0 {
		// Legacy unlimited pinned behavior.
		merged := make([]scanner.Result, 0, len(dynamic)+len(availPinned))
		keptDyn := make([]scanner.Result, 0, len(dynamic))
		seen := map[netip.Addr]struct{}{}
		for _, result := range availPinned {
			seen[result.IP] = struct{}{}
			merged = append(merged, result)
		}
		for _, result := range dynamic {
			if _, ok := seen[result.IP]; ok {
				continue
			}
			if _, ok := recovering[result.IP]; ok {
				continue
			}
			if blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
				continue
			}
			seen[result.IP] = struct{}{}
			keptDyn = append(keptDyn, result)
			merged = append(merged, result)
		}
		sortResults(merged)
		a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
		return merged, keptDyn
	}

	// Option B: additive capacity (total active cap = exempt_max_pool_size + pool_size).
	totalCap := pinLimit + a.cfg.PoolSize
	dynRoundSet := make(map[netip.Addr]struct{}, len(a.roundDynamicIPs))
	for _, result := range dynamic {
		if _, ok := a.roundDynamicIPs[result.IP]; ok {
			if _, cool := recovering[result.IP]; !cool && !blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
				dynRoundSet[result.IP] = struct{}{}
			}
		}
	}
	histAvailPinned := make([]scanner.Result, 0, len(availPinned))
	for _, result := range availPinned {
		if _, ok := dynRoundSet[result.IP]; ok {
			continue
		}
		histAvailPinned = append(histAvailPinned, result)
	}

	chosenPinned := selectPinnedForActivePool(histAvailPinned, a.cfg.MaxIPsPerSubnet, pinLimit)
	chosenPinnedSet := make(map[netip.Addr]struct{}, len(chosenPinned))
	for _, result := range chosenPinned {
		chosenPinnedSet[result.IP] = struct{}{}
	}

	configuredSet := a.configuredPinnedExactSetLocked()
	filteredDyn := make([]scanner.Result, 0, len(dynamic))
	seenDyn := make(map[netip.Addr]struct{}, len(dynamic))
	for _, result := range dynamic {
		if _, ok := seenDyn[result.IP]; ok {
			continue
		}
		if _, ok := chosenPinnedSet[result.IP]; ok {
			continue
		}
		_, inRound := dynRoundSet[result.IP]
		if !inRound {
			if _, ok := allPinnedSet[result.IP]; ok {
				continue
			}
			if _, ok := configuredSet[result.IP]; ok {
				continue
			}
		}
		if _, ok := recovering[result.IP]; ok {
			continue
		}
		if blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
			continue
		}
		seenDyn[result.IP] = struct{}{}
		filteredDyn = append(filteredDyn, result)
	}
	sortResults(filteredDyn)
	if len(filteredDyn) > a.cfg.PoolSize {
		filteredDyn = filteredDyn[:a.cfg.PoolSize]
	}

	// Shortfall backfill: if dynamic pool is below pool_size, borrow standby pinned up to totalCap.
	if shortfall := totalCap - len(chosenPinned) - len(filteredDyn); shortfall > 0 && len(histAvailPinned) > len(chosenPinned) {
		chosenPinned = selectPinnedForActivePool(histAvailPinned, a.cfg.MaxIPsPerSubnet, pinLimit+shortfall)
	}

	merged := make([]scanner.Result, 0, len(chosenPinned)+len(filteredDyn))
	merged = append(merged, chosenPinned...)
	merged = append(merged, filteredDyn...)
	sortResults(merged)
	a.updatePinnedPoolStateLocked(configuredSet)
	return merged, filteredDyn
}

func (a *App) dynamicPoolLocked() []scanner.Result {
	pinned := a.configuredPinnedExactSetLocked()
	dynamic := make([]scanner.Result, 0, len(a.pool))
	for _, result := range a.pool {
		if blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
			continue
		}
		if _, ok := pinned[result.IP]; ok {
			if _, keepRound := a.roundDynamicIPs[result.IP]; !keepRound {
				continue
			}
		}
		dynamic = append(dynamic, result)
	}
	sortResults(dynamic)
	return dynamic
}

func (a *App) updatePinnedPoolStateLocked(pinnedSet map[netip.Addr]struct{}) {
	if pinnedSet == nil {
		pinnedSet = map[netip.Addr]struct{}{}
	}
	activeSet := make(map[netip.Addr]struct{}, len(a.pool))
	active := 0
	for _, result := range a.pool {
		activeSet[result.IP] = struct{}{}
		if _, ok := pinnedSet[result.IP]; ok {
			active++
		}
	}
	coolingSet := make(map[netip.Addr]struct{}, len(a.recovery))
	cooling := 0
	for _, result := range a.recovery {
		coolingSet[result.IP] = struct{}{}
		if _, ok := pinnedSet[result.IP]; ok {
			cooling++
		}
	}
	standby := 0
	if a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize > 0 {
		for ip := range pinnedSet {
			if _, ok := activeSet[ip]; ok {
				continue
			}
			if _, ok := coolingSet[ip]; ok {
				continue
			}
			if _, ok := a.pinnedEligible[ip]; ok || !a.cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled {
				standby++
			}
		}
	}
	pinLimit := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize
	dynLimit := a.cfg.PoolSize
	a.state.PinnedPool.Enabled = a.cfg.PostPoolSpeedTest.ExemptEnabled && a.cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled
	a.state.PinnedPool.Total = len(pinnedSet)
	a.state.PinnedPool.Active = active
	a.state.PinnedPool.Standby = standby
	a.state.PinnedPool.Cooling = cooling
	a.state.PinnedPool.ActiveLimit = pinLimit
	a.state.PinnedPool.Window = a.cfg.PostPoolSpeedTest.ExemptRecoveryWindow.Value().String()
	a.state.PinnedPool.MaxRatio = a.cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio
	a.state.PinnedPool.MinSamples = a.cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples
	a.state.PinnedPool.DynamicLimit = dynLimit
}

func (a *App) refreshPinnedEligibility(ctx context.Context, reason string) {
	a.mu.Lock()
	cfg := a.cfg
	configured := a.configuredPinnedExactSetLocked()
	if len(configured) == 0 {
		a.pinnedEligible = make(map[netip.Addr]scanner.Result)
		a.mu.Unlock()
		return
	}
	for ip := range a.pinnedEligible {
		if _, ok := configured[ip]; !ok {
			delete(a.pinnedEligible, ip)
		}
	}
	if !cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled {
		a.mu.Unlock()
		return
	}
	inPool := make(map[netip.Addr]struct{}, len(a.pool))
	for _, result := range a.pool {
		inPool[result.IP] = struct{}{}
	}
	inRecovery := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, result := range a.recovery {
		inRecovery[result.IP] = struct{}{}
		delete(a.pinnedEligible, result.IP)
	}
	candidates := make([]netip.Addr, 0, len(configured))
	for ip := range configured {
		if _, ok := inPool[ip]; ok {
			continue
		}
		if _, ok := inRecovery[ip]; ok {
			continue
		}
		candidates = append(candidates, ip)
	}
	a.mu.Unlock()
	if len(candidates) == 0 {
		return
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].String() < candidates[j].String() })
	a.logger.Info("开始免测速名单固定入池延迟筛选", "reason", reason, "candidates", len(candidates), "max_latency", cfg.PostPoolSpeedTest.ExemptMaxLatency.Value(), "probe_mode", cfg.PostPoolSpeedTest.ExemptProbeMode, "concurrency", cfg.PostPoolSpeedTest.ExemptLatencyConcurrency)
	probeCfg := cfg
	probeCfg.MaxLatency = cfg.PostPoolSpeedTest.ExemptMaxLatency
	probeScanner := scanner.New(probeCfg, a.logger)
	type probeResult struct {
		ip     netip.Addr
		result scanner.Result
		err    error
	}
	jobs := make(chan netip.Addr)
	results := make(chan probeResult, len(candidates))
	workers := min(cfg.PostPoolSpeedTest.ExemptLatencyConcurrency, len(candidates))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				checked, err := probeScanner.ProbeWithMode(ctx, ip, cfg.PostPoolSpeedTest.ExemptProbeMode)
				results <- probeResult{ip: ip, result: checked, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	passed := 0
	failed := 0
	for item := range results {
		a.mu.Lock()
		if item.err != nil {
			delete(a.pinnedEligible, item.ip)
			failed++
		} else {
			a.pinnedEligible[item.ip] = item.result
			passed++
		}
		a.mu.Unlock()
	}
	a.logger.Info("免测速名单固定入池延迟筛选完成", "reason", reason, "passed", passed, "failed", failed, "max_latency", cfg.PostPoolSpeedTest.ExemptMaxLatency.Value(), "probe_mode", cfg.PostPoolSpeedTest.ExemptProbeMode)
}

func (a *App) recomposeForwardPool(reason string) {
	a.mu.Lock()
	dynamic := a.dynamicPoolLocked()
	pool := a.composeForwardPoolLocked(dynamic)
	changed := !sameResultIPs(a.pool, pool)
	if changed {
		a.pool = pool
		a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
		a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
		if len(a.pool) > 0 {
			a.state.Status = "running"
		}
	}
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	a.mu.Unlock()
	if changed {
		a.proxy.Update(pool)
		a.logger.Info("已按最新策略重排转发池", "reason", reason, "targets", len(pool))
		a.saveState()
	}
}

func (a *App) refreshPinnedPool(ctx context.Context, reason string) {
	a.refreshPinnedEligibility(ctx, reason)
	a.mu.Lock()
	dynamic := a.dynamicPoolLocked()
	pool := a.composeForwardPoolLocked(dynamic)
	changed := !sameResultIPs(a.pool, pool)
	if changed {
		a.pool = pool
		a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
		a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
		if len(a.pool) > 0 {
			a.state.Status = "running"
		}
	}
	a.state.PinnedPool.LastEvicted = nil
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	a.mu.Unlock()
	if changed {
		a.proxy.Update(pool)
		a.logger.Info("固定免测速池已合并到转发池", "reason", reason, "targets", len(pool))
		a.saveState()
	}
}

func (a *App) filterRecoveryResults(results []scanner.Result) []scanner.Result {
	if len(results) == 0 {
		return nil
	}
	a.mu.Lock()
	recovering := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, result := range a.recovery {
		recovering[result.IP] = struct{}{}
	}
	a.mu.Unlock()
	if len(recovering) == 0 {
		return results
	}
	filtered := make([]scanner.Result, 0, len(results))
	for _, result := range results {
		if _, ok := recovering[result.IP]; ok {
			continue
		}
		filtered = append(filtered, result)
	}
	return filtered
}

func (a *App) filterPinnedResults(results []scanner.Result) []scanner.Result {
	if len(results) == 0 {
		return nil
	}
	a.mu.Lock()
	pinned := a.configuredPinnedExactSetLocked()
	a.mu.Unlock()
	if len(pinned) == 0 {
		return results
	}
	filtered := make([]scanner.Result, 0, len(results))
	for _, result := range results {
		if _, ok := pinned[result.IP]; ok {
			continue
		}
		filtered = append(filtered, result)
	}
	return filtered
}

func (a *App) applyBlacklistNow() (int, bool) {
	a.mu.Lock()
	oldSyncedIPs := append([]string(nil), a.state.DNS.SyncedIPs...)
	removed := make(map[netip.Addr]struct{})
	filterPool := a.pool[:0]
	for _, result := range a.pool {
		if blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
			removed[result.IP] = struct{}{}
			delete(a.failures, result.IP)
			delete(a.roundDynamicIPs, result.IP)
			continue
		}
		filterPool = append(filterPool, result)
	}
	a.pool = filterPool
	filterRecovery := a.recovery[:0]
	for _, result := range a.recovery {
		if blacklistedAddr(result.IP, a.cfg.IPBlacklist) {
			removed[result.IP] = struct{}{}
			delete(a.recoveryAt, result.IP)
			delete(a.recoveryOK, result.IP)
			continue
		}
		filterRecovery = append(filterRecovery, result)
	}
	a.recovery = filterRecovery
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	if len(removed) == 0 {
		a.mu.Unlock()
		return 0, false
	}
	a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
	for i := range a.state.Targets {
		t := &a.state.Targets[i]
		if hs, ok := a.ewmaHandshake[t.IP]; ok && hs > 0 {
			t.HandshakeMS = int64(math.Round(hs))
		}
		if j, ok := a.ewmaJitter[t.IP]; ok && j > 0 {
			t.JitterMS = int64(math.Round(j))
		}
		if t.Status == "healthy" && (t.LatencyMS > 0 || t.HandshakeMS > 0 || a.ewmaJitter[t.IP] > 0 || a.jitterPenalty[t.IP] > 0 || a.dialPenalty[t.IP] > 0) {
			rtt := float64(t.LatencyMS)
			if e, ok := a.ewmaLatency[t.IP]; ok && e > 0 {
				rtt = e
			}
			hs := float64(t.HandshakeMS)
			if e, ok := a.ewmaHandshake[t.IP]; ok && e > 0 {
				hs = e
			}
			t.ScoreMS = int64(math.Round(compositeScoreDetailed(rtt, hs, a.ewmaJitter[t.IP], a.cfg.Proxy.JitterPenaltyWeight, a.jitterPenalty[t.IP]+a.dialPenalty[t.IP])))
		}
	}
	a.state.Recovery = targetStatesFromResults(a.recovery, "recovering")
	a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
	if len(a.pool) == 0 {
		a.state.Status = "degraded"
	} else {
		a.state.Status = "running"
	}
	dnsNeedsSync := a.shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, a.desiredDNSIPsLocked(), removed, time.Now())
	pool := append([]scanner.Result(nil), a.pool...)
	a.mu.Unlock()
	a.proxy.Update(pool)
	a.saveState()
	a.logger.Info("黑名单已实时应用到转发池", "removed", len(removed), "remaining", len(pool))
	return len(removed), dnsNeedsSync
}

func (a *App) clearManagedIPLists(ctx context.Context) error {
	for _, key := range []string{"ip_blacklist", "post_pool_speed_test_exempt_list", "post_pool_speed_test_force_test_list"} {
		if err := a.setConfigKey(key, ""); err != nil {
			return err
		}
	}
	cfg, err := a.loadChannelConfig()
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.cfg = cfg
	a.replaceScannerLocked(cfg)
	a.pinnedEligible = make(map[netip.Addr]scanner.Result)
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	a.mu.Unlock()
	a.refreshPinnedPool(ctx, "clear_lists")
	a.saveState()
	a.logger.Info("已一键清空 IP 黑名单、入池免测速名单、入池不免测速名单")
	return nil
}

func (a *App) runPostPoolSpeedTest(ctx context.Context) bool {
	a.mu.Lock()
	cfg := a.cfg
	if !cfg.PostPoolSpeedTest.Enabled {
		a.state.PostPoolSpeed = PostPoolSpeedState{Enabled: false, Completed: true}
		a.mu.Unlock()
		a.saveState()
		return false
	}
	pool := append([]scanner.Result(nil), a.pool...)
	testPool := make([]scanner.Result, 0, len(pool))
	skipped := 0
	for _, result := range pool {
		if cfg.PostPoolSpeedTest.ExemptEnabled && blacklistedAddr(result.IP, cfg.PostPoolSpeedTest.ExemptList) && !blacklistedAddr(result.IP, cfg.PostPoolSpeedTest.ForceTestList) {
			skipped++
			continue
		}
		testPool = append(testPool, result)
	}
	scannerRef := a.scanner
	started := time.Now().UTC()
	a.state.PostPoolSpeed = PostPoolSpeedState{Enabled: true, InProgress: true, Total: len(testPool), Skipped: skipped, MinMBps: cfg.PostPoolSpeedTest.MinMBps, StartedAt: &started, UpdatedAt: &started}
	a.mu.Unlock()
	a.saveState()
	if len(testPool) == 0 {
		a.mu.Lock()
		now := time.Now().UTC()
		a.state.PostPoolSpeed.InProgress = false
		a.state.PostPoolSpeed.Completed = true
		a.state.PostPoolSpeed.Checked = 0
		a.state.PostPoolSpeed.UpdatedAt = &now
		a.mu.Unlock()
		a.saveState()
		return false
	}
	a.logger.Info("开始入池后逐个测速筛选", "targets", len(testPool), "skipped_exempt", skipped, "min_mbps", cfg.PostPoolSpeedTest.MinMBps, "timeout", cfg.PostPoolSpeedTest.Timeout.Value(), "auto_blacklist", cfg.PostPoolSpeedTest.AutoBlacklist)
	releaseSpeed, lockErr := a.acquireSpeedSlot(ctx)
	if lockErr != nil {
		return false
	}
	defer releaseSpeed()
	dnsNeedsSync := false
	passedExempt := make([]netip.Addr, 0)
	for i, result := range testPool {
		if err := ctx.Err(); err != nil {
			a.logger.Warn("入池后测速筛选被中断", "error", err)
			a.mu.Lock()
			now := time.Now().UTC()
			a.state.PostPoolSpeed.InProgress = false
			a.state.PostPoolSpeed.Completed = false
			a.state.PostPoolSpeed.LastError = err.Error()
			a.state.PostPoolSpeed.UpdatedAt = &now
			a.mu.Unlock()
			a.saveState()
			break
		}
		a.mu.Lock()
		now := time.Now().UTC()
		a.state.PostPoolSpeed.CurrentIP = result.IP.String()
		a.state.PostPoolSpeed.Checked = i
		a.state.PostPoolSpeed.UpdatedAt = &now
		a.mu.Unlock()
		a.saveState()

		speed, err := scannerRef.DownloadSpeedWithThreshold(ctx, result.IP, cfg.PostPoolSpeedTest.Timeout.Value(), cfg.PostPoolSpeedTest.MinMBps)
		if err != nil || speed <= 0 || speed < cfg.PostPoolSpeedTest.MinMBps {
			forceBlacklisted := blacklistedAddr(result.IP, cfg.PostPoolSpeedTest.ForceTestList)
			shouldBL, strikeCount := a.recordPostPoolLowSpeed(result.IP, cfg.PostPoolSpeedTest.AutoBlacklist, forceBlacklisted, cfg.PostPoolSpeedTest.BlacklistFailThreshold, cfg.PostPoolSpeedTest.BlacklistFailWindow.Value())
			removedNow, syncNow := a.removeSlowPostPoolIP(result.IP, shouldBL, forceBlacklisted)
			if syncNow {
				dnsNeedsSync = true
			}
			if err != nil {
				a.logger.Warn("入池后测速失败，已实时剔除", "ip", result.IP.String(), "error", err, "removed", removedNow, "blacklisted", shouldBL || forceBlacklisted, "strike", strikeCount)
			} else {
				a.logger.Warn("入池后测速低于门槛，已实时剔除", "ip", result.IP.String(), "speed_mbps", speed, "min_mbps", cfg.PostPoolSpeedTest.MinMBps, "removed", removedNow, "blacklisted", shouldBL || forceBlacklisted, "strike", strikeCount)
			}
			a.mu.Lock()
			now := time.Now().UTC()
			a.state.PostPoolSpeed.Checked = i + 1
			a.state.PostPoolSpeed.LastSpeed = speed
			a.state.PostPoolSpeed.Removed += removedNow
			a.state.PostPoolSpeed.UpdatedAt = &now
			a.mu.Unlock()
			a.saveState()
			continue
		}
		a.clearLowSpeedStrike(result.IP)
		if cfg.PostPoolSpeedTest.ExemptEnabled && !blacklistedAddr(result.IP, cfg.PostPoolSpeedTest.ForceTestList) {
			passedExempt = append(passedExempt, result.IP)
		}
		a.mu.Lock()
		for j, current := range a.pool {
			if current.IP == result.IP {
				a.pool[j].SpeedMBps = speed
				a.pool[j].CheckedAt = time.Now().UTC()
				break
			}
		}
		for j := range a.state.Targets {
			if a.state.Targets[j].IP == result.IP {
				a.state.Targets[j].SpeedMBps = speed
				a.state.Targets[j].CheckedAt = time.Now().UTC()
				break
			}
		}
		now = time.Now().UTC()
		a.state.PostPoolSpeed.Checked = i + 1
		a.state.PostPoolSpeed.LastSpeed = speed
		a.state.PostPoolSpeed.UpdatedAt = &now
		a.mu.Unlock()
		a.saveState()
	}
	addedExempt := a.addPostPoolSpeedExemptIPs(passedExempt)
	a.mu.Lock()
	now := time.Now().UTC()
	removed := a.state.PostPoolSpeed.Removed
	a.mu.Unlock()
	if addedExempt || (removed > 0 && cfg.PostPoolSpeedTest.ExemptMaxPoolSize > 0) {
		a.recomposeForwardPool("post_pool_speed_done")
	}
	a.mu.Lock()
	now = time.Now().UTC()
	removed = a.state.PostPoolSpeed.Removed
	remaining := len(a.pool)
	a.state.PostPoolSpeed.InProgress = false
	a.state.PostPoolSpeed.Completed = true
	a.state.PostPoolSpeed.CurrentIP = ""
	a.state.PostPoolSpeed.Checked = len(testPool)
	a.state.PostPoolSpeed.UpdatedAt = &now
	a.mu.Unlock()
	a.saveState()
	a.logger.Info("入池后逐个测速筛选完成", "checked", len(testPool), "skipped_exempt", skipped, "removed", removed, "remaining", remaining, "min_mbps", cfg.PostPoolSpeedTest.MinMBps, "auto_blacklist", cfg.PostPoolSpeedTest.AutoBlacklist)
	return dnsNeedsSync
}

func (a *App) recordPostPoolLowSpeed(ip netip.Addr, autoBlacklist, forceBlacklisted bool, threshold int, window time.Duration) (bool, int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lowSpeedStrikes == nil {
		a.lowSpeedStrikes = make(map[netip.Addr]lowSpeedStrike)
	}
	if forceBlacklisted {
		delete(a.lowSpeedStrikes, ip)
		return true, max(threshold, 1)
	}
	if !autoBlacklist {
		return false, 0
	}
	if threshold <= 1 {
		delete(a.lowSpeedStrikes, ip)
		return true, 1
	}
	now := time.Now()
	if window > 0 && len(a.lowSpeedStrikes) > 512 {
		for k, v := range a.lowSpeedStrikes {
			if now.Sub(v.FirstAt) > window {
				delete(a.lowSpeedStrikes, k)
			}
		}
	}
	st, exists := a.lowSpeedStrikes[ip]
	if !exists || (window > 0 && now.Sub(st.FirstAt) > window) {
		st = lowSpeedStrike{Count: 1, FirstAt: now, LastAt: now}
	} else {
		st.Count++
		st.LastAt = now
	}
	if st.Count >= threshold {
		delete(a.lowSpeedStrikes, ip)
		return true, st.Count
	}
	a.lowSpeedStrikes[ip] = st
	return false, st.Count
}

func (a *App) clearLowSpeedStrike(ip netip.Addr) {
	a.mu.Lock()
	if a.lowSpeedStrikes != nil {
		delete(a.lowSpeedStrikes, ip)
	}
	a.mu.Unlock()
}

func (a *App) addPostPoolSpeedExemptIPs(ips []netip.Addr) bool {
	if len(ips) == 0 {
		return false
	}
	a.mu.Lock()
	added := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if blacklistedAddr(ip, a.cfg.PostPoolSpeedTest.ExemptList) {
			continue
		}
		a.cfg.PostPoolSpeedTest.ExemptList = append(a.cfg.PostPoolSpeedTest.ExemptList, ip.String())
		for _, result := range a.pool {
			if result.IP == ip {
				a.pinnedEligible[ip] = result
				break
			}
		}
		added = append(added, ip)
	}
	if len(added) == 0 {
		a.mu.Unlock()
		return false
	}
	exempt := append([]string(nil), a.cfg.PostPoolSpeedTest.ExemptList...)
	a.mu.Unlock()
	if err := a.setConfigKey("post_pool_speed_test_exempt_list", strings.Join(exempt, "\n")); err != nil {
		a.logger.Error("入池后测速免测名单写入失败", "count", len(added), "error", err)
		return false
	}
	if cfg, err := a.loadChannelConfig(); err == nil {
		a.mu.Lock()
		a.cfg = cfg
		a.replaceScannerLocked(cfg)
		a.mu.Unlock()
	}
	for _, ip := range added {
		if a.logger != nil {
			a.logger.Info("入池后测速达标 IP 已加入免测速名单", "ip", ip.String())
		}
	}
	if a.hubClient != nil {
		addedStr := make([]string, 0, len(added))
		for _, ip := range added {
			addedStr = append(addedStr, ip.String())
		}
		a.reportListsPayload(hubproto.ListsReportPayload{AddExempt: addedStr})
	}
	a.broadcastState()
	return true
}

func (a *App) maybeRunBlacklistSpeedTest(ctx context.Context) {
	a.mu.Lock()
	cfg := a.cfg
	if !cfg.BlacklistSpeedTest.Enabled {
		a.nextBlacklistSpeedTest = time.Time{}
		a.mu.Unlock()
		return
	}
	now := time.Now()
	if a.nextBlacklistSpeedTest.IsZero() {
		a.nextBlacklistSpeedTest = now.Add(cfg.BlacklistSpeedTest.Interval.Value())
		a.mu.Unlock()
		return
	}
	if now.Before(a.nextBlacklistSpeedTest) {
		a.mu.Unlock()
		return
	}
	a.nextBlacklistSpeedTest = now.Add(cfg.BlacklistSpeedTest.Interval.Value())
	a.mu.Unlock()
	a.runBlacklistSpeedTest(ctx, cfg)
}

func (a *App) runBlacklistSpeedTest(ctx context.Context, cfg config.Config) {
	ips := blacklistExactIPs(cfg.IPBlacklist)
	if len(ips) == 0 {
		return
	}
	concurrency := cfg.BlacklistSpeedTest.Concurrency
	if concurrency > len(ips) {
		concurrency = len(ips)
	}
	a.logger.Info("开始黑名单 IP 定时测速", "candidates", len(ips), "concurrency", concurrency, "min_mbps", cfg.PostPoolSpeedTest.MinMBps, "timeout", cfg.BlacklistSpeedTest.Timeout.Value())
	releaseSpeed, lockErr := a.acquireSpeedSlot(ctx)
	if lockErr != nil {
		return
	}
	defer releaseSpeed()
	a.mu.Lock()
	scannerRef := a.scanner
	a.mu.Unlock()
	jobs := make(chan netip.Addr)
	type result struct {
		ip    netip.Addr
		speed float64
		err   error
	}
	results := make(chan result, len(ips))
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				if ctx.Err() != nil {
					results <- result{ip: ip, err: ctx.Err()}
					continue
				}
				speed, err := scannerRef.DownloadSpeedWithThreshold(ctx, ip, cfg.BlacklistSpeedTest.Timeout.Value(), cfg.PostPoolSpeedTest.MinMBps)
				results <- result{ip: ip, speed: speed, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range ips {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	wg.Wait()
	close(results)

	restored := make([]netip.Addr, 0)
	restoredSpeeds := make(map[string]float64)
	failed := 0
	for item := range results {
		if item.err != nil || item.speed <= 0 || item.speed < cfg.PostPoolSpeedTest.MinMBps {
			failed++
			continue
		}
		restored = append(restored, item.ip)
		restoredSpeeds[item.ip.String()] = item.speed
	}
	if len(restored) == 0 {
		a.logger.Info("黑名单 IP 定时测速完成，无达标 IP", "tested", len(ips), "failed", failed)
		return
	}
	a.unblacklistRestoredIPs(restored, restoredSpeeds)
}

func (a *App) unblacklistRestoredIPs(restored []netip.Addr, restoredSpeeds map[string]float64) {
	restoredSet := make(map[string]struct{}, len(restored))
	for _, ip := range restored {
		restoredSet[ip.String()] = struct{}{}
	}
	a.mu.Lock()
	newBlacklist := make([]string, 0, len(a.cfg.IPBlacklist))
	removed := 0
	for _, item := range a.cfg.IPBlacklist {
		key := strings.TrimSpace(item)
		if _, ok := restoredSet[key]; ok {
			removed++
			continue
		}
		newBlacklist = append(newBlacklist, item)
	}
	a.cfg.PostPoolSpeedTest.ExemptList = removeAddrsFromList(a.cfg.PostPoolSpeedTest.ExemptList, restoredSet)
	for _, ip := range restored {
		if !blacklistedAddr(ip, a.cfg.PostPoolSpeedTest.ForceTestList) {
			a.cfg.PostPoolSpeedTest.ForceTestList = append(a.cfg.PostPoolSpeedTest.ForceTestList, ip.String())
		}
	}
	exempt := append([]string(nil), a.cfg.PostPoolSpeedTest.ExemptList...)
	forceTest := append([]string(nil), a.cfg.PostPoolSpeedTest.ForceTestList...)
	a.cfg.IPBlacklist = newBlacklist
	a.mu.Unlock()
	if err := a.setConfigKey("ip_blacklist", strings.Join(newBlacklist, "\n")); err != nil {
		a.logger.Error("黑名单 IP 达标解除失败", "restored", len(restored), "error", err)
		return
	}
	if err := a.setConfigKey("post_pool_speed_test_exempt_list", strings.Join(exempt, "\n")); err != nil {
		a.logger.Error("黑名单恢复 IP 从免测速名单移除失败", "restored", len(restored), "error", err)
	}
	if err := a.setConfigKey("post_pool_speed_test_force_test_list", strings.Join(forceTest, "\n")); err != nil {
		a.logger.Error("黑名单恢复 IP 写入入池不免测速名单失败", "restored", len(restored), "error", err)
	}
	if cfg, err := a.loadChannelConfig(); err == nil {
		a.mu.Lock()
		a.cfg = cfg
		a.replaceScannerLocked(cfg)
		a.mu.Unlock()
	}
	a.logger.Info("黑名单 IP 测速达标，已解除黑名单并加入入池不免测速名单", "restored", removed)
	if a.hubClient != nil && len(restored) > 0 {
		moveStr := make([]string, 0, len(restored))
		for _, ip := range restored {
			moveStr = append(moveStr, ip.String())
		}
		a.reportListsPayload(hubproto.ListsReportPayload{
			MoveToForceTest: moveStr,
			RecoveredSpeeds: restoredSpeeds,
		})
	}
	if removed > 0 {
		a.broadcastState()
	}
}

func removeAddrsFromList(items []string, remove map[string]struct{}) []string {
	filtered := make([]string, 0, len(items))
	for _, item := range items {
		key := strings.TrimSpace(item)
		if _, ok := remove[key]; ok {
			continue
		}
		filtered = append(filtered, item)
	}
	return filtered
}

func blacklistExactIPs(items []string) []netip.Addr {
	seen := map[netip.Addr]struct{}{}
	ips := []netip.Addr{}
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || strings.Contains(item, "/") {
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err != nil {
			continue
		}
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		ips = append(ips, ip)
	}
	return ips
}

func (a *App) removeSlowPostPoolIP(ip netip.Addr, autoBlacklist, forceBlacklist bool) (int, bool) {
	a.mu.Lock()
	oldSyncedIPs := append([]string(nil), a.state.DNS.SyncedIPs...)
	removed := map[netip.Addr]struct{}{}
	newPool := make([]scanner.Result, 0, len(a.pool))
	for _, current := range a.pool {
		if current.IP == ip {
			removed[ip] = struct{}{}
			delete(a.failures, ip)
			delete(a.roundDynamicIPs, ip)
			continue
		}
		newPool = append(newPool, current)
	}
	if len(removed) == 0 {
		a.mu.Unlock()
		return 0, false
	}
	sortResults(newPool)
	a.pool = newPool
	a.state.Targets = targetStatesFromResults(newPool, "healthy")
	a.state.PrimaryIP = valueOr(a.primaryIP(newPool), "")
	if len(newPool) == 0 {
		a.state.Status = "degraded"
	} else {
		a.state.Status = "running"
	}
	blacklistChanged := false
	if (autoBlacklist || forceBlacklist) && !containsString(a.cfg.IPBlacklist, ip.String()) {
		a.cfg.IPBlacklist = append(a.cfg.IPBlacklist, ip.String())
		blacklistChanged = true
	}
	blacklist := append([]string(nil), a.cfg.IPBlacklist...)
	forceChanged := false
	if forceBlacklist {
		before := len(a.cfg.PostPoolSpeedTest.ForceTestList)
		a.cfg.PostPoolSpeedTest.ForceTestList = removeAddrsFromList(a.cfg.PostPoolSpeedTest.ForceTestList, map[string]struct{}{ip.String(): {}})
		forceChanged = len(a.cfg.PostPoolSpeedTest.ForceTestList) != before
	}
	forceTest := append([]string(nil), a.cfg.PostPoolSpeedTest.ForceTestList...)
	dnsNeedsSync := a.shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, a.desiredDNSIPsLocked(), removed, time.Now())
	a.mu.Unlock()

	a.proxy.Update(newPool)
	if blacklistChanged {
		if err := a.setConfigKey("ip_blacklist", strings.Join(blacklist, "\n")); err != nil {
			a.logger.Error("入池后测速自动写入黑名单失败", "ip", ip.String(), "error", err)
		} else if cfg, err := a.loadChannelConfig(); err == nil {
			a.mu.Lock()
			a.cfg = cfg
			a.replaceScannerLocked(cfg)
			a.mu.Unlock()
			a.logger.Warn("入池后测速低速 IP 已实时加入黑名单", "ip", ip.String())
			if a.hubClient != nil {
				rep := hubproto.ListsReportPayload{AddBlacklist: []string{ip.String()}}
				if forceChanged {
					rep.RemoveForceTest = []string{ip.String()}
				}
				a.reportListsPayload(rep)
			}
		}
	}
	if forceChanged {
		if err := a.setConfigKey("post_pool_speed_test_force_test_list", strings.Join(forceTest, "\n")); err != nil {
			a.logger.Error("入池不免测速 IP 迁移黑名单后更新名单失败", "ip", ip.String(), "error", err)
		} else if cfg, err := a.loadChannelConfig(); err == nil {
			a.mu.Lock()
			a.cfg = cfg
			a.replaceScannerLocked(cfg)
			a.mu.Unlock()
			a.logger.Warn("入池不免测速 IP 不达标，已迁移到黑名单", "ip", ip.String())
		}
	}
	return 1, dnsNeedsSync
}

func containsString(items []string, value string) bool {
	for _, item := range items {
		if strings.TrimSpace(item) == value {
			return true
		}
	}
	return false
}

func blacklistedAddr(ip netip.Addr, blacklist []string) bool {
	for _, item := range blacklist {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err == nil && prefix.Masked().Contains(ip) {
				return true
			}
			continue
		}
		blocked, err := netip.ParseAddr(item)
		if err == nil && blocked == ip {
			return true
		}
	}
	return false
}

func selectPoolAfterScan(reason string, currentHealthy, scanned []scanner.Result, size int) ([]scanner.Result, string) {
	if size <= 0 || len(scanned) == 0 {
		return nil, "empty"
	}
	newPool := append([]scanner.Result(nil), scanned...)
	sortResults(newPool)
	if len(newPool) > size {
		newPool = newPool[:size]
	}
	oldHealthy := uniqueResults(currentHealthy)
	sortResults(oldHealthy)
	if reason != "health" || len(oldHealthy) == 0 {
		return newPool, "replace"
	}
	if newPool[0].LatencyMS < oldHealthy[0].LatencyMS {
		return newPool, "replace_better_scan"
	}
	merged := make([]scanner.Result, 0, size)
	seen := make(map[netip.Addr]struct{}, size)
	for _, result := range oldHealthy {
		if len(merged) >= size {
			break
		}
		if _, ok := seen[result.IP]; ok {
			continue
		}
		seen[result.IP] = struct{}{}
		merged = append(merged, result)
	}
	for _, result := range newPool {
		if len(merged) >= size {
			break
		}
		if _, ok := seen[result.IP]; ok {
			continue
		}
		seen[result.IP] = struct{}{}
		merged = append(merged, result)
	}
	sortResults(merged)
	return merged, "keep_healthy_fill"
}

func selectProgressPool(currentHealthy, scanned []scanner.Result, size int) []scanner.Result {
	if size <= 0 {
		return nil
	}
	merged := make([]scanner.Result, 0, size)
	seen := make(map[netip.Addr]struct{}, size)
	add := func(results []scanner.Result) {
		for _, result := range results {
			if len(merged) >= size {
				return
			}
			if _, ok := seen[result.IP]; ok {
				continue
			}
			seen[result.IP] = struct{}{}
			merged = append(merged, result)
		}
	}
	scanned = uniqueResults(scanned)
	currentHealthy = uniqueResults(currentHealthy)
	sortResults(scanned)
	sortResults(currentHealthy)
	add(scanned)
	add(currentHealthy)
	sortResults(merged)
	if len(merged) > size {
		merged = merged[:size]
	}
	return merged
}

func swapRecoveredForWorst(pool, recovered []scanner.Result, size int) ([]scanner.Result, []scanner.Result) {
	pool = uniqueResults(pool)
	recovered = uniqueResults(recovered)
	sortResults(pool)
	sortResults(recovered)
	recovery := []scanner.Result{}
	for _, candidate := range recovered {
		inPool := false
		for i, current := range pool {
			if current.IP == candidate.IP {
				pool[i] = candidate
				inPool = true
				break
			}
		}
		if inPool {
			continue
		}
		if len(pool) < size {
			pool = append(pool, candidate)
			continue
		}
		if len(pool) == 0 {
			recovery = append(recovery, candidate)
			continue
		}
		sortResults(pool)
		worst := pool[len(pool)-1]
		if candidate.LatencyMS < worst.LatencyMS {
			pool[len(pool)-1] = candidate
			recovery = append(recovery, worst)
		} else {
			recovery = append(recovery, candidate)
		}
	}
	sortResults(pool)
	sortResults(recovery)
	return pool, recovery
}

func uniqueResults(results []scanner.Result) []scanner.Result {
	seen := make(map[netip.Addr]struct{}, len(results))
	unique := make([]scanner.Result, 0, len(results))
	for _, result := range results {
		if _, ok := seen[result.IP]; ok {
			continue
		}
		seen[result.IP] = struct{}{}
		unique = append(unique, result)
	}
	return unique
}

func proxyOptionsFromConfig(cfg config.Config) proxy.Options {
	width := cfg.Proxy.HedgeWidth
	if width < 2 || width > 4 {
		width = 3
	}
	return proxy.Options{
		Timeout:      cfg.DialTimeout.Value(),
		HedgeEnabled: cfg.Proxy.HedgeEnabled,
		HedgeDelayMS: cfg.Proxy.HedgeDelayMS,
		HedgeWidth:   width,
	}
}

func (a *App) onProxyDialEvent(ev proxy.DialEvent) {
	if !ev.IP.IsValid() {
		return
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	switch ev.Kind {
	case "hedge_lost":
		if last, ok := a.lastHedgePenaltyAt[ev.IP]; ok && now.Sub(last) < 2*time.Second {
			return
		}
		a.lastHedgePenaltyAt[ev.IP] = now
		a.dialPenalty[ev.IP] = min(300.0, a.dialPenalty[ev.IP]+40.0)
	case "dial_failed":
		a.dialPenalty[ev.IP] = min(600.0, a.dialPenalty[ev.IP]+120.0)
	}
}

func compositeScoreDetailed(rttMS, handshakeMS, ewmaJitterMS, jitterWeight, extraPenaltyMS float64) float64 {
	if jitterWeight < 0 {
		jitterWeight = 0
	}
	jitterTerm := jitterWeight * max(0.0, ewmaJitterMS)
	if handshakeMS > 0 {
		base := 0.65*rttMS + 0.35*(handshakeMS/2.5)
		expectedHS := max(3.5*rttMS, 350.0)
		excess := max(0.0, handshakeMS-expectedHS)
		excessWeight := 0.60
		if handshakeMS >= 900.0 {
			excessWeight = 0.85
		}
		return base + excessWeight*excess + jitterTerm + extraPenaltyMS
	}
	return rttMS + jitterTerm + extraPenaltyMS
}

func compositeScore(rttMS, handshakeMS, jitterMS float64) float64 {
	return compositeScoreDetailed(rttMS, handshakeMS, 0, 0, jitterMS)
}

func sortResults(results []scanner.Result) {
	score := func(r scanner.Result) float64 {
		if isSyntheticLatency(r.LatencyMS) {
			return float64(int64(1) << 62)
		}
		return compositeScore(float64(r.LatencyMS), float64(r.HandshakeMS), 0)
	}
	sort.SliceStable(results, func(i, j int) bool {
		si, sj := score(results[i]), score(results[j])
		if si == sj {
			return results[i].IP.String() < results[j].IP.String()
		}
		return si < sj
	})
}

func configuredConcurrency(enabled bool, configured, total int) int {
	if total <= 0 {
		return 0
	}
	if !enabled {
		return 1
	}
	return min(configured, total)
}

func sameResultIPs(a, b []scanner.Result) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].IP != b[i].IP {
			return false
		}
	}
	return true
}

func addrsMapKeys(items map[netip.Addr]struct{}) []string {
	ips := make([]string, 0, len(items))
	for ip := range items {
		ips = append(ips, ip.String())
	}
	sort.Strings(ips)
	return ips
}

func (a *App) incrementDailyScanLocked(now time.Time) {
	date := now.Local().Format("2006-01-02")
	if a.state.DailyScan.Date != date {
		a.state.DailyScan = DailyScanState{Date: date}
	}
	a.state.DailyScan.Count++
}

type healthStatus struct {
	allHealthy   bool
	dnsNeedsSync bool
	dnsImmediate bool
	healthyCount int
	removed      int
	reordered    bool
}

func (a *App) replaceScannerLocked(cfg config.Config) {
	if a.scanner != nil {
		a.scanner.CloseHealthPool()
	}
	a.scanner = scanner.New(cfg, a.logger)
}

func isTransientHealthError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	var pe *scanner.ProbeError
	if errors.As(err, &pe) {
		switch pe.Kind {
		case "availability_status", "status", "colo", "canceled":
			return false
		}
	}
	return true
}

func (a *App) checkAndPrunePool(ctx context.Context) healthStatus {
	a.mu.Lock()
	sc := a.scanner
	pool := append([]scanner.Result(nil), a.pool...)
	healthProbeMode := a.cfg.HealthProbeMode
	mult := a.cfg.HealthLatencyMultiplier
	if mult < 1.0 {
		mult = 1.5
	}
	healthMaxLat := time.Duration(float64(a.cfg.MaxLatency.Value()) * mult)
	a.mu.Unlock()
	if len(pool) == 0 || sc == nil {
		return healthStatus{allHealthy: false, healthyCount: 0}
	}
	checkCtx, cancel := context.WithTimeout(ctx, a.cfg.DialTimeout.Value()*time.Duration(len(pool)+1))
	defer cancel()
	allHealthy := true
	removed := make(map[netip.Addr]struct{})
	checkedByIP := make(map[netip.Addr]scanner.Result, len(pool))
	type probeItem struct {
		base    scanner.Result
		checked scanner.Result
		err     error
	}
	top5 := make(map[netip.Addr]struct{}, min(5, len(pool)))
	for i := 0; i < min(5, len(pool)); i++ {
		top5[pool[i].IP] = struct{}{}
	}
	jobs := make(chan scanner.Result)
	probeResults := make(chan probeItem, len(pool))
	workers := configuredConcurrency(a.cfg.HealthConcurrencyEnabled, a.cfg.HealthConcurrency, len(pool))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for result := range jobs {
				maxUses := 5
				if _, isTop := top5[result.IP]; isTop {
					maxUses = 2
				}
				checked, err := sc.ProbeHealthWithModeAndMaxLatencyAndMaxUses(checkCtx, result.IP, healthProbeMode, healthMaxLat, maxUses)
				probeResults <- probeItem{base: result, checked: checked, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, result := range pool {
			select {
			case <-checkCtx.Done():
				return
			case jobs <- result:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(probeResults)
	}()

	items := make([]probeItem, 0, len(pool))
	failedCount := 0
	for item := range probeResults {
		items = append(items, item)
		if item.err != nil {
			failedCount++
		}
	}

	// Fast confirmation retry (300ms delay, fresh connection) for isolated transient failures.
	// Guardrail: skip retries when >= 50% of the pool already failed to avoid amplifying jitter.
	retriedOK := make(map[netip.Addr]bool)
	if failedCount > 0 && failedCount*2 < len(pool) {
		var retryIdxs []int
		for i := range items {
			if items[i].err != nil && isTransientHealthError(items[i].err) {
				retryIdxs = append(retryIdxs, i)
			}
		}
		if len(retryIdxs) > 0 {
			timer := time.NewTimer(300 * time.Millisecond)
			select {
			case <-checkCtx.Done():
				timer.Stop()
			case <-timer.C:
				retryWorkers := min(4, min(workers, len(retryIdxs)))
				retryJobs := make(chan int, len(retryIdxs))
				for _, idx := range retryIdxs {
					retryJobs <- idx
				}
				close(retryJobs)
				type retryResult struct {
					idx     int
					checked scanner.Result
					err     error
				}
				retryOut := make(chan retryResult, len(retryIdxs))
				var rwg sync.WaitGroup
				for i := 0; i < retryWorkers; i++ {
					rwg.Add(1)
					go func() {
						defer rwg.Done()
						for idx := range retryJobs {
							checked, err := sc.ProbeWithModeAndMaxLatency(checkCtx, items[idx].base.IP, healthProbeMode, healthMaxLat)
							retryOut <- retryResult{idx: idx, checked: checked, err: err}
						}
					}()
				}
				rwg.Wait()
				close(retryOut)
				for rr := range retryOut {
					if rr.err == nil {
						items[rr.idx].checked = rr.checked
						items[rr.idx].err = nil
						retriedOK[items[rr.idx].base.IP] = true
						failedCount--
					} else {
						items[rr.idx].err = rr.err
					}
				}
			}
		}
	}

	// Mass-failure circuit breaker: skip failure accounting & eviction for up to 3 consecutive
	// rounds when >= 70% of a pool (size >= 5) fails simultaneously (likely local jitter).
	if len(pool) >= 5 && failedCount*10 >= len(pool)*7 {
		a.mu.Lock()
		a.consecutiveBreakers++
		tripCount := a.consecutiveBreakers
		a.mu.Unlock()
		if tripCount <= 3 {
			a.logger.Warn("本轮健康检查异常比例过高，疑似本地网络瞬时抖动，已触发保护熔断跳过本轮剔除", "failed", failedCount, "total", len(pool), "breaker_round", tripCount)
			return healthStatus{allHealthy: false, healthyCount: len(pool)}
		}
	} else {
		a.mu.Lock()
		a.consecutiveBreakers = 0
		a.mu.Unlock()
	}

	for _, item := range items {
		result := item.base
		a.mu.Lock()
		targetIndex := -1
		for i := range a.state.Targets {
			if a.state.Targets[i].IP == result.IP {
				targetIndex = i
				break
			}
		}
		if item.err != nil {
			a.failures[result.IP]++
			allHealthy = false
			if targetIndex >= 0 {
				a.state.Targets[targetIndex].CheckedAt = time.Now().UTC()
				a.state.Targets[targetIndex].Status = "unhealthy"
				a.state.Targets[targetIndex].LastError = item.err.Error()
			}
			if a.failures[result.IP] >= a.cfg.HealthFailures {
				removed[result.IP] = struct{}{}
			}
		} else {
			a.failures[result.IP] = 0
			checkedByIP[result.IP] = item.checked
			newLat := float64(item.checked.LatencyMS)
			if oldEWMA, ok := a.ewmaLatency[result.IP]; ok && oldEWMA > 0 {
				delta := math.Abs(newLat - oldEWMA)
				if oldJ, hasJ := a.ewmaJitter[result.IP]; hasJ {
					if delta > oldJ {
						a.ewmaJitter[result.IP] = 0.50*oldJ + 0.50*delta
					} else {
						a.ewmaJitter[result.IP] = 0.80*oldJ + 0.20*delta
					}
				} else {
					a.ewmaJitter[result.IP] = delta
				}
				a.ewmaLatency[result.IP] = 0.65*oldEWMA + 0.35*newLat
			} else {
				a.ewmaLatency[result.IP] = newLat
			}
			// Asymmetric EWMA for cold-start TCP+TLS handshake (only updated on fresh connections).
			if !item.checked.Reused && item.checked.HandshakeMS > 0 {
				newHS := float64(item.checked.HandshakeMS)
				if oldHS, ok := a.ewmaHandshake[result.IP]; ok && oldHS > 0 {
					if newHS > oldHS {
						a.ewmaHandshake[result.IP] = 0.40*oldHS + 0.60*newHS
					} else {
						a.ewmaHandshake[result.IP] = 0.75*oldHS + 0.25*newHS
					}
				} else {
					a.ewmaHandshake[result.IP] = newHS
				}
			}
			// Jitter penalty: penalize IPs saved by 300ms fast retry; decay cleanly on steady rounds.
			if retriedOK[result.IP] {
				a.jitterPenalty[result.IP] = min(600.0, a.jitterPenalty[result.IP]+120.0)
			} else if pen := a.jitterPenalty[result.IP]; pen > 0 {
				nextPen := pen * 0.75
				if nextPen < 5.0 {
					delete(a.jitterPenalty, result.IP)
				} else {
					a.jitterPenalty[result.IP] = nextPen
				}
			}
			// Decay real-traffic dial penalty steadily across healthy probe rounds.
			if dpen := a.dialPenalty[result.IP]; dpen > 0 {
				nextDPen := dpen * 0.75
				if nextDPen < 5.0 {
					delete(a.dialPenalty, result.IP)
				} else {
					a.dialPenalty[result.IP] = nextDPen
				}
			}
			if targetIndex >= 0 {
				a.state.Targets[targetIndex].Status = "healthy"
				a.state.Targets[targetIndex].LatencyMS = item.checked.LatencyMS
				a.state.Targets[targetIndex].CheckedAt = item.checked.CheckedAt
				a.state.Targets[targetIndex].LastError = ""
			}
		}
		a.mu.Unlock()
	}
	dnsNeedsSync := false
	reordered := false
	healthyCount := len(pool)
	a.mu.Lock()
	var oldPrimary netip.Addr
	if len(a.pool) > 0 {
		oldPrimary = a.pool[0].IP
	}
	oldSyncedIPs := append([]string(nil), a.state.DNS.SyncedIPs...)
	newPool := make([]scanner.Result, 0, len(a.pool))
	for _, result := range a.pool {
		if _, drop := removed[result.IP]; drop {
			delete(a.failures, result.IP)
			delete(a.roundDynamicIPs, result.IP)
			delete(a.ewmaLatency, result.IP)
			delete(a.ewmaHandshake, result.IP)
			delete(a.ewmaJitter, result.IP)
			delete(a.jitterPenalty, result.IP)
			delete(a.dialPenalty, result.IP)
			delete(a.lastHedgePenaltyAt, result.IP)
			a.addRecoveryLocked(result)
			continue
		}
		if checked, ok := checkedByIP[result.IP]; ok {
			result.LatencyMS = checked.LatencyMS
			if !checked.Reused && checked.HandshakeMS > 0 {
				result.HandshakeMS = checked.HandshakeMS
			}
			result.Colo = checked.Colo
			result.CheckedAt = checked.CheckedAt
		} else if a.failures[result.IP] > 0 {
			result.LatencyMS = 1 << 62
		}
		newPool = append(newPool, result)
	}
	scoreOf := func(r scanner.Result) float64 {
		if isSyntheticLatency(r.LatencyMS) {
			return float64(int64(1) << 62)
		}
		rtt := float64(r.LatencyMS)
		if e, ok := a.ewmaLatency[r.IP]; ok && e > 0 {
			rtt = e
		}
		hs := float64(r.HandshakeMS)
		if e, ok := a.ewmaHandshake[r.IP]; ok && e > 0 {
			hs = e
		}
		return compositeScoreDetailed(rtt, hs, a.ewmaJitter[r.IP], a.cfg.Proxy.JitterPenaltyWeight, a.jitterPenalty[r.IP]+a.dialPenalty[r.IP])
	}
	sort.SliceStable(newPool, func(i, j int) bool {
		si, sj := scoreOf(newPool[i]), scoreOf(newPool[j])
		if si == sj {
			return newPool[i].IP.String() < newPool[j].IP.String()
		}
		return si < sj
	})
	// Primary IP hysteresis: avoid switching pool[0] unless the challenger is meaningfully faster.
	if oldPrimary.IsValid() && len(newPool) > 1 && newPool[0].IP != oldPrimary && a.failures[oldPrimary] == 0 {
		oldIdx := -1
		for i := 1; i < len(newPool); i++ {
			if newPool[i].IP == oldPrimary {
				oldIdx = i
				break
			}
		}
		if oldIdx > 0 && !isSyntheticLatency(newPool[oldIdx].LatencyMS) && !isSyntheticLatency(newPool[0].LatencyMS) {
			oldScore := scoreOf(newPool[oldIdx])
			bestScore := scoreOf(newPool[0])
			threshold := max(10.0, oldScore*0.10)
			if oldScore-bestScore < threshold {
				kept := newPool[oldIdx]
				copy(newPool[1:oldIdx+1], newPool[0:oldIdx])
				newPool[0] = kept
			}
		}
	}
	oldOrder := make([]netip.Addr, 0, len(a.pool))
	for _, result := range a.pool {
		oldOrder = append(oldOrder, result.IP)
	}
	for i, result := range newPool {
		if i >= len(oldOrder) || oldOrder[i] != result.IP {
			reordered = true
			break
		}
	}
	evictedPinned := a.observePinnedCoolingLocked(time.Now().UTC())
	a.pool = newPool
	if len(evictedPinned) > 0 {
		pinnedSet := a.configuredPinnedExactSetLocked()
		filteredPool := a.pool[:0]
		for _, result := range a.pool {
			if _, evicted := evictedPinned[result.IP]; evicted {
				delete(a.pinnedEligible, result.IP)
				continue
			}
			if _, ok := pinnedSet[result.IP]; ok {
				filteredPool = append(filteredPool, result)
				continue
			}
			filteredPool = append(filteredPool, result)
		}
		a.pool = filteredPool
	}
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
	for i := range a.state.Targets {
		t := &a.state.Targets[i]
		if hs, ok := a.ewmaHandshake[t.IP]; ok && hs > 0 {
			t.HandshakeMS = int64(math.Round(hs))
		}
		if j, ok := a.ewmaJitter[t.IP]; ok && j > 0 {
			t.JitterMS = int64(math.Round(j))
		}
		if t.Status == "healthy" && (t.LatencyMS > 0 || t.HandshakeMS > 0 || a.ewmaJitter[t.IP] > 0 || a.jitterPenalty[t.IP] > 0 || a.dialPenalty[t.IP] > 0) {
			rtt := float64(t.LatencyMS)
			if e, ok := a.ewmaLatency[t.IP]; ok && e > 0 {
				rtt = e
			}
			hs := float64(t.HandshakeMS)
			if e, ok := a.ewmaHandshake[t.IP]; ok && e > 0 {
				hs = e
			}
			t.ScoreMS = int64(math.Round(compositeScoreDetailed(rtt, hs, a.ewmaJitter[t.IP], a.cfg.Proxy.JitterPenaltyWeight, a.jitterPenalty[t.IP]+a.dialPenalty[t.IP])))
		}
	}
	a.state.Recovery = targetStatesFromResults(a.recovery, "recovering")
	a.state.PrimaryIP = ""
	if len(a.pool) > 0 {
		a.state.PrimaryIP = a.pool[0].IP.String()
		a.state.Status = "running"
	} else {
		a.state.Status = "degraded"
	}
	newDNSIPs := a.desiredDNSIPsLocked()
	dnsNeedsSync = a.shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, newDNSIPs, removed, time.Now())
	dnsImmediate := syncedIPRemoved(oldSyncedIPs, removed)
	pool = append([]scanner.Result(nil), a.pool...)
	healthyCount = len(a.pool)
	keepSet := make(map[netip.Addr]struct{}, len(pool))
	for _, r := range pool {
		keepSet[r.IP] = struct{}{}
	}
	a.mu.Unlock()
	sc.PruneHealthPool(keepSet)

	if len(removed) > 0 || reordered || len(evictedPinned) > 0 {
		a.proxy.Update(pool)
	}
	if len(removed) > 0 && a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize > 0 {
		if promoted := a.promoteStandbyPinned(ctx, len(removed)); promoted > 0 {
			a.mu.Lock()
			pool = append([]scanner.Result(nil), a.pool...)
			healthyCount = len(pool)
			newDesired := a.desiredDNSIPsLocked()
			if a.shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, newDesired, removed, time.Now()) {
				dnsNeedsSync = true
			}
			a.mu.Unlock()
		}
	}
	if len(removed) > 0 {
		a.logger.Warn("不健康 IP 已从转发池剔除并进入冷却恢复池", "removed", len(removed), "remaining", len(pool), "recovery", len(a.recoverySnapshot()))
	}
	if len(evictedPinned) > 0 {
		ips := addrsMapKeys(evictedPinned)
		a.logger.Warn("免测速固定 IP 长期停留冷却池，已从免测速名单移除", "evicted", len(ips), "ips", strings.Join(ips, ","))
		a.persistPostPoolExemptList()
		if a.hubClient != nil {
			a.reportListsPayload(hubproto.ListsReportPayload{EvictExempt: ips})
		}
	}
	if reordered {
		a.logger.Debug("转发池已按最新延迟重新排序", "primary_ip", valueOr(a.primaryIP(pool), "暂无"))
	}
	a.saveState()
	return healthStatus{allHealthy: allHealthy && len(removed) == 0, dnsNeedsSync: dnsNeedsSync, dnsImmediate: dnsImmediate, healthyCount: healthyCount, removed: len(removed), reordered: reordered}
}

func mergeTargetStates(results []scanner.Result, existing []TargetState) []TargetState {
	byIP := make(map[netip.Addr]TargetState, len(existing))
	for _, target := range existing {
		byIP[target.IP] = target
	}
	targets := make([]TargetState, 0, len(results))
	for _, result := range results {
		target := targetStateFromResult(result, "healthy")
		if old, ok := byIP[result.IP]; ok {
			if isSyntheticLatency(result.LatencyMS) {
				target.Status = valueOr(old.Status, target.Status)
				target.LastError = old.LastError
				target.CheckedAt = old.CheckedAt
				if target.Status == "healthy" {
					target.Status = "checking"
				}
				targets = append(targets, target)
				continue
			}
			target.Status = old.Status
			target.LastError = old.LastError
			target.CheckedAt = old.CheckedAt
			if old.Status == "healthy" {
				target.LatencyMS = result.LatencyMS
				if result.HandshakeMS > 0 {
					target.HandshakeMS = result.HandshakeMS
				} else {
					target.HandshakeMS = old.HandshakeMS
				}
				target.JitterMS = old.JitterMS
				target.ScoreMS = old.ScoreMS
				target.SpeedMBps = result.SpeedMBps
				target.Colo = result.Colo
				target.CheckedAt = result.CheckedAt
			}
		}
		targets = append(targets, target)
	}
	return targets
}

func targetStatesFromResults(results []scanner.Result, status string) []TargetState {
	targets := make([]TargetState, 0, len(results))
	for _, result := range results {
		targets = append(targets, targetStateFromResult(result, status))
	}
	return targets
}

func targetStateFromResult(result scanner.Result, status string) TargetState {
	target := TargetState{IP: result.IP, LatencyMS: result.LatencyMS, HandshakeMS: result.HandshakeMS, SpeedMBps: result.SpeedMBps, Colo: result.Colo, Status: status, CheckedAt: result.CheckedAt}
	if isSyntheticLatency(target.LatencyMS) {
		target.LatencyMS = 0
		target.SpeedMBps = result.SpeedMBps
		if target.Status == "healthy" {
			target.Status = "checking"
		}
	}
	return target
}

func isSyntheticLatency(latencyMS int64) bool {
	return latencyMS >= syntheticLatencyThresholdMS
}

func (a *App) addRecoveryLocked(result scanner.Result) {
	now := time.Now().UTC()
	delete(a.pinnedEligible, result.IP)
	for i, existing := range a.recovery {
		if existing.IP == result.IP {
			a.recovery[i] = result
			if _, ok := a.recoveryAt[result.IP]; !ok {
				a.recoveryAt[result.IP] = now
			}
			a.recoveryOK[result.IP] = 0
			sortResults(a.recovery)
			return
		}
	}
	a.recovery = append(a.recovery, result)
	a.recoveryAt[result.IP] = now
	a.recoveryOK[result.IP] = 0
	sortResults(a.recovery)
}

func (a *App) observePinnedCoolingLocked(now time.Time) map[netip.Addr]struct{} {
	pinned := a.configuredPinnedExactSetLocked()
	if len(pinned) == 0 {
		a.state.PinnedPool = PinnedPoolState{Enabled: a.cfg.PostPoolSpeedTest.ExemptEnabled && a.cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled, ActiveLimit: a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize, DynamicLimit: a.cfg.PoolSize}
		return nil
	}
	if a.state.PinnedHealth == nil {
		a.state.PinnedHealth = map[string]PinnedHealthState{}
	}
	activeInPool := make(map[netip.Addr]struct{}, len(a.pool))
	for _, result := range a.pool {
		activeInPool[result.IP] = struct{}{}
	}
	recovering := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, result := range a.recovery {
		recovering[result.IP] = struct{}{}
	}
	capActive := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize > 0
	evicted := map[netip.Addr]struct{}{}
	window := a.cfg.PostPoolSpeedTest.ExemptRecoveryWindow.Value()
	for ip := range pinned {
		_, inActive := activeInPool[ip]
		_, cooling := recovering[ip]
		// Under two-tier standby mode, do not count idle standby IPs as healthy observations.
		if capActive && !inActive && !cooling {
			continue
		}
		key := ip.String()
		st := a.state.PinnedHealth[key]
		if st.WindowStartedAt.IsZero() || now.Sub(st.WindowStartedAt) > window {
			st = PinnedHealthState{WindowStartedAt: now}
		}
		st.Observations++
		if cooling {
			st.CoolingObservations++
		}
		a.state.PinnedHealth[key] = st
		if a.cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled &&
			st.Observations >= a.cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples &&
			float64(st.CoolingObservations)/float64(st.Observations) >= a.cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio {
			evicted[ip] = struct{}{}
		}
	}
	if len(evicted) > 0 {
		removeSet := map[string]struct{}{}
		for ip := range evicted {
			removeSet[ip.String()] = struct{}{}
			delete(a.state.PinnedHealth, ip.String())
			delete(a.pinnedEligible, ip)
			delete(a.pinnedStandbyFails, ip)
			a.removeRecoveryLocked(ip)
		}
		a.cfg.PostPoolSpeedTest.ExemptList = removeAddrsFromList(a.cfg.PostPoolSpeedTest.ExemptList, removeSet)
		a.state.PinnedPool.Evicted += len(evicted)
		a.state.PinnedPool.LastEvicted = addrsMapKeys(evicted)
	}
	a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
	return evicted
}

// promoteStandbyPinned quickly probes standby exempt IPs to fill active pool slots vacated by failures.
func (a *App) promoteStandbyPinned(ctx context.Context, maxPromote int) int {
	a.mu.Lock()
	cfg := a.cfg
	pinLimit := cfg.PostPoolSpeedTest.ExemptMaxPoolSize
	if !cfg.PostPoolSpeedTest.ExemptEnabled || !cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled || pinLimit <= 0 {
		a.mu.Unlock()
		return 0
	}
	configured := a.configuredPinnedExactSetLocked()
	activeSet := make(map[netip.Addr]struct{}, len(a.pool))
	for _, r := range a.pool {
		activeSet[r.IP] = struct{}{}
	}
	coolingSet := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, r := range a.recovery {
		coolingSet[r.IP] = struct{}{}
	}
	totalCap := pinLimit + cfg.PoolSize
	need := totalCap - len(a.pool)
	if maxPromote > 0 && need > maxPromote {
		need = maxPromote
	}
	if need <= 0 {
		a.mu.Unlock()
		return 0
	}
	cands := make([]scanner.Result, 0, len(a.pinnedEligible))
	for ip, res := range a.pinnedEligible {
		if _, ok := configured[ip]; !ok {
			continue
		}
		if _, ok := activeSet[ip]; ok {
			continue
		}
		if _, ok := coolingSet[ip]; ok {
			continue
		}
		cands = append(cands, res)
	}
	a.mu.Unlock()
	if len(cands) == 0 {
		return 0
	}
	sortResults(cands)
	probeCount := min(len(cands), min(need*3, 12))
	cands = cands[:probeCount]

	probeCfg := cfg
	probeCfg.MaxLatency = cfg.PostPoolSpeedTest.ExemptMaxLatency
	probeScanner := scanner.New(probeCfg, a.logger)
	type probeOut struct {
		ip  netip.Addr
		res scanner.Result
		err error
	}
	outCh := make(chan probeOut, len(cands))
	var wg sync.WaitGroup
	sem := make(chan struct{}, min(6, len(cands)))
	for _, c := range cands {
		wg.Add(1)
		go func(ip netip.Addr) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r, err := probeScanner.ProbeWithMode(ctx, ip, cfg.PostPoolSpeedTest.ExemptProbeMode)
			outCh <- probeOut{ip: ip, res: r, err: err}
		}(c.IP)
	}
	wg.Wait()
	close(outCh)

	promoted := 0
	a.mu.Lock()
	for o := range outCh {
		if o.err != nil {
			delete(a.pinnedEligible, o.ip)
			continue
		}
		a.pinnedEligible[o.ip] = o.res
		if a.pinnedStandbyFails != nil {
			delete(a.pinnedStandbyFails, o.ip)
		}
		promoted++
	}
	if promoted > 0 {
		dynamic := a.dynamicPoolLocked()
		pool := a.composeForwardPoolLocked(dynamic)
		a.pool = pool
		a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
		a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
		if len(a.pool) > 0 {
			a.state.Status = "running"
		}
		a.updatePinnedPoolStateLocked(a.configuredPinnedExactSetLocked())
		a.mu.Unlock()
		a.proxy.Update(pool)
		a.logger.Info("已从免测热备库即时补位", "promoted", promoted, "targets", len(pool), "primary_ip", valueOr(a.primaryIP(pool), "暂无"))
		a.saveState()
		return promoted
	}
	a.mu.Unlock()
	return 0
}

// refreshStandbyPinnedPool periodically probes off-pool exempt standby IPs, promotes meaningfully
// faster ones with hysteresis (10ms or 10%), and evicts repeatedly unreachable standby zombies.
func (a *App) refreshStandbyPinnedPool(ctx context.Context) {
	a.mu.Lock()
	cfg := a.cfg
	if !cfg.PostPoolSpeedTest.ExemptEnabled || !cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled ||
		cfg.PostPoolSpeedTest.ExemptMaxPoolSize <= 0 || !cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled {
		a.mu.Unlock()
		return
	}
	configured := a.configuredPinnedExactSetLocked()
	activeSet := make(map[netip.Addr]struct{}, len(a.pool))
	for _, r := range a.pool {
		activeSet[r.IP] = struct{}{}
	}
	coolingSet := make(map[netip.Addr]struct{}, len(a.recovery))
	for _, r := range a.recovery {
		coolingSet[r.IP] = struct{}{}
	}
	candidates := make([]netip.Addr, 0, len(configured))
	for ip := range configured {
		if _, ok := activeSet[ip]; ok {
			continue
		}
		if _, ok := coolingSet[ip]; ok {
			continue
		}
		candidates = append(candidates, ip)
	}
	a.mu.Unlock()
	if len(candidates) == 0 {
		return
	}

	probeCfg := cfg
	probeCfg.MaxLatency = cfg.PostPoolSpeedTest.ExemptMaxLatency
	probeScanner := scanner.New(probeCfg, a.logger)
	type probeItem struct {
		ip  netip.Addr
		res scanner.Result
		err error
	}
	jobs := make(chan netip.Addr)
	results := make(chan probeItem, len(candidates))
	workers := min(max(1, cfg.PostPoolSpeedTest.ExemptLatencyConcurrency), len(candidates))
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				checked, err := probeScanner.ProbeWithMode(ctx, ip, cfg.PostPoolSpeedTest.ExemptProbeMode)
				results <- probeItem{ip: ip, res: checked, err: err}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range candidates {
			select {
			case <-ctx.Done():
				return
			case jobs <- ip:
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()

	passed, failed := 0, 0
	var evicted []string
	var bestStandby scanner.Result
	hasBest := false

	a.mu.Lock()
	if a.pinnedStandbyFails == nil {
		a.pinnedStandbyFails = make(map[netip.Addr]int)
	}
	evictSet := make(map[string]struct{})
	for item := range results {
		if item.err != nil {
			failed++
			delete(a.pinnedEligible, item.ip)
			if cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled {
				a.pinnedStandbyFails[item.ip]++
				if a.pinnedStandbyFails[item.ip] >= standbyEvictFailThreshold {
					evictSet[item.ip.String()] = struct{}{}
					evicted = append(evicted, item.ip.String())
					delete(a.pinnedStandbyFails, item.ip)
					delete(a.state.PinnedHealth, item.ip.String())
				}
			}
			continue
		}
		passed++
		delete(a.pinnedStandbyFails, item.ip)
		a.pinnedEligible[item.ip] = item.res
		if !hasBest || item.res.LatencyMS < bestStandby.LatencyMS {
			bestStandby = item.res
			hasBest = true
		}
	}
	if len(evictSet) > 0 {
		a.cfg.PostPoolSpeedTest.ExemptList = removeAddrsFromList(a.cfg.PostPoolSpeedTest.ExemptList, evictSet)
		a.state.PinnedPool.Evicted += len(evictSet)
		a.state.PinnedPool.LastEvicted = append([]string(nil), evicted...)
	}

	// Check whether to fill empty historical pinned slot or promote a meaningfully faster standby IP (hysteresis: 10ms or 10%).
	configuredNow := a.configuredPinnedExactSetLocked()
	activeDyn := a.dynamicPoolLocked()
	totalCap := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize + a.cfg.PoolSize
	histCap := max(a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize, totalCap-len(activeDyn))
	if histCap > totalCap {
		histCap = totalCap
	}
	activeHistPinned := make([]scanner.Result, 0)
	for _, r := range a.pool {
		if _, ok := configuredNow[r.IP]; ok {
			if _, isRound := a.roundDynamicIPs[r.IP]; !isRound {
				activeHistPinned = append(activeHistPinned, r)
			}
		}
	}
	sortResults(activeHistPinned)
	shouldRecompose := len(activeHistPinned) < histCap && passed > 0
	if !shouldRecompose && hasBest && len(activeHistPinned) > 0 {
		worst := activeHistPinned[len(activeHistPinned)-1]
		if !isSyntheticLatency(worst.LatencyMS) {
			hyst := max(int64(10), worst.LatencyMS/10)
			if bestStandby.LatencyMS+hyst <= worst.LatencyMS {
				shouldRecompose = true
			}
		} else {
			shouldRecompose = true
		}
	}
	var updatedPool []scanner.Result
	promoted := false
	if shouldRecompose {
		prevPool := a.pool
		updatedPool = a.composeForwardPoolLocked(a.dynamicPoolLocked())
		if !sameResultIPs(prevPool, updatedPool) {
			a.pool = updatedPool
			a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
			a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
			if len(a.pool) > 0 {
				a.state.Status = "running"
			}
			promoted = true
		}
	}
	a.updatePinnedPoolStateLocked(configuredNow)
	a.mu.Unlock()

	if len(evicted) > 0 {
		a.logger.Warn("免测热备 IP 连续多轮轮巡失败，已移出免测名单", "evicted", len(evicted), "ips", strings.Join(evicted, ","))
		a.persistPostPoolExemptList()
		if a.hubClient != nil {
			a.reportListsPayload(hubproto.ListsReportPayload{EvictExempt: evicted})
		}
	}
	if promoted {
		a.proxy.Update(updatedPool)
	}
	a.logger.Info("免测热备库低频轮巡完成", "tested", len(candidates), "passed", passed, "failed", failed, "evicted", len(evicted), "promoted", promoted)
	a.saveState()
}

func (a *App) persistPostPoolExemptList() {
	a.mu.Lock()
	exempt := append([]string(nil), a.cfg.PostPoolSpeedTest.ExemptList...)
	a.mu.Unlock()
	if err := a.setConfigKey("post_pool_speed_test_exempt_list", strings.Join(exempt, "\n")); err != nil {
		a.logger.Error("免测速名单写入失败", "error", err)
		return
	}
	if cfg, err := a.loadChannelConfig(); err == nil {
		a.mu.Lock()
		a.cfg = cfg
		a.replaceScannerLocked(cfg)
		a.mu.Unlock()
	}
}

func (a *App) recoverySnapshot() []scanner.Result {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]scanner.Result(nil), a.recovery...)
}

func (a *App) checkRecoveryPool(ctx context.Context) healthStatus {
	a.mu.Lock()
	recovery := append([]scanner.Result(nil), a.recovery...)
	recoveryAt := make(map[netip.Addr]time.Time, len(a.recoveryAt))
	recoveryOK := make(map[netip.Addr]int, len(a.recoveryOK))
	for ip, at := range a.recoveryAt {
		recoveryAt[ip] = at
	}
	for ip, okCount := range a.recoveryOK {
		recoveryOK[ip] = okCount
	}
	cfg := a.cfg
	sc := a.scanner
	a.mu.Unlock()
	if len(recovery) == 0 || sc == nil {
		return healthStatus{allHealthy: true}
	}
	now := time.Now().UTC()
	checkCtx, cancel := context.WithTimeout(ctx, cfg.DialTimeout.Value()*time.Duration(len(recovery)+1))
	defer cancel()
	candidates := make([]scanner.Result, 0, len(recovery))
	for _, result := range recovery {
		if at, ok := recoveryAt[result.IP]; ok && now.Sub(at) < cfg.RecoveryCooldown.Value() {
			continue
		}
		candidates = append(candidates, result)
	}
	recovered := make([]scanner.Result, 0, len(candidates))
	if len(candidates) > 0 {
		type recoveryProbeItem struct {
			base    scanner.Result
			checked scanner.Result
			err     error
		}
		jobs := make(chan scanner.Result)
		probeResults := make(chan recoveryProbeItem, len(candidates))
		workers := configuredConcurrency(cfg.RecoveryConcurrencyEnabled, cfg.RecoveryConcurrency, len(candidates))
		var wg sync.WaitGroup
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for result := range jobs {
					checked, err := sc.ProbeWithMode(checkCtx, result.IP, cfg.RecoveryProbeMode)
					probeResults <- recoveryProbeItem{base: result, checked: checked, err: err}
				}
			}()
		}
		go func() {
			defer close(jobs)
			for _, result := range candidates {
				select {
				case <-checkCtx.Done():
					return
				case jobs <- result:
				}
			}
		}()
		go func() {
			wg.Wait()
			close(probeResults)
		}()
		for item := range probeResults {
			if item.err != nil {
				a.mu.Lock()
				a.recoveryOK[item.base.IP] = 0
				a.mu.Unlock()
				continue
			}
			successes := recoveryOK[item.base.IP] + 1
			a.mu.Lock()
			a.recoveryOK[item.base.IP] = successes
			a.mu.Unlock()
			if successes < a.cfg.RecoverySuccesses {
				continue
			}
			recovered = append(recovered, item.checked)
		}
	}
	if len(recovered) == 0 {
		a.mu.Lock()
		evictedPinned := a.observePinnedCoolingLocked(now)
		a.state.Recovery = targetStatesFromResults(a.recovery, "recovering")
		a.mu.Unlock()
		if len(evictedPinned) > 0 {
			ips := addrsMapKeys(evictedPinned)
			a.logger.Warn("免测速固定 IP 长期停留冷却池，已从免测速名单移除", "evicted", len(ips), "ips", strings.Join(ips, ","))
			a.persistPostPoolExemptList()
			if a.hubClient != nil {
				a.reportListsPayload(hubproto.ListsReportPayload{EvictExempt: ips})
			}
			a.saveState()
		}
		return healthStatus{allHealthy: false, healthyCount: len(recovery)}
	}
	sortResults(recovered)
	a.mu.Lock()
	oldSyncedIPs := append([]string(nil), a.state.DNS.SyncedIPs...)
	oldDesired := a.desiredDNSIPsLocked()
	changed := false
	pinnedSet := a.configuredPinnedExactSetLocked()
	for _, candidate := range recovered {
		poolIndex := -1
		for i, current := range a.pool {
			if current.IP == candidate.IP {
				poolIndex = i
				break
			}
		}
		if poolIndex >= 0 {
			a.pool[poolIndex] = candidate
			a.removeRecoveryLocked(candidate.IP)
			changed = true
			continue
		}
		if _, pinned := pinnedSet[candidate.IP]; pinned {
			a.removeRecoveryLocked(candidate.IP)
			a.pinnedEligible[candidate.IP] = candidate
			if a.pinnedStandbyFails != nil {
				delete(a.pinnedStandbyFails, candidate.IP)
			}
			pinLimit := a.cfg.PostPoolSpeedTest.ExemptMaxPoolSize
			if pinLimit <= 0 {
				a.pool = append(a.pool, candidate)
				changed = true
				continue
			}
			totalCap := pinLimit + a.cfg.PoolSize
			activeDyn := a.dynamicPoolLocked()
			histCap := max(pinLimit, totalCap-len(activeDyn))
			if histCap > totalCap {
				histCap = totalCap
			}
			activeHistPinned := make([]scanner.Result, 0)
			for _, r := range a.pool {
				if _, ok := pinnedSet[r.IP]; ok {
					if _, isRound := a.roundDynamicIPs[r.IP]; !isRound {
						activeHistPinned = append(activeHistPinned, r)
					}
				}
			}
			if len(a.pool) < totalCap || len(activeHistPinned) < histCap {
				a.pool = a.composeForwardPoolLocked(activeDyn)
				changed = true
				continue
			}
			sortResults(activeHistPinned)
			worst := activeHistPinned[len(activeHistPinned)-1]
			hyst := max(int64(10), worst.LatencyMS/10)
			if isSyntheticLatency(worst.LatencyMS) || candidate.LatencyMS+hyst <= worst.LatencyMS {
				a.pool = a.composeForwardPoolLocked(activeDyn)
				changed = true
			} else {
				a.updatePinnedPoolStateLocked(pinnedSet)
			}
			continue
		}
		dynamicPool := a.dynamicPoolLocked()
		if len(dynamicPool) < a.cfg.PoolSize {
			dynamicPool = append(dynamicPool, candidate)
			if a.roundDynamicIPs == nil {
				a.roundDynamicIPs = make(map[netip.Addr]struct{})
			}
			a.roundDynamicIPs[candidate.IP] = struct{}{}
			a.removeRecoveryLocked(candidate.IP)
			a.pool = a.composeForwardPoolLocked(dynamicPool)
			changed = true
			continue
		}
		if len(a.pool) == 0 {
			continue
		}
		sortResults(dynamicPool)
		if len(dynamicPool) == 0 {
			continue
		}
		worst := dynamicPool[len(dynamicPool)-1]
		if candidate.LatencyMS < worst.LatencyMS {
			dynamicPool[len(dynamicPool)-1] = candidate
			if a.roundDynamicIPs != nil {
				delete(a.roundDynamicIPs, worst.IP)
				a.roundDynamicIPs[candidate.IP] = struct{}{}
			}
			a.removeRecoveryLocked(candidate.IP)
			a.addRecoveryLocked(worst)
			a.pool = a.composeForwardPoolLocked(dynamicPool)
			changed = true
		}
	}
	if changed {
		a.pool = a.composeForwardPoolLocked(a.dynamicPoolLocked())
		a.state.Targets = mergeTargetStates(a.pool, a.state.Targets)
		a.state.Recovery = targetStatesFromResults(a.recovery, "recovering")
		a.state.PrimaryIP = valueOr(a.primaryIP(a.pool), "")
		a.state.Status = "running"
	}
	pool := append([]scanner.Result(nil), a.pool...)
	newDesired := a.desiredDNSIPsLocked()
	dnsNeedsSync := changed && !sameStrings(oldDesired, newDesired) && a.shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, newDesired, map[netip.Addr]struct{}{}, time.Now())
	a.mu.Unlock()
	if changed {
		a.proxy.Update(pool)
		a.logger.Info("冷却恢复池 IP 恢复健康并参与排序", "recovered", len(recovered), "targets", len(pool), "primary_ip", valueOr(a.primaryIP(pool), "暂无"))
		a.saveState()
	}
	return healthStatus{allHealthy: !changed, dnsNeedsSync: dnsNeedsSync, healthyCount: len(pool), reordered: changed}
}

func (a *App) removeRecoveryLocked(ip netip.Addr) {
	filtered := a.recovery[:0]
	for _, result := range a.recovery {
		if result.IP != ip {
			filtered = append(filtered, result)
		}
	}
	a.recovery = filtered
	delete(a.recoveryAt, ip)
	delete(a.recoveryOK, ip)
}

func (a *App) desiredDNSIPsLocked() []string {
	if !a.cfg.DNS.Enabled {
		return nil
	}
	ips := make([]string, 0, a.cfg.DNS.SyncCount)
	for _, result := range a.pool {
		ip := result.IP
		if (a.cfg.DNS.RecordType == "A" && ip.Is4()) || (a.cfg.DNS.RecordType == "AAAA" && ip.Is6()) {
			ips = append(ips, ip.String())
		}
		if len(ips) == a.cfg.DNS.SyncCount {
			break
		}
	}
	return ips
}

func (a *App) shouldSyncDNSAfterFinalScanLocked() bool {
	if !a.cfg.DNS.Enabled {
		return false
	}
	desired := a.desiredDNSIPsLocked()
	if len(desired) == 0 {
		return false
	}
	if !a.state.DNS.Synced || len(a.state.DNS.SyncedIPs) == 0 {
		return true
	}
	return !sameStrings(a.state.DNS.SyncedIPs, desired)
}

func (a *App) shouldSyncDNSAfterPoolChangeLocked(oldSyncedIPs, newDesiredIPs []string, removed map[netip.Addr]struct{}, now time.Time) bool {
	if !a.cfg.DNS.Enabled {
		return false
	}
	if len(newDesiredIPs) == 0 {
		return false
	}
	if len(oldSyncedIPs) == 0 || !a.state.DNS.Synced {
		return true
	}
	for _, ip := range oldSyncedIPs {
		parsed, err := netip.ParseAddr(ip)
		if err != nil {
			return true
		}
		if _, drop := removed[parsed]; drop {
			return true
		}
	}
	if sameStrings(oldSyncedIPs, newDesiredIPs) {
		return false
	}
	if !a.cfg.DNS.LatencySyncEnabled {
		return false
	}
	if a.state.DNS.LastSyncedAt == nil {
		return true
	}
	return now.Sub(*a.state.DNS.LastSyncedAt) >= a.cfg.DNS.LatencySyncInterval.Value()
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func syncedIPRemoved(syncedIPs []string, removed map[netip.Addr]struct{}) bool {
	for _, ip := range syncedIPs {
		parsed, err := netip.ParseAddr(ip)
		if err != nil {
			return true
		}
		if _, ok := removed[parsed]; ok {
			return true
		}
	}
	return false
}

func (a *App) primaryIP(pool []scanner.Result) string {
	if len(pool) == 0 {
		return ""
	}
	return pool[0].IP.String()
}

func (a *App) syncDNS(ctx context.Context) {
	a.mu.Lock()
	dnsCfg := a.cfg.DNS
	dnsClient := a.dns
	pool := append([]scanner.Result(nil), a.pool...)
	if !dnsCfg.Enabled || dnsClient == nil {
		a.mu.Unlock()
		return
	}
	a.state.DNS.Synced = false
	a.state.DNS.LastError = "同步中"
	a.mu.Unlock()
	a.saveState()

	ips := make([]netip.Addr, 0, len(pool))
	for _, result := range pool {
		ips = append(ips, result.IP)
	}
	err := dnsClient.Sync(ctx, ips)
	a.mu.Lock()
	if err != nil {
		a.state.DNS.Synced = false
		a.state.DNS.LastError = err.Error()
	} else {
		syncedAt := time.Now().UTC()
		a.state.DNS.Synced = true
		a.state.DNS.LastError = ""
		a.state.DNS.LastSyncedAt = &syncedAt
		a.state.DNS.SyncedIPs = nil
		for i := 0; i < min(dnsCfg.SyncCount, len(ips)); i++ {
			a.state.DNS.SyncedIPs = append(a.state.DNS.SyncedIPs, ips[i].String())
		}
	}
	a.mu.Unlock()
	a.saveState()
	if err != nil {
		a.logger.Error("Cloudflare DNS 同步失败，转发服务继续运行", "error", err)
	} else {
		a.logger.Info("Cloudflare DNS 同步完成", "record", dnsCfg.RecordName, "count", min(dnsCfg.SyncCount, len(ips)))
	}
}

func (a *App) setStatus(status string) {
	a.mu.Lock()
	a.state.Status = status
	a.mu.Unlock()
	a.saveState()
}

func (a *App) saveState() {
	a.mu.Lock()
	stateFile := a.cfg.StateFile
	if stateFile == "" {
		a.mu.Unlock()
		return
	}
	a.state.UpdatedAt = time.Now().UTC()
	if a.proxy != nil {
		st := a.proxy.Stats()
		a.state.ProxyStats = &st
	}
	data, err := json.MarshalIndent(a.state, "", "  ")
	a.mu.Unlock()
	if err != nil {
		a.logger.Warn("状态序列化失败", "error", err)
		return
	}
	if err := writeState(stateFile, data); err != nil {
		a.logger.Warn("状态文件保存失败", "error", err)
	}
	a.broadcastState()
}

func (a *App) broadcastState() {
	a.eventMu.Lock()
	a.eventSeq++
	a.eventCond.Broadcast()
	a.eventMu.Unlock()
	if a.parent != nil {
		a.notifyParentBroadcast()
	}
}

func (a *App) waitStateChange(ctx context.Context, last uint64) uint64 {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	done := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			a.eventMu.Lock()
			a.eventCond.Broadcast()
			a.eventMu.Unlock()
		case <-done:
		}
	}()
	defer close(done)
	for a.eventSeq == last && ctx.Err() == nil {
		a.eventCond.Wait()
	}
	return a.eventSeq
}

func (a *App) stateSequence() uint64 {
	a.eventMu.Lock()
	defer a.eventMu.Unlock()
	return a.eventSeq
}

func writeState(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".state-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err = tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Chmod(0640); err != nil {
		tmp.Close()
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func ReadState(path string) (RuntimeState, error) {
	var state RuntimeState
	data, err := os.ReadFile(path)
	if err != nil {
		return state, err
	}
	err = json.Unmarshal(data, &state)
	return state, err
}

func PrintStatus(w io.Writer, cfg config.Config) {
	fmt.Fprintf(w, "监听地址        : %s\n", cfg.Listen)
	fmt.Fprintf(w, "延迟上限        : %s（超过该值不优选）\n", cfg.MaxLatency.Value())
	fmt.Fprintf(w, "探测并发        : TCP 初筛 %d，扫描复筛 %d，健康检查 %s，冷却恢复 %s\n", cfg.Concurrency, cfg.ScanProbeConcurrency, concurrencyStatusText(cfg.HealthConcurrencyEnabled, cfg.HealthConcurrency), concurrencyStatusText(cfg.RecoveryConcurrencyEnabled, cfg.RecoveryConcurrency))
	if cfg.ScanIntervalEnabled {
		fmt.Fprintf(w, "定时重选        : 已启用，每 %s\n", cfg.ScanInterval.Value())
	} else {
		fmt.Fprintln(w, "定时重选        : 未启用")
	}
	fmt.Fprintf(w, "延迟监控        : 每 %s 重新排序转发池\n", cfg.LatencyMonitorInterval.Value())
	if cfg.AvailabilityCheckEnabled {
		fmt.Fprintf(w, "可用性验证      : 已启用，%s，期望 HTTP %d\n", cfg.CheckURL, cfg.ExpectedStatus)
	} else {
		fmt.Fprintln(w, "可用性验证      : 未启用")
	}
	if cfg.SpeedTest.Enabled {
		fmt.Fprintf(w, "测速筛选        : ≥ %.2f MB/s，最多测试 %d 个候选，并发 %d\n", cfg.SpeedTest.MinMBps, cfg.SpeedTest.MaxCandidates, cfg.SpeedTest.Concurrency)
	} else {
		fmt.Fprintln(w, "测速筛选        : 未启用")
	}
	if cfg.PostPoolSpeedTest.Enabled {
		fmt.Fprintf(w, "入池后测速      : ≥ %.2f MB/s，单 IP %s，自动黑名单 %s，免测 %d 个，不免测 %d 个\n", cfg.PostPoolSpeedTest.MinMBps, cfg.PostPoolSpeedTest.Timeout.Value(), boolLabel(cfg.PostPoolSpeedTest.AutoBlacklist), len(cfg.PostPoolSpeedTest.ExemptList), len(cfg.PostPoolSpeedTest.ForceTestList))
	} else {
		fmt.Fprintln(w, "入池后测速      : 未启用")
	}
	fmt.Fprintf(w, "免测速功能      : %s（名单保留 %d 个）\n", boolLabel(cfg.PostPoolSpeedTest.ExemptEnabled), len(cfg.PostPoolSpeedTest.ExemptList))
	if cfg.PostPoolSpeedTest.ExemptEnabled && cfg.PostPoolSpeedTest.ExemptDirectPoolEnabled {
		latencyFilter := "未启用"
		if cfg.PostPoolSpeedTest.ExemptLatencyFilterEnabled {
			latencyFilter = fmt.Sprintf("≤ %s，%s，并发 %d", cfg.PostPoolSpeedTest.ExemptMaxLatency.Value(), cfg.PostPoolSpeedTest.ExemptProbeMode, cfg.PostPoolSpeedTest.ExemptLatencyConcurrency)
		}
		capDesc := "不限"
		if cfg.PostPoolSpeedTest.ExemptMaxPoolSize > 0 {
			capDesc = fmt.Sprintf("上限 %d + 动态目标 %d = 总上限 %d", cfg.PostPoolSpeedTest.ExemptMaxPoolSize, cfg.PoolSize, cfg.PostPoolSpeedTest.ExemptMaxPoolSize+cfg.PoolSize)
		}
		fmt.Fprintf(w, "固定免测速池    : 已启用（%s），入池延迟筛选 %s；冷却淘汰 %s，窗口 %s，占比 %.0f%%，样本 %d\n", capDesc, latencyFilter, boolLabel(cfg.PostPoolSpeedTest.ExemptRecoveryEvictEnabled), cfg.PostPoolSpeedTest.ExemptRecoveryWindow.Value(), cfg.PostPoolSpeedTest.ExemptRecoveryMaxRatio*100, cfg.PostPoolSpeedTest.ExemptRecoveryMinSamples)
	} else {
		fmt.Fprintln(w, "固定免测速池    : 未启用")
	}
	if cfg.BlacklistSpeedTest.Enabled {
		fmt.Fprintf(w, "黑名单测速      : 已启用，每 %s，并发 %d，单 IP %s\n", cfg.BlacklistSpeedTest.Interval.Value(), cfg.BlacklistSpeedTest.Concurrency, cfg.BlacklistSpeedTest.Timeout.Value())
	} else {
		fmt.Fprintln(w, "黑名单测速      : 未启用")
	}
	fmt.Fprintf(w, "重选阈值        : 健康 IP 少于 %d 个时整池重选\n", cfg.MinHealthyCount)
	if cfg.Update.CheckEnabled {
		fmt.Fprintf(w, "更新检查        : 已启用，每 %s\n", cfg.Update.CheckInterval.Value())
	} else {
		fmt.Fprintln(w, "更新检查        : 未启用")
	}
	if cfg.Update.AutoUpdateEnabled {
		fmt.Fprintln(w, "后台自动更新    : 已启用")
	} else {
		fmt.Fprintln(w, "后台自动更新    : 未启用")
	}
	if cfg.Web.Enabled {
		fmt.Fprintf(w, "Web 管理面板    : 已启用，监听 %s\n", cfg.Web.Listen)
	} else {
		fmt.Fprintln(w, "Web 管理面板    : 未启用")
	}
	if cfg.Shodan.Enabled {
		fmt.Fprintln(w, "Shodan IP Panel : 已启用")
	} else {
		fmt.Fprintln(w, "Shodan IP Panel : 未启用")
	}
	state, err := ReadState(cfg.StateFile)
	if err != nil {
		fmt.Fprintln(w, "运行状态        : 尚无状态数据")
		fmt.Fprintln(w, "扫描状态        : 尚未完成")
		if cfg.DNS.Enabled {
			fmt.Fprintf(w, "DNS 解析        : 等待同步 → %s\n", cfg.DNS.RecordName)
		} else {
			fmt.Fprintln(w, "DNS 解析        : 未启用")
		}
		return
	}
	if state.DailyScan.Date != "" {
		fmt.Fprintf(w, "今日扫描        : %s 已触发 %d 次\n", state.DailyScan.Date, state.DailyScan.Count)
	}
	if state.Update.LastCheckedAt != nil {
		if state.Update.UpdateAvailable {
			fmt.Fprintf(w, "版本更新        : 发现新版本 %s（当前 %s）\n", valueOr(state.Update.LatestVersion, "未知"), valueOr(state.Update.CurrentVersion, "未知"))
			if state.Update.ReleaseURL != "" {
				fmt.Fprintf(w, "更新地址        : %s\n", state.Update.ReleaseURL)
			}
		} else if state.Update.LastError != "" {
			fmt.Fprintf(w, "版本更新        : 检查失败：%s\n", state.Update.LastError)
		} else {
			fmt.Fprintf(w, "版本更新        : 已是最新（%s）\n", valueOr(state.Update.CurrentVersion, "未知"))
		}
	}
	fmt.Fprintf(w, "运行状态        : %s\n", statusText(state.Status))
	if state.Scan.InProgress {
		fmt.Fprintln(w, "扫描状态        : 扫描中")
	} else if state.Scan.Completed {
		fmt.Fprintln(w, "扫描状态        : 已完成")
	} else {
		fmt.Fprintln(w, "扫描状态        : 未完成")
	}
	if state.Scan.LastError != "" {
		fmt.Fprintf(w, "扫描错误        : %s\n", state.Scan.LastError)
	}
	if cfg.PostPoolSpeedTest.Enabled {
		fmt.Fprintf(w, "测速状态        : %s\n", postPoolSpeedStatusText(state.PostPoolSpeed))
	}
	if cfg.Proxy.HedgeEnabled {
		delayDesc := "自适应"
		if cfg.Proxy.HedgeDelayMS > 0 {
			delayDesc = fmt.Sprintf("%dms", cfg.Proxy.HedgeDelayMS)
		}
		if state.ProxyStats != nil {
			fmt.Fprintf(w, "转发抢跑统计    : 已启用（延迟 %s · 并发 %d · 总拨号 %d · 触发抢跑 %d · 抢跑胜出 %d）\n",
				delayDesc, cfg.Proxy.HedgeWidth, state.ProxyStats.TotalDials, state.ProxyStats.HedgeStarted, state.ProxyStats.HedgeWins)
		} else {
			fmt.Fprintf(w, "转发抢跑统计    : 已启用（延迟 %s · 并发 %d）\n", delayDesc, cfg.Proxy.HedgeWidth)
		}
	} else {
		fmt.Fprintln(w, "转发抢跑统计    : 已关闭")
	}
	fmt.Fprintf(w, "当前最优 IP     : %s\n", valueOr(state.PrimaryIP, "暂无"))
	if len(state.Targets) == 0 {
		fmt.Fprintln(w, "优选 IP 状态    : 暂无")
	} else {
		fmt.Fprintln(w, "优选 IP 状态    :")
		for i, target := range state.Targets {
			extra := ""
			if target.Status == "healthy" && (target.HandshakeMS > 0 || target.JitterMS > 0 || target.ScoreMS > 0) {
				parts := make([]string, 0, 3)
				if target.HandshakeMS > 0 {
					parts = append(parts, fmt.Sprintf("握手 %dms", target.HandshakeMS))
				}
				if target.JitterMS > 0 {
					parts = append(parts, fmt.Sprintf("抖动 %dms", target.JitterMS))
				}
				if target.ScoreMS > 0 {
					parts = append(parts, fmt.Sprintf("评分 %d", target.ScoreMS))
				}
				extra = "  (" + strings.Join(parts, " · ") + ")"
			}
			fmt.Fprintf(w, "  %2d. %-39s %6s %8s %-8s %s%s\n", i+1, target.IP, latencyText(target.LatencyMS), speedText(target.SpeedMBps), valueOr(target.Colo, "-"), statusText(target.Status), extra)
		}
	}
	if !cfg.DNS.Enabled {
		fmt.Fprintln(w, "DNS 解析        : 未启用")
	} else if state.DNS.Synced {
		fmt.Fprintf(w, "DNS 解析        : 已同步 → %s (%s)\n", cfg.DNS.RecordName, valueOr(join(state.DNS.SyncedIPs), "无 IP"))
		if cfg.DNS.LatencySyncEnabled {
			fmt.Fprintf(w, "DNS 延迟同步    : 已启用，冷却时间 %s\n", cfg.DNS.LatencySyncInterval.Value())
		} else {
			fmt.Fprintln(w, "DNS 延迟同步    : 未启用")
		}
	} else {
		fmt.Fprintf(w, "DNS 解析        : 未同步 → %s\n", cfg.DNS.RecordName)
		if cfg.DNS.LatencySyncEnabled {
			fmt.Fprintf(w, "DNS 延迟同步    : 已启用，冷却时间 %s\n", cfg.DNS.LatencySyncInterval.Value())
		} else {
			fmt.Fprintln(w, "DNS 延迟同步    : 未启用")
		}
		if state.DNS.LastError != "" {
			fmt.Fprintf(w, "DNS 错误        : %s\n", state.DNS.LastError)
		}
	}
}

func postPoolSpeedStatusText(speed PostPoolSpeedState) string {
	if speed.InProgress {
		if speed.Total > 0 {
			if speed.CurrentIP != "" {
				return fmt.Sprintf("测速中 %d/%d，当前 %s，跳过 %d，已剔除 %d", speed.Checked, speed.Total, speed.CurrentIP, speed.Skipped, speed.Removed)
			}
			return fmt.Sprintf("测速中 %d/%d，跳过 %d，已剔除 %d", speed.Checked, speed.Total, speed.Skipped, speed.Removed)
		}
		return "测速中"
	}
	if speed.LastError != "" && !speed.Completed {
		return "已中断：" + speed.LastError
	}
	if speed.Completed {
		return fmt.Sprintf("已完成，检测 %d 个，跳过 %d 个，剔除 %d 个", speed.Checked, speed.Skipped, speed.Removed)
	}
	return "等待"
}

func statusText(value string) string {
	text := map[string]string{"starting": "启动中", "scanning": "扫描中", "running": "运行中", "degraded": "降级运行", "error": "错误", "stopped": "已停止", "healthy": "健康", "unhealthy": "异常", "checking": "检测中", "recovering": "恢复中"}[value]
	return valueOr(text, valueOr(value, "未知"))
}

func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}

func speedText(value float64) string {
	if value <= 0 {
		return "-"
	}
	return fmt.Sprintf("%.2fMB/s", value)
}

func latencyText(value int64) string {
	if value <= 0 || isSyntheticLatency(value) {
		return "-"
	}
	return fmt.Sprintf("%dms", value)
}

func concurrencyStatusText(enabled bool, value int) string {
	if !enabled {
		return "串行"
	}
	return fmt.Sprintf("%d", value)
}

func join(values []string) string {
	result := ""
	for _, value := range values {
		if result != "" {
			result += ", "
		}
		result += value
	}
	return result
}
