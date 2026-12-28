package app

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/cloudflare"
	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/proxy"
	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

// ChannelSummary captures the lightweight status of a single CDN channel for Web UI tabs & hub push.
type ChannelSummary struct {
	Channel        string `json:"channel"`
	DisplayName    string `json:"display_name"`
	Enabled        bool   `json:"enabled"`
	Running        bool   `json:"running"`
	Listen         string `json:"listen"`
	Status         string `json:"status"`
	PrimaryIP      string `json:"primary_ip,omitempty"`
	PrimaryColo    string `json:"primary_colo,omitempty"`
	PrimaryMS      int64  `json:"primary_latency_ms,omitempty"`
	PoolSize       int    `json:"pool_size"`
	HealthyCount   int    `json:"healthy_count"`
	ScanInProgress bool   `json:"scan_in_progress"`
	ScanPaused     bool   `json:"scan_paused"`
	ProxyEnabled   bool   `json:"proxy_enabled"`
	DNSEnabled     bool   `json:"dns_enabled"`
	DNSRecordName  string `json:"dns_record_name,omitempty"`
	DNSSynced      bool   `json:"dns_synced"`
}

func (a *App) channelIDName() string {
	if a.channelID == "" {
		return hubproto.ProviderCloudflare
	}
	return hubproto.NormalizeProvider(a.channelID)
}

func (a *App) rootApp() *App {
	if a.parent != nil {
		return a.parent
	}
	return a
}

// channel returns the *App engine managing channel ch (defaulting to cloudflare).
func (a *App) channel(ch string) *App {
	root := a.rootApp()
	p := hubproto.NormalizeProvider(ch)
	if p == hubproto.ProviderCloudflare {
		return root
	}
	root.channelsMu.Lock()
	defer root.channelsMu.Unlock()
	if child, ok := root.channels[p]; ok && child != nil {
		return child
	}
	return root
}

// allChannelApps returns all channel engines in canonical provider order.
func (a *App) allChannelApps() []*App {
	root := a.rootApp()
	out := make([]*App, 0, len(hubproto.AllProviders))
	out = append(out, root)
	root.channelsMu.Lock()
	for _, ch := range []string{hubproto.ProviderCloudFront, hubproto.ProviderGcore} {
		if child := root.channels[ch]; child != nil {
			out = append(out, child)
		}
	}
	root.channelsMu.Unlock()
	return out
}

// SetLogHub attaches the process-level ChannelLogHub for Web UI SSE & WS streaming.
func (a *App) SetLogHub(hub *ChannelLogHub) {
	root := a.rootApp()
	root.logHub = hub
	root.channelsMu.Lock()
	for _, ch := range root.channels {
		if ch != nil {
			ch.logHub = hub
		}
	}
	root.channelsMu.Unlock()
}

func newSecondaryChannel(parent *App, ch string, masterCfg config.Config) *App {
	p := hubproto.NormalizeProvider(ch)
	view := masterCfg.ChannelView(p)
	var chLogger *slog.Logger
	if parent.sysLogger != nil {
		chLogger = parent.sysLogger.With("channel", p)
	} else if parent.logger != nil {
		chLogger = parent.logger.With("channel", p)
	}
	state := RuntimeState{
		Status:     "stopped",
		Listen:     view.Listen,
		MaxLatency: view.MaxLatency.Value().String(),
		DNS:        DNSState{Enabled: view.DNS.Enabled, RecordName: view.DNS.RecordName},
		Update:     UpdateState{CurrentVersion: parent.version},
	}
	if prev, err := ReadState(view.StateFile); err == nil {
		today := time.Now().Format("2006-01-02")
		if prev.DailyScan.Date == today {
			state.DailyScan = prev.DailyScan
		}
		state.PinnedHealth = prev.PinnedHealth
	}
	if state.PinnedHealth == nil {
		state.PinnedHealth = map[string]PinnedHealthState{}
	}
	child := &App{
		parent:             parent,
		isSecondary:        true,
		channelID:          p,
		speedSem:           parent.speedSem,
		sysLogger:          parent.sysLogger,
		logHub:             parent.logHub,
		cfg:                view,
		logger:             chLogger,
		scanner:            scanner.New(view, chLogger),
		proxy:              proxy.New(view.Listen, view.TargetPort, view.DialTimeout.Value(), chLogger),
		dns:                cloudflare.New(view.DNS),
		hubClient:          parent.hubClient,
		version:            parent.version,
		configPath:         parent.configPath,
		recoveryAt:         make(map[netip.Addr]time.Time),
		recoveryOK:         make(map[netip.Addr]int),
		failures:           make(map[netip.Addr]int),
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
		state:              state,
	}
	child.eventCond = sync.NewCond(&child.eventMu)
	child.proxy.UpdateOptions(proxyOptionsFromConfig(view))
	child.proxy.SetDialObserver(child.onProxyDialEvent)
	if !masterCfg.ChannelEnabled(p) {
		child.state.Status = "disabled"
	}
	return child
}

// acquireSpeedSlot serializes bandwidth-heavy download speed tests across all channels.
func (a *App) acquireSpeedSlot(ctx context.Context) (func(), error) {
	sem := a.speedSem
	if sem == nil {
		return func() {}, nil
	}
	select {
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	case <-ctx.Done():
		return func() {}, ctx.Err()
	}
}

func (a *App) replaceDNSLocked(cfg config.Config) {
	old := a.cfg.DNS
	a.dns = cloudflare.New(cfg.DNS)
	a.state.DNS.Enabled = cfg.DNS.Enabled
	a.state.DNS.RecordName = cfg.DNS.RecordName
	if old.ZoneID != cfg.DNS.ZoneID ||
		old.RecordName != cfg.DNS.RecordName ||
		old.RecordType != cfg.DNS.RecordType ||
		old.SyncCount != cfg.DNS.SyncCount ||
		!cfg.DNS.Enabled {
		a.state.DNS.Synced = false
		a.state.DNS.SyncedIPs = nil
		a.state.DNS.LastError = ""
		a.state.DNS.LastSyncedAt = nil
	}
}

// syncNodeHubToChannels propagates shared NodeHub settings to all secondary channels
// while preserving each channel's own SelectedProfiles and refreshing scanners.
func (a *App) syncNodeHubToChannels(nh config.NodeHubConfig) {
	root := a.rootApp()
	root.mu.Lock()
	root.replaceScannerLocked(root.cfg)
	root.mu.Unlock()

	root.channelsMu.Lock()
	children := make([]*App, 0, len(root.channels))
	for _, chApp := range root.channels {
		if chApp != nil {
			children = append(children, chApp)
		}
	}
	root.channelsMu.Unlock()

	for _, chApp := range children {
		chApp.mu.Lock()
		savedSelected := append([]string(nil), chApp.cfg.NodeHub.SelectedProfiles...)
		chNH := nh
		chNH.SelectedProfiles = savedSelected
		chApp.cfg.NodeHub = chNH
		chApp.replaceScannerLocked(chApp.cfg)
		chApp.mu.Unlock()
	}
}

func (a *App) saveMasterConfigLocked() config.Config {
	root := a.rootApp()
	if a.isSecondary {
		root.mu.Lock()
		master := root.cfg
		master.SetChannelFromView(a.channelIDName(), a.cfg)
		root.cfg = master
		root.mu.Unlock()
		return master
	}
	return a.cfg
}

// startChannelRuntime launches a channel's TCP proxy and background maintenance loop if not already running.
func (a *App) startChannelRuntime(parentCtx context.Context, stagger time.Duration) error {
	a.mu.Lock()
	if a.chanRunning {
		a.mu.Unlock()
		return nil
	}
	chCtx, cancel := context.WithCancel(parentCtx)
	a.chanCancel = cancel
	a.chanRunning = true
	a.runCtx = chCtx
	listen := a.cfg.Listen
	targetPort := a.cfg.TargetPort
	timeout := a.cfg.DialTimeout.Value()
	opts := proxyOptionsFromConfig(a.cfg)
	pool := append([]scanner.Result(nil), a.pool...)
	a.proxy = proxy.New(listen, targetPort, timeout, a.logger)
	a.proxy.UpdateOptions(opts)
	a.proxy.SetDialObserver(a.onProxyDialEvent)
	if len(pool) > 0 {
		a.proxy.Update(pool)
	}
	a.state.Listen = listen
	a.state.Status = "starting"
	proxyRef := a.proxy
	a.mu.Unlock()
	a.saveState()

	ready := make(chan error, 1)
	go func() {
		err := proxyRef.Serve(chCtx, ready)
		a.mu.Lock()
		if a.proxy == proxyRef {
			a.chanRunning = false
			if a.state.Status != "disabled" && err != nil && chCtx.Err() == nil {
				a.state.Status = "error"
				a.logger.Error("通道转发服务异常退出", "error", err)
			}
		}
		a.mu.Unlock()
		a.saveState()
	}()
	if err := <-ready; err != nil {
		cancel()
		a.mu.Lock()
		a.chanRunning = false
		a.chanCancel = nil
		a.state.Status = "error"
		a.mu.Unlock()
		a.saveState()
		return err
	}

	go func() {
		if stagger > 0 {
			t := time.NewTimer(stagger)
			select {
			case <-t.C:
			case <-chCtx.Done():
				t.Stop()
				return
			}
		}
		if err := a.rescan(chCtx, "startup"); err != nil {
			if chCtx.Err() != nil || errors.Is(err, errScanInProgress) || errors.Is(err, errScanPaused) {
				return
			}
			a.logger.Error("通道初始扫描失败，服务保持运行并将在后台重试", "error", err, "retry_after", a.cfg.HealthInterval.Value())
		}
	}()
	go a.maintain(chCtx)
	return nil
}

// stopChannelRuntime stops a channel's TCP proxy and background maintenance loop.
func (a *App) stopChannelRuntime(status string) {
	a.mu.Lock()
	cancel := a.chanCancel
	a.chanCancel = nil
	a.chanRunning = false
	if status != "" {
		a.state.Status = status
	}
	a.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	a.saveState()
}

// applyChannelEnabled toggles a channel on/off live without restarting the process.
func (a *App) applyChannelEnabled(ch string, enabled bool) error {
	root := a.rootApp()
	p := hubproto.NormalizeProvider(ch)
	target := root.channel(p)

	root.configFileMu.Lock()
	root.mu.Lock()
	master := root.cfg
	parentCtx := root.processCtx
	if parentCtx == nil {
		parentCtx = root.runCtx
	}
	cfgPath := root.configPath
	root.mu.Unlock()

	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			master = diskCfg
		}
	}
	master.SetChannelEnabled(p, enabled)

	if cfgPath != "" {
		if err := config.Save(cfgPath, master); err != nil {
			root.configFileMu.Unlock()
			return err
		}
	}
	root.mu.Lock()
	if master.NodeHub.NodeToken == "" && root.cfg.NodeHub.NodeToken != "" {
		master.NodeHub.NodeToken = root.cfg.NodeHub.NodeToken
	}
	root.cfg = master
	root.mu.Unlock()
	root.configFileMu.Unlock()

	if enabled {
		if parentCtx != nil && parentCtx.Err() == nil {
			if err := target.startChannelRuntime(parentCtx, 0); err != nil {
				return err
			}
		}
	} else {
		target.stopChannelRuntime("disabled")
	}
	if root.hubClient != nil {
		root.hubClient.NotifyProfileUpdate()
	}
	root.broadcastState()
	return nil
}

// restartChannelProxy recreates a running channel's listener when listen/target_port changes.
func (a *App) restartChannelProxy() error {
	root := a.rootApp()
	root.mu.Lock()
	parentCtx := root.processCtx
	if parentCtx == nil {
		parentCtx = root.runCtx
	}
	root.mu.Unlock()
	if parentCtx == nil || parentCtx.Err() != nil {
		return nil
	}
	a.mu.Lock()
	wasRunning := a.chanRunning
	a.mu.Unlock()
	if !wasRunning {
		return nil
	}
	a.stopChannelRuntime("starting")
	time.Sleep(80 * time.Millisecond)
	return a.startChannelRuntime(parentCtx, 0)
}

func (a *App) channelSummarySnapshot() ChannelSummary {
	ch := a.channelIDName()
	root := a.rootApp()
	root.mu.Lock()
	enabled := root.cfg.ChannelEnabled(ch)
	root.mu.Unlock()

	a.mu.Lock()
	defer a.mu.Unlock()
	s := ChannelSummary{
		Channel:        ch,
		DisplayName:    hubproto.ProviderDisplayName(ch),
		Enabled:        enabled,
		Running:        a.chanRunning,
		Listen:         a.cfg.Listen,
		Status:         a.state.Status,
		PrimaryIP:      a.state.PrimaryIP,
		PoolSize:       len(a.pool),
		ScanInProgress: a.state.Scan.InProgress,
		ScanPaused:     a.scanPaused,
		ProxyEnabled:   a.proxy != nil && a.proxy.Enabled(),
		DNSEnabled:     a.cfg.DNS.Enabled,
		DNSRecordName:  a.cfg.DNS.RecordName,
		DNSSynced:      a.state.DNS.Synced,
	}
	for _, t := range a.state.Targets {
		if t.Status == "healthy" {
			s.HealthyCount++
		}
		if t.IP.String() == s.PrimaryIP {
			s.PrimaryMS = t.LatencyMS
			s.PrimaryColo = t.Colo
		}
	}
	return s
}

func (a *App) channelsSummarySlice() []ChannelSummary {
	apps := a.allChannelApps()
	out := make([]ChannelSummary, 0, len(apps))
	for _, chApp := range apps {
		out = append(out, chApp.channelSummarySnapshot())
	}
	return out
}

func (a *App) channelsSummaryJSONMap() map[string]json.RawMessage {
	out := make(map[string]json.RawMessage)
	for _, s := range a.channelsSummarySlice() {
		if b, err := json.Marshal(s); err == nil {
			out[s.Channel] = b
		}
	}
	return out
}

// testChannelSpeedURL runs a bounded 64 KiB diagnostic check of rawURL via channel ch.
func (a *App) testChannelSpeedURL(ctx context.Context, rawURL string) scanner.SpeedURLCheckResult {
	a.mu.Lock()
	sc := a.scanner
	var sampleIP netip.Addr
	if len(a.pool) > 0 {
		sampleIP = a.pool[0].IP
	}
	a.mu.Unlock()
	if sc == nil {
		return scanner.SpeedURLCheckResult{URL: strings.TrimSpace(rawURL), Provider: a.channelIDName(), Error: "扫描器尚未初始化"}
	}
	return sc.TestSpeedURL(ctx, rawURL, sampleIP)
}

func (a *App) syncDNSNow(ctx context.Context) error {
	a.mu.Lock()
	enabled := a.cfg.DNS.Enabled
	a.mu.Unlock()
	if !enabled {
		return errors.New("当前通道未启用 Cloudflare DNS 同步")
	}
	a.syncDNS(ctx)
	a.mu.Lock()
	lastErr := a.state.DNS.LastError
	a.mu.Unlock()
	if lastErr != "" {
		return errors.New(lastErr)
	}
	return nil
}

// persistChannelConfigToDisk persists edits to channel ch inside master config.json.
func (a *App) persistChannelConfigToDisk(ch string, view config.Config) error {
	root := a.rootApp()
	p := hubproto.NormalizeProvider(ch)

	root.configFileMu.Lock()
	defer root.configFileMu.Unlock()

	root.mu.Lock()
	master := root.cfg
	cfgPath := root.configPath
	root.mu.Unlock()

	if cfgPath != "" {
		if diskCfg, err := config.Load(cfgPath); err == nil {
			master = diskCfg
		}
	}
	master.SetChannelFromView(p, view)
	if err := master.Validate(); err != nil {
		return err
	}
	if cfgPath != "" {
		if err := config.Save(cfgPath, master); err != nil {
			return err
		}
	}
	root.mu.Lock()
	if master.NodeHub.NodeToken == "" && root.cfg.NodeHub.NodeToken != "" {
		master.NodeHub.NodeToken = root.cfg.NodeHub.NodeToken
	}
	root.cfg = master
	root.mu.Unlock()
	return nil
}

// initSecondaryChannels ensures cloudfront and gcore child *App engines exist on root.
func (a *App) initSecondaryChannels() {
	if a.isSecondary {
		return
	}
	a.cfg.EnsureChannels()
	if a.speedSem == nil {
		a.speedSem = make(chan struct{}, 1)
	}
	if a.channels == nil {
		a.channels = make(map[string]*App)
	}
	for _, ch := range []string{hubproto.ProviderCloudFront, hubproto.ProviderGcore} {
		if a.channels[ch] == nil {
			a.channels[ch] = newSecondaryChannel(a, ch, a.cfg)
		}
	}
	_ = filepath.Clean
}

// notifyParentBroadcast wakes root SSE subscribers whenever a secondary channel updates state.
func (a *App) notifyParentBroadcast() {
	if a.parent != nil {
		a.parent.broadcastState()
	}
}

// setConfigKey persists a single key/value update targeting this channel.
func (a *App) setConfigKey(key, value string) error {
	if a.configPath == "" {
		return nil
	}
	root := a.rootApp()
	root.configFileMu.Lock()
	defer root.configFileMu.Unlock()

	var err error
	if a.isSecondary {
		err = config.SetChannelKey(a.configPath, a.channelIDName(), key, value)
	} else {
		err = config.Set(a.configPath, key, value)
	}
	if err != nil {
		return err
	}
	if master, loadErr := config.Load(root.configPath); loadErr == nil {
		root.mu.Lock()
		root.cfg.Channels = master.Channels
		root.cfg.CloudflareEnabled = master.CloudflareEnabled
		root.mu.Unlock()
	}
	return nil
}

// loadChannelConfig loads master config.json and overlays this channel's view
// so secondary channels never overwrite their StateFile/DNS/IPSources/CheckURL with cloudflare,
// while root preserves Channels and CloudflareEnabled.
func (a *App) loadChannelConfig() (config.Config, error) {
	cfg, err := config.Load(a.configPath)
	if err != nil {
		return cfg, err
	}
	if !a.isSecondary {
		return cfg, nil
	}
	return cfg.ChannelView(a.channelIDName()), nil
}

// reportListsPayload reports list changes tagged with this channel to the management server.
func (a *App) reportListsPayload(rep hubproto.ListsReportPayload) {
	if a.hubClient == nil {
		return
	}
	rep.Channel = a.channelIDName()
	a.hubClient.ReportPayload(rep)
}
