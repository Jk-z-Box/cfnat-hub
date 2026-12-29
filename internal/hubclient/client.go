package hubclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hostnet"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/netutil"
	"github.com/Jk-z-Box/cfnat-hub/internal/nodeota"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/gorilla/websocket"
)

const (
	pingInterval = 25 * time.Second
	pongWait     = 75 * time.Second
	writeWait    = 10 * time.Second
)

const otaSuccessDisplayTTL = 3 * time.Minute

var nonSlugRe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func profileSlug(name string) string {
	s := strings.Trim(nonSlugRe.ReplaceAllString(strings.TrimSpace(name), "-"), "-")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "default"
	}
	return s
}

// SyncState tracks the last 3-list state pushed by the server so local vs remote entries stay loop-free.
type SyncState struct {
	LastRegionKey           string               `json:"last_region_key"`
	Version                 int64                `json:"version"`
	LastRegionPolicyVersion int64                `json:"last_region_policy_version,omitempty"`
	RemoteBlacklist         []string             `json:"remote_blacklist"`
	RemoteForceTest         []string             `json:"remote_force_test"`
	RemoteExempt            []string             `json:"remote_exempt"`
	BlacklistResetAt        int64                `json:"blacklist_reset_at,omitempty"`
	ForceTestResetAt        int64                `json:"force_test_reset_at,omitempty"`
	ExemptResetAt           int64                `json:"exempt_reset_at,omitempty"`
	LastSyncAt              string               `json:"last_sync_at,omitempty"`
	Channels                map[string]SyncState `json:"channels,omitempty"`
}

// ChannelListCounts tracks per-channel remote 3-list counts synced from the management server.
type ChannelListCounts struct {
	Blacklist int `json:"blacklist"`
	ForceTest int `json:"force_test"`
	Exempt    int `json:"exempt"`
}

// Status captures the live node hub connection status for the Web UI and SSE stream.
type Status struct {
	Enabled              bool                         `json:"enabled"`
	Paired               bool                         `json:"paired"`
	Connected            bool                         `json:"connected"`
	State                string                       `json:"state"`
	NodeID               string                       `json:"node_id"`
	DeviceName           string                       `json:"device_name"`
	Region               region.Region                `json:"region"`
	RegionLabel          string                       `json:"region_label"`
	ConnectionMode       string                       `json:"connection_mode"`
	ServerHost           string                       `json:"server_host"`
	ServerPort           int                          `json:"server_port"`
	UseTLS               bool                         `json:"use_tls"`
	LastError            string                       `json:"last_error,omitempty"`
	LastSyncAt           string                       `json:"last_sync_at,omitempty"`
	ConflictPolicy       string                       `json:"conflict_policy,omitempty"`
	BlacklistQuorum      int                          `json:"blacklist_quorum"`
	SyncLists            bool                         `json:"sync_lists"`
	RemoteBlacklistCount int                          `json:"remote_blacklist_count"`
	RemoteForceTestCount int                          `json:"remote_force_test_count"`
	RemoteExemptCount    int                          `json:"remote_exempt_count"`
	ChannelRemoteLists   map[string]ChannelListCounts `json:"channel_remote_lists,omitempty"`
	AllowUpload          bool                      `json:"allow_upload"`
	AllowDownload        bool                      `json:"allow_download"`
	AllowIPSources       bool                      `json:"allow_ip_sources"`
	AvailableProfiles       []hubproto.ProfileSummary `json:"available_profiles"`
	SelectedProfiles        []string                  `json:"selected_profiles"`
	ChannelSelectedProfiles map[string][]string       `json:"channel_selected_profiles,omitempty"`
	CachedProfiles          map[string]int            `json:"cached_profiles,omitempty"`
	Arch                 string                    `json:"arch,omitempty"`
	InitSystem           string                    `json:"init_system,omitempty"`
	OTAReady             bool                      `json:"ota_ready"`
	UpdateStage          string                    `json:"update_stage,omitempty"`
	UpdateTargetVersion  string                    `json:"update_target_version,omitempty"`
	UpdateMessage        string                    `json:"update_message,omitempty"`
	UpdateUpdatedAt      string                    `json:"update_updated_at,omitempty"`
}

// Callbacks connects hubclient to the node App.
type Callbacks struct {
	GetConfig         func() config.Config
	SaveToken         func(token string) error
	GetLocalLists     func(channel string) (blacklist, forceTest, exempt []string)
	ApplySyncLists    func(syncPayload hubproto.RegionListsSyncPayload) error
	ApplyRegionConfig func(syncPayload hubproto.RegionConfigSyncPayload) error
	HandleNodeRPC     func(ctx context.Context, req hubproto.NodeRPCRequestPayload) hubproto.NodeRPCResponsePayload
	OnWatchControl    func(ctrl hubproto.NodeWatchControlPayload)
	OnIPSources       func(updatedProfiles []string)
	OnProfilesCatalog func()
	OnNodeUpdate      func(ctx context.Context, req hubproto.NodeUpdatePayload)
	GetRuntimeInfo    func() nodeota.RuntimeInfo
}

// Client manages the persistent WebSocket connection from a node to the management server.
type Client struct {
	logger  *slog.Logger
	version string
	cb      Callbacks

	mu                  sync.Mutex
	conn                *websocket.Conn
	connSend            chan []byte
	stopConn            chan struct{}
	connected           bool
	state               string
	lastError           string
	lastSyncAt          string
	policy              string
	blacklistQuorum     int
	nodeInfo            hubproto.NodeInfo
	profiles            []hubproto.ProfileSummary
	pendingReps         []hubproto.ListsReportPayload
	syncState           SyncState
	loopWake            chan struct{}
	stopAll             chan struct{}
	started             bool
	pairMode            bool
	pairCode            string
	pairResult          chan error
	lastDialURL         string
	updateStage          string
	updateTargetVersion  string
	updateMessage        string
	updateUpdatedAt      time.Time
	pendingStartupUpdate *hubproto.NodeUpdateStatusPayload
}

func New(logger *slog.Logger, version string, cb Callbacks) *Client {
	if logger == nil {
		logger = slog.Default()
	}
	c := &Client{
		logger:   logger,
		version:  version,
		cb:       cb,
		state:    "disabled",
		loopWake: make(chan struct{}, 1),
		stopAll:  make(chan struct{}),
	}
	c.loadSyncState()
	c.loadPendingReports()
	return c
}

func (c *Client) pendingPath() string {
	return config.HubPendingPath(c.cb.GetConfig())
}

func (c *Client) loadPendingReports() {
	data, err := os.ReadFile(c.pendingPath())
	if err != nil {
		return
	}
	var reps []hubproto.ListsReportPayload
	if json.Unmarshal(data, &reps) == nil && len(reps) > 0 {
		c.mu.Lock()
		c.pendingReps = reps
		c.mu.Unlock()
	}
}

func (c *Client) savePendingReportsLocked() {
	path := c.pendingPath()
	if len(c.pendingReps) == 0 {
		_ = os.Remove(path)
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return
	}
	data, err := json.Marshal(c.pendingReps)
	if err != nil {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, path)
	}
}

func (c *Client) syncStatePath() string {
	return config.HubSyncStatePath(c.cb.GetConfig())
}

func (c *Client) loadSyncState() {
	path := c.syncStatePath()
	data, err := os.ReadFile(path)
	if err != nil {
		return
	}
	var st SyncState
	if json.Unmarshal(data, &st) == nil {
		c.mu.Lock()
		c.syncState = st
		c.lastSyncAt = st.LastSyncAt
		c.mu.Unlock()
	}
}

func (c *Client) saveSyncState(st SyncState) error {
	path := c.syncStatePath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// BuildWSURL builds the WebSocket endpoint URL for either "port" or "cdn" mode.
func BuildWSURL(cfg config.NodeHubConfig) (string, error) {
	host := hubproto.CleanHost(cfg.ServerHost)
	if host == "" {
		return "", errors.New("管理端地址不能为空")
	}
	wsPath := strings.TrimSpace(cfg.WSPath)
	if wsPath == "" {
		wsPath = hubproto.DefaultWSPath
	}
	if !strings.HasPrefix(wsPath, "/") {
		wsPath = "/" + wsPath
	}
	if cfg.ConnectionMode == "cdn" {
		u := url.URL{Scheme: "wss", Host: host, Path: wsPath}
		return u.String(), nil
	}
	scheme := "ws"
	if cfg.UseTLS {
		scheme = "wss"
	}
	port := cfg.ServerPort
	if port < 1 || port > 65535 {
		port = 8787
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	u := url.URL{Scheme: scheme, Host: fmt.Sprintf("%s:%d", host, port), Path: wsPath}
	return u.String(), nil
}

// Start launches the background connection loop.
func (c *Client) Start(ctx context.Context) {
	c.mu.Lock()
	if c.started {
		c.mu.Unlock()
		return
	}
	c.started = true
	c.mu.Unlock()
	go c.runLoop(ctx)
}

// Stop terminates the client loop and closes any active connection.
func (c *Client) Stop() {
	c.mu.Lock()
	select {
	case <-c.stopAll:
	default:
		close(c.stopAll)
	}
	sc := c.stopConn
	c.stopConn = nil
	conn := c.conn
	c.conn = nil
	c.mu.Unlock()
	if sc != nil {
		close(sc)
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (c *Client) wake() {
	select {
	case c.loopWake <- struct{}{}:
	default:
	}
}

// Disconnect closes the active WebSocket connection and resets runtime state.
func (c *Client) Disconnect() {
	c.mu.Lock()
	conn := c.conn
	c.connected = false
	c.state = "disconnected"
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.wake()
}

// Reconnect wakes the background loop to reconnect with updated config.
func (c *Client) Reconnect() {
	c.mu.Lock()
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.wake()
}

// Pair executes an immediate pairing handshake using the provided passcode (fixed/TOTP/OTP).
// On success, the server-issued node_token is persisted via SaveToken and the connection remains active.
func (c *Client) Pair(ctx context.Context, passcode string) error {
	passcode = strings.TrimSpace(passcode)
	if passcode == "" {
		return errors.New("对接口令不能为空")
	}
	cfg := c.cb.GetConfig()
	if !cfg.NodeHub.Enabled {
		return errors.New("请先启用管理端对接")
	}
	if _, err := BuildWSURL(cfg.NodeHub); err != nil {
		return err
	}
	resCh := make(chan error, 1)
	c.mu.Lock()
	c.pairMode = true
	c.pairCode = passcode
	c.pairResult = resCh
	conn := c.conn
	c.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
	c.wake()

	timer := time.NewTimer(20 * time.Second)
	defer timer.Stop()
	select {
	case err := <-resCh:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("对接超时，请检查管理端地址、端口及网络连通性")
	}
}

func (c *Client) runtimeInfo() nodeota.RuntimeInfo {
	if c.cb.GetRuntimeInfo != nil {
		return c.cb.GetRuntimeInfo()
	}
	return nodeota.DetectRuntime()
}

// Status returns a snapshot of the hub client status.
func (c *Client) Status() Status {
	cfg := c.cb.GetConfig().NodeHub
	rt := c.runtimeInfo()
	c.mu.Lock()
	defer c.mu.Unlock()
	profiles := make([]hubproto.ProfileSummary, len(c.profiles))
	copy(profiles, c.profiles)
	cached := c.cachedProfileCounts(cfg)
	channelLists := make(map[string]ChannelListCounts, len(hubproto.AllProviders))
	for _, p := range hubproto.AllProviders {
		src := c.syncState
		if p != hubproto.ProviderCloudflare {
			if c.syncState.Channels != nil {
				src = c.syncState.Channels[p]
			} else {
				src = SyncState{}
			}
		}
		channelLists[p] = ChannelListCounts{
			Blacklist: len(src.RemoteBlacklist),
			ForceTest: len(src.RemoteForceTest),
			Exempt:    len(src.RemoteExempt),
		}
	}
	updStage := c.updateStage
	updTarget := c.updateTargetVersion
	updMsg := c.updateMessage
	updAt := ""
	if updStage == "success" && !c.updateUpdatedAt.IsZero() && time.Since(c.updateUpdatedAt) > otaSuccessDisplayTTL {
		updStage, updTarget, updMsg = "", "", ""
	} else if !c.updateUpdatedAt.IsZero() {
		updAt = c.updateUpdatedAt.UTC().Format(time.RFC3339)
	}
	return Status{
		Enabled:              cfg.Enabled,
		Paired:               strings.TrimSpace(cfg.NodeToken) != "",
		Connected:            c.connected,
		State:                c.state,
		NodeID:               cfg.NodeID,
		DeviceName:           cfg.DeviceName,
		Region:               cfg.Region.Normalize(),
		RegionLabel:          cfg.Region.DisplayLabel(),
		ConnectionMode:       cfg.ConnectionMode,
		ServerHost:           cfg.ServerHost,
		ServerPort:           cfg.ServerPort,
		UseTLS:               cfg.UseTLS,
		LastError:            c.lastError,
		LastSyncAt:           c.lastSyncAt,
		ConflictPolicy:       c.policy,
		BlacklistQuorum:      c.blacklistQuorum,
		SyncLists:            syncListsEnabled(cfg),
		RemoteBlacklistCount: len(c.syncState.RemoteBlacklist),
		RemoteForceTestCount: len(c.syncState.RemoteForceTest),
		RemoteExemptCount:    len(c.syncState.RemoteExempt),
		ChannelRemoteLists:   channelLists,
		AllowUpload:          c.nodeInfo.AllowUpload,
		AllowDownload:        c.nodeInfo.AllowDownload,
		AllowIPSources:       c.nodeInfo.AllowIPSources,
		AvailableProfiles:       profiles,
		SelectedProfiles:        AllSelectedProfiles(c.cb.GetConfig()),
		ChannelSelectedProfiles: channelSelectedProfilesMap(c.cb.GetConfig()),
		CachedProfiles:          cached,
		Arch:                 rt.Arch,
		InitSystem:           rt.InitSystem,
		OTAReady:             rt.OTAReady,
		UpdateStage:          updStage,
		UpdateTargetVersion:  updTarget,
		UpdateMessage:        updMsg,
		UpdateUpdatedAt:      updAt,
	}
}

// ReportUpdateStatus sends OTA progress to the management server and caches it locally for Web UI.
func (c *Client) ReportUpdateStatus(st hubproto.NodeUpdateStatusPayload) {
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = time.Now().UTC()
	}
	c.mu.Lock()
	c.updateStage = st.Stage
	c.updateTargetVersion = st.TargetVersion
	c.updateMessage = st.Message
	c.updateUpdatedAt = st.UpdatedAt
	c.mu.Unlock()
	c.sendEnvelope(hubproto.TypeNodeUpdateStatus, st)
}

// SetStartupUpdateResult caches a post-restart OTA result (e.g. rollback failure) and delivers it
// immediately if connected, or as soon as the WebSocket reconnects.
func (c *Client) SetStartupUpdateResult(st hubproto.NodeUpdateStatusPayload) {
	if st.UpdatedAt.IsZero() {
		st.UpdatedAt = time.Now().UTC()
	}
	c.mu.Lock()
	c.updateStage = st.Stage
	c.updateTargetVersion = st.TargetVersion
	c.updateMessage = st.Message
	c.updateUpdatedAt = st.UpdatedAt
	connected := c.connected
	if !connected {
		cp := st
		c.pendingStartupUpdate = &cp
	} else {
		c.pendingStartupUpdate = nil
	}
	c.mu.Unlock()
	if connected {
		c.sendEnvelope(hubproto.TypeNodeUpdateStatus, st)
	}
}

// DismissUpdateStatus clears the cached OTA status pill shown in the node Web UI.
func (c *Client) DismissUpdateStatus() {
	c.mu.Lock()
	c.updateStage = ""
	c.updateTargetVersion = ""
	c.updateMessage = ""
	c.updateUpdatedAt = time.Time{}
	c.mu.Unlock()
}

// AllSelectedProfiles returns the deduplicated union of SelectedProfiles across all CDN channels.
func AllSelectedProfiles(cfg config.Config) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0)
	add := func(items []string) {
		for _, name := range items {
			n := strings.TrimSpace(name)
			if n == "" {
				continue
			}
			if _, ok := seen[n]; ok {
				continue
			}
			seen[n] = struct{}{}
			out = append(out, n)
		}
	}
	add(cfg.NodeHub.SelectedProfiles)
	for _, ch := range hubproto.SecondaryProviders {
		if cfg.Channels != nil && cfg.Channels[ch] != nil {
			add(cfg.Channels[ch].SelectedProfiles)
		}
	}
	return out
}

func channelSelectedProfilesMap(cfg config.Config) map[string][]string {
	out := map[string][]string{
		hubproto.ProviderCloudflare: append([]string(nil), cfg.NodeHub.SelectedProfiles...),
	}
	for _, ch := range hubproto.SecondaryProviders {
		if cfg.Channels != nil && cfg.Channels[ch] != nil {
			out[ch] = append([]string(nil), cfg.Channels[ch].SelectedProfiles...)
		} else {
			out[ch] = []string{}
		}
	}
	return out
}

func (c *Client) cachedProfileCounts(nh config.NodeHubConfig) map[string]int {
	_ = nh
	cfg := c.cb.GetConfig()
	dir := config.HubSourcesDir(cfg)
	out := make(map[string]int)
	for _, name := range AllSelectedProfiles(cfg) {
		data, err := os.ReadFile(filepath.Join(dir, profileSlug(name)+".txt"))
		if err != nil {
			continue
		}
		n := 0
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) != "" {
				n++
			}
		}
		out[name] = n
	}
	return out
}

func syncListsEnabled(nh config.NodeHubConfig) bool {
	return nh.SyncLists || nh.SyncBlacklist || nh.SyncExempt
}

// GetSyncState returns a copy of the last synced remote 3-list state for cloudflare.
func (c *Client) GetSyncState() SyncState {
	return c.GetChannelSyncState(hubproto.ProviderCloudflare)
}

// GetChannelSyncState returns a copy of the last synced remote 3-list state for channel ch.
func (c *Client) GetChannelSyncState(ch string) SyncState {
	p := hubproto.NormalizeProvider(ch)
	c.mu.Lock()
	defer c.mu.Unlock()
	src := c.syncState
	if p != hubproto.ProviderCloudflare {
		if c.syncState.Channels == nil {
			return SyncState{}
		}
		src = c.syncState.Channels[p]
	}
	return SyncState{
		LastRegionKey:           src.LastRegionKey,
		Version:                 src.Version,
		LastRegionPolicyVersion: src.LastRegionPolicyVersion,
		RemoteBlacklist:         append([]string(nil), src.RemoteBlacklist...),
		RemoteForceTest:         append([]string(nil), src.RemoteForceTest...),
		RemoteExempt:            append([]string(nil), src.RemoteExempt...),
		BlacklistResetAt:        src.BlacklistResetAt,
		ForceTestResetAt:        src.ForceTestResetAt,
		ExemptResetAt:           src.ExemptResetAt,
		LastSyncAt:              src.LastSyncAt,
	}
}

// RecordAppliedSync persists the updated remote sync baseline after App applies it.
func (c *Client) RecordAppliedSync(syncPayload hubproto.RegionListsSyncPayload) {
	p := hubproto.NormalizeProvider(syncPayload.Channel)
	ts := time.Now().Format(time.RFC3339)
	entry := SyncState{
		LastRegionKey:    syncPayload.RegionKey,
		Version:          syncPayload.Version,
		RemoteBlacklist:  append([]string(nil), syncPayload.Blacklist...),
		RemoteForceTest:  append([]string(nil), syncPayload.ForceTest...),
		RemoteExempt:     append([]string(nil), syncPayload.Exempt...),
		BlacklistResetAt: syncPayload.BlacklistResetAt,
		ForceTestResetAt: syncPayload.ForceTestResetAt,
		ExemptResetAt:    syncPayload.ExemptResetAt,
		LastSyncAt:       ts,
	}
	c.mu.Lock()
	if p == hubproto.ProviderCloudflare {
		entry.LastRegionPolicyVersion = c.syncState.LastRegionPolicyVersion
		entry.Channels = c.syncState.Channels
		c.syncState = entry
		c.lastSyncAt = ts
		c.policy = syncPayload.ConflictPolicy
		if syncPayload.BlacklistQuorum > 0 {
			c.blacklistQuorum = syncPayload.BlacklistQuorum
		}
	} else {
		if c.syncState.Channels == nil {
			c.syncState.Channels = map[string]SyncState{}
		}
		prev := c.syncState.Channels[p]
		entry.LastRegionPolicyVersion = prev.LastRegionPolicyVersion
		c.syncState.Channels[p] = entry
		c.lastSyncAt = ts
		if c.policy == "" && syncPayload.ConflictPolicy != "" {
			c.policy = syncPayload.ConflictPolicy
		}
		if c.blacklistQuorum == 0 && syncPayload.BlacklistQuorum > 0 {
			c.blacklistQuorum = syncPayload.BlacklistQuorum
		}
	}
	toSave := c.syncState
	c.mu.Unlock()
	_ = c.saveSyncState(toSave)
}

// ClearSyncBaseline clears local sync baseline and pending offline queue.
func (c *Client) ClearSyncBaseline() {
	c.mu.Lock()
	c.syncState = SyncState{}
	c.pendingReps = nil
	c.savePendingReportsLocked()
	c.mu.Unlock()
	_ = os.Remove(c.syncStatePath())
}

// ClearChannelSyncBaseline clears only a single CDN channel's sync baseline and pending offline reports.
func (c *Client) ClearChannelSyncBaseline(ch string) {
	p := hubproto.NormalizeProvider(ch)
	c.mu.Lock()
	if p == hubproto.ProviderCloudflare {
		channels := c.syncState.Channels
		c.syncState = SyncState{Channels: channels}
	} else if c.syncState.Channels != nil {
		delete(c.syncState.Channels, p)
	}
	if len(c.pendingReps) > 0 {
		kept := make([]hubproto.ListsReportPayload, 0, len(c.pendingReps))
		for _, rep := range c.pendingReps {
			if hubproto.NormalizeProvider(rep.Channel) != p {
				kept = append(kept, rep)
			}
		}
		c.pendingReps = kept
		c.savePendingReportsLocked()
	}
	toSave := c.syncState
	c.mu.Unlock()
	_ = c.saveSyncState(toSave)
}

func (c *Client) sendEnvelope(msgType string, payload any) bool {
	data, err := hubproto.Encode(msgType, payload)
	if err != nil {
		return false
	}
	c.mu.Lock()
	ch := c.connSend
	connected := c.connected
	c.mu.Unlock()
	if !connected || ch == nil {
		return false
	}
	select {
	case ch <- data:
		return true
	default:
		return false
	}
}

// SendLiveRuntime pushes a real-time runtime snapshot without blocking critical hub messages.
func (c *Client) SendLiveRuntime(data json.RawMessage) bool {
	return c.sendEnvelope(hubproto.TypeNodeRuntimePush, hubproto.NodeRuntimePushPayload{Data: data})
}

// SendLiveRuntimeMulti pushes a channel-scoped live runtime snapshot plus multi-channel summaries.
func (c *Client) SendLiveRuntimeMulti(channel string, data json.RawMessage, channels map[string]json.RawMessage) bool {
	ch := hubproto.NormalizeProvider(channel)
	return c.sendEnvelope(hubproto.TypeNodeRuntimePush, hubproto.NodeRuntimePushPayload{
		Channel:  ch,
		Data:     data,
		Channels: channels,
	})
}

// SendLiveLogs pushes a batch of real-time log lines without blocking critical hub messages.
func (c *Client) SendLiveLogs(lines []string, reset bool) bool {
	return c.SendLiveLogsChannel("", lines, reset)
}

// SendLiveLogsChannel pushes a channel-tagged batch of real-time log lines.
func (c *Client) SendLiveLogsChannel(channel string, lines []string, reset bool) bool {
	if len(lines) == 0 && !reset {
		return true
	}
	ch := ""
	if strings.TrimSpace(channel) != "" {
		ch = hubproto.NormalizeLogChannel(channel)
	}
	return c.sendEnvelope(hubproto.TypeNodeLogPush, hubproto.NodeLogPushPayload{
		Channel: ch,
		Lines:   lines,
		Reset:   reset,
	})
}

// ReportPayload sends a full 3-list report payload, persisting it to disk if offline.
func (c *Client) ReportPayload(rep hubproto.ListsReportPayload) {
	fullCfg := c.cb.GetConfig()
	cfg := fullCfg.NodeHub
	if !cfg.Enabled || !cfg.Region.IsSet() || !syncListsEnabled(cfg) {
		return
	}
	if len(rep.AddBlacklist) == 0 && len(rep.RemoveBlacklist) == 0 &&
		len(rep.AddForceTest) == 0 && len(rep.RemoveForceTest) == 0 &&
		len(rep.AddExempt) == 0 && len(rep.RemoveExempt) == 0 &&
		len(rep.MoveToForceTest) == 0 && len(rep.EvictExempt) == 0 {
		return
	}
	if rep.MinMBps <= 0 {
		rep.MinMBps = fullCfg.ChannelView(rep.Channel).PostPoolSpeedTest.MinMBps
	}
	ch := hubproto.NormalizeProvider(rep.Channel)
	if ch == hubproto.ProviderCloudflare {
		rep.Channel = ""
	} else {
		rep.Channel = ch
	}
	st := c.GetChannelSyncState(ch)
	rep.LastBlacklistResetAt = st.BlacklistResetAt
	rep.LastForceTestResetAt = st.ForceTestResetAt
	rep.LastExemptResetAt = st.ExemptResetAt
	if c.sendEnvelope(hubproto.TypeListsReport, rep) {
		return
	}
	c.mu.Lock()
	if len(c.pendingReps) < 200 {
		c.pendingReps = append(c.pendingReps, rep)
		c.savePendingReportsLocked()
	}
	c.mu.Unlock()
}

// ReportLists reports basic blacklist/exempt changes to the management server.
func (c *Client) ReportLists(addBL, remBL, addEX, remEX []string, snapshot bool) {
	c.ReportPayload(hubproto.ListsReportPayload{
		AddBlacklist:    addBL,
		RemoveBlacklist: remBL,
		AddExempt:       addEX,
		RemoveExempt:    remEX,
		Snapshot:        snapshot,
	})
}

func buildChannelProfileMeta(fullCfg config.Config) map[string]hubproto.ChannelProfileMeta {
	out := make(map[string]hubproto.ChannelProfileMeta, len(hubproto.AllProviders))
	for _, ch := range hubproto.AllProviders {
		view := fullCfg.ChannelView(ch)
		out[ch] = hubproto.ChannelProfileMeta{
			Enabled:          fullCfg.ChannelEnabled(ch),
			SpeedTestEnabled: view.SpeedTest.Enabled,
			PostPoolEnabled:  view.PostPoolSpeedTest.Enabled,
			MinMBps:          view.PostPoolSpeedTest.MinMBps,
			SpeedMode:        strings.ToLower(strings.TrimSpace(view.SpeedTest.Mode)),
			SpeedStreams:     view.SpeedTest.Streams,
		}
	}
	return out
}

// NotifyProfileUpdate immediately notifies the server of updated device name, region, or subscribed IP sources.
func (c *Client) NotifyProfileUpdate() {
	fullCfg := c.cb.GetConfig()
	cfg := fullCfg.NodeHub
	if !cfg.Enabled {
		return
	}
	st := c.GetSyncState()
	v6Ready := hostnet.QuickIPv6Ready()
	c.sendEnvelope(hubproto.TypeProfileUpdate, hubproto.ProfileUpdatePayload{
		DeviceName:           cfg.DeviceName,
		Region:               cfg.Region.Normalize(),
		MinMBps:              fullCfg.PostPoolSpeedTest.MinMBps,
		SpeedMode:            fullCfg.SpeedTest.Mode,
		SpeedStreams:         fullCfg.SpeedTest.Streams,
		Channels:             buildChannelProfileMeta(fullCfg),
		SubscribedProfiles:   AllSelectedProfiles(fullCfg),
		LastRegionKey:        st.LastRegionKey,
		LastBlacklistResetAt: st.BlacklistResetAt,
		LastForceTestResetAt: st.ForceTestResetAt,
		LastExemptResetAt:    st.ExemptResetAt,
		HostIPv6Ready:        &v6Ready,
	})
}

// RequestIPSources asks the server to send the latest IP files for the selected Shodan profiles.
func (c *Client) RequestIPSources(profiles []string) {
	cfg := c.cb.GetConfig().NodeHub
	if !cfg.Enabled {
		return
	}
	c.sendEnvelope(hubproto.TypeIPSourcesRequest, hubproto.IPSourcesRequestPayload{
		Profiles: profiles,
	})
}

// SyncNow triggers an immediate profile/list snapshot refresh over the active connection.
func (c *Client) SyncNow() {
	cfg := c.cb.GetConfig().NodeHub
	if !cfg.Enabled {
		return
	}
	c.mu.Lock()
	connected := c.connected
	c.mu.Unlock()
	if !connected {
		c.wake()
		return
	}
	c.NotifyProfileUpdate()
	if cfg.Region.IsSet() && syncListsEnabled(cfg) && c.cb.GetLocalLists != nil {
		for _, ch := range hubproto.AllProviders {
			st := c.GetChannelSyncState(ch)
			// Prevent leaking old region lists if user just changed region.
			if st.LastRegionKey == "" || st.LastRegionKey == cfg.Region.Key() {
				localBL, localFT, localEX := c.localOnlyLists(ch)
				if ch == hubproto.ProviderCloudflare || len(localBL) > 0 || len(localFT) > 0 || len(localEX) > 0 {
					c.ReportPayload(hubproto.ListsReportPayload{
						Channel:              ch,
						AddBlacklist:         localBL,
						AddForceTest:         localFT,
						AddExempt:            localEX,
						Snapshot:             true,
						LastBlacklistResetAt: st.BlacklistResetAt,
						LastForceTestResetAt: st.ForceTestResetAt,
						LastExemptResetAt:    st.ExemptResetAt,
					})
				}
			}
		}
	}
	if allProfiles := AllSelectedProfiles(c.cb.GetConfig()); len(allProfiles) > 0 {
		c.RequestIPSources(allProfiles)
	}
}

func (c *Client) localOnlyLists(ch string) (outBL, outFT, outEX []string) {
	if c.cb.GetLocalLists == nil {
		return nil, nil, nil
	}
	p := hubproto.NormalizeProvider(ch)
	curBL, curFT, curEX := c.cb.GetLocalLists(p)
	st := c.GetChannelSyncState(p)
	oldBL := toSet(st.RemoteBlacklist)
	oldFT := toSet(st.RemoteForceTest)
	oldEX := toSet(st.RemoteExempt)
	for _, ip := range curBL {
		ip = strings.TrimSpace(ip)
		if ip != "" && !oldBL[ip] {
			outBL = append(outBL, ip)
		}
	}
	for _, ip := range curFT {
		ip = strings.TrimSpace(ip)
		if ip != "" && !oldFT[ip] {
			outFT = append(outFT, ip)
		}
	}
	for _, ip := range curEX {
		ip = strings.TrimSpace(ip)
		if ip != "" && !oldEX[ip] {
			outEX = append(outEX, ip)
		}
	}
	return outBL, outFT, outEX
}

func toSet(items []string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, s := range items {
		s = strings.TrimSpace(s)
		if s != "" {
			m[s] = true
		}
	}
	return m
}

func (c *Client) runLoop(ctx context.Context) {
	backoffs := []time.Duration{1 * time.Second, 2 * time.Second, 5 * time.Second, 10 * time.Second, 30 * time.Second}
	attempt := 0

	for {
		select {
		case <-ctx.Done():
			return
		case <-c.stopAll:
			return
		default:
		}

		cfg := c.cb.GetConfig().NodeHub
		c.mu.Lock()
		isPair := c.pairMode
		passcode := c.pairCode
		pairRes := c.pairResult
		c.mu.Unlock()

		if !cfg.Enabled || (!isPair && strings.TrimSpace(cfg.NodeToken) == "") {
			c.mu.Lock()
			c.connected = false
			if !cfg.Enabled {
				c.state = "disabled"
			} else {
				c.state = "unpaired"
			}
			c.mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-c.stopAll:
				return
			case <-c.loopWake:
				attempt = 0
				continue
			}
		}

		pairErr, fatalAuth, connectedOK := c.runOnce(ctx, cfg, isPair, passcode, pairRes)
		if isPair {
			c.mu.Lock()
			if c.pairResult == pairRes {
				c.pairMode = false
				c.pairCode = ""
				c.pairResult = nil
			}
			c.mu.Unlock()
			if pairRes != nil {
				select {
				case pairRes <- pairErr:
				default:
				}
			}
			if pairErr != nil {
				c.mu.Lock()
				c.lastError = pairErr.Error()
				c.state = "error"
				c.mu.Unlock()
			}
		}
		if connectedOK {
			attempt = 0
		}
		if fatalAuth {
			c.mu.Lock()
			c.state = "auth_failed"
			c.mu.Unlock()
			// Wait for manual re-pair or config update instead of hammering the server.
			select {
			case <-ctx.Done():
				return
			case <-c.stopAll:
				return
			case <-c.loopWake:
				attempt = 0
				continue
			}
		}

		wait := backoffs[min(attempt, len(backoffs)-1)]
		attempt++
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-c.stopAll:
			timer.Stop()
			return
		case <-c.loopWake:
			timer.Stop()
			attempt = 0
		case <-timer.C:
		}
	}
}

func (c *Client) runOnce(ctx context.Context, cfg config.NodeHubConfig, isPair bool, passcode string, pairRes chan error) (pairErr error, fatalAuth bool, connectedOK bool) {
	wsURL, err := BuildWSURL(cfg)
	if err != nil {
		c.setError(err.Error())
		return err, false, false
	}
	c.mu.Lock()
	c.state = "connecting"
	c.lastDialURL = wsURL
	c.mu.Unlock()

	dialer := websocket.Dialer{
		Proxy:            http.ProxyFromEnvironment,
		HandshakeTimeout: 15 * time.Second,
		NetDialContext:   netutil.DialPreferIPv4,
	}
	conn, _, err := dialer.DialContext(ctx, wsURL, nil)
	if err != nil {
		msg := fmt.Sprintf("连接管理端失败 (%s): %v", wsURL, err)
		c.setError(msg)
		return errors.New(msg), false, false
	}
	defer func() {
		_ = conn.Close()
		c.mu.Lock()
		if c.conn == conn {
			c.conn = nil
			c.connSend = nil
			c.connected = false
			if c.state == "connected" {
				c.state = "reconnecting"
			}
		}
		c.mu.Unlock()
	}()

	// Step 1: Read challenge nonce.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		c.setError("读取管理端握手挑战失败: " + err.Error())
		return err, false, false
	}
	var env hubproto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Type != hubproto.TypeChallenge {
		err = errors.New("管理端返回了无效的握手消息")
		c.setError(err.Error())
		return err, false, false
	}
	ch, err := hubproto.DecodePayload[hubproto.ChallengePayload](env)
	if err != nil || ch.Nonce == "" {
		err = errors.New("管理端握手 nonce 为空")
		c.setError(err.Error())
		return err, false, false
	}

	// Step 2: Send HMAC auth.
	mode := "token"
	secret := cfg.NodeToken
	if isPair {
		mode = "pair"
		secret = passcode
	}
	syncSt := c.GetSyncState()
	rt := c.runtimeInfo()
	v6Ready := hostnet.QuickIPv6Ready()
	authMsg, err := hubproto.Encode(hubproto.TypeAuth, hubproto.AuthPayload{
		Mode:                 mode,
		NodeID:               cfg.NodeID,
		DeviceName:           cfg.DeviceName,
		Region:               cfg.Region.Normalize(),
		ConnMode:             cfg.ConnectionMode,
		Version:              c.version,
		Arch:                 rt.Arch,
		InitSystem:           rt.InitSystem,
		OTAReady:             rt.OTAReady,
		HostIPv6Ready:        &v6Ready,
		MinMBps:              c.cb.GetConfig().PostPoolSpeedTest.MinMBps,
		SpeedMode:            c.cb.GetConfig().SpeedTest.Mode,
		SpeedStreams:         c.cb.GetConfig().SpeedTest.Streams,
		Channels:             buildChannelProfileMeta(c.cb.GetConfig()),
		AuthHMAC:                hubproto.ComputeAuthHMAC(secret, ch.Nonce, cfg.NodeID),
		SubscribedProfiles:      AllSelectedProfiles(c.cb.GetConfig()),
		LastRegionKey:           syncSt.LastRegionKey,
		LastBlacklistResetAt:    syncSt.BlacklistResetAt,
		LastForceTestResetAt:    syncSt.ForceTestResetAt,
		LastExemptResetAt:       syncSt.ExemptResetAt,
		Capabilities:            []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig, hubproto.CapLiveStream, hubproto.CapMultiCDN, hubproto.CapCloudFrontV6},
		LastRegionPolicyVersion: syncSt.LastRegionPolicyVersion,
	})
	if err != nil {
		return err, false, false
	}
	_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
	if err := conn.WriteMessage(websocket.TextMessage, authMsg); err != nil {
		c.setError("发送认证请求失败: " + err.Error())
		return err, false, false
	}

	// Step 3: Read auth_ok or auth_error.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, raw, err = conn.ReadMessage()
	if err != nil {
		c.setError("等待管理端认证结果失败: " + err.Error())
		return err, false, false
	}
	env = hubproto.Envelope{}
	if err := json.Unmarshal(raw, &env); err != nil {
		err = errors.New("认证响应格式错误")
		c.setError(err.Error())
		return err, false, false
	}
	if env.Type == hubproto.TypeAuthError {
		ae, _ := hubproto.DecodePayload[hubproto.AuthErrorPayload](env)
		msg := ae.Message
		if msg == "" {
			msg = ae.Code
		}
		c.setError(msg)
		return errors.New(msg), true, false
	}
	if env.Type != hubproto.TypeAuthOK {
		err = errors.New("未预期的认证响应: " + env.Type)
		c.setError(err.Error())
		return err, false, false
	}
	okPayload, err := hubproto.DecodePayload[hubproto.AuthOKPayload](env)
	if err != nil {
		return err, false, false
	}

	// Persist newly issued token if pairing or token changed.
	if okPayload.NodeToken != "" && okPayload.NodeToken != cfg.NodeToken && c.cb.SaveToken != nil {
		if err := c.cb.SaveToken(okPayload.NodeToken); err != nil {
			c.logger.Error("保存管理端 node_token 失败", "error", err)
		}
	}

	// Notify Pair() caller immediately before entering long-lived loop.
	if isPair && pairRes != nil {
		select {
		case pairRes <- nil:
		default:
		}
	}

	sendCh := make(chan []byte, 64)
	stopConn := make(chan struct{})
	c.mu.Lock()
	c.conn = conn
	c.connSend = sendCh
	c.stopConn = stopConn
	c.connected = true
	c.state = "connected"
	c.lastError = ""
	c.policy = okPayload.ConflictPolicy
	c.nodeInfo = okPayload.NodeInfo
	c.profiles = okPayload.Profiles
	pending := c.pendingReps
	c.pendingReps = nil
	c.savePendingReportsLocked()
	c.mu.Unlock()
	connectedOK = true

	// Reset pairMode now that we are authenticated.
	if isPair {
		c.mu.Lock()
		c.pairMode = false
		c.pairCode = ""
		c.pairResult = nil
		c.mu.Unlock()
	}

	c.logger.Info("已连接管理端 WebSocket", "url", wsURL, "node_id", cfg.NodeID, "region", cfg.Region.DisplayLabel())

	// Capture whether this is a first-time join or same-region reconnect BEFORE applying server lists.
	prevRegionKey := c.GetSyncState().LastRegionKey
	curRegionKey := cfg.Region.Key()
	regionSwitched := prevRegionKey != "" && prevRegionKey != curRegionKey
	allowInitialSnapshot := !regionSwitched

	// Apply initial region lists from server (only if region is set and sync enabled).
	if okPayload.RegionLists != nil && cfg.Region.IsSet() && syncListsEnabled(cfg) && c.cb.ApplySyncLists != nil {
		if err := c.cb.ApplySyncLists(*okPayload.RegionLists); err != nil {
			c.logger.Warn("应用管理端初始地区名单失败", "error", err)
		}
	}

	// Start writer goroutine with keepalive pings.
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		ticker := time.NewTicker(pingInterval)
		defer ticker.Stop()
		for {
			select {
			case <-stopConn:
				return
			case <-ctx.Done():
				return
			case msg := <-sendCh:
				_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
				if err := conn.WriteMessage(websocket.TextMessage, msg); err != nil {
					_ = conn.Close()
					return
				}
			case <-ticker.C:
				_ = conn.SetWriteDeadline(time.Now().Add(writeWait))
				if err := conn.WriteMessage(websocket.PingMessage, nil); err != nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	defer func() {
		if c.cb.OnWatchControl != nil {
			c.cb.OnWatchControl(hubproto.NodeWatchControlPayload{})
		}
		c.mu.Lock()
		shouldClose := c.stopConn == stopConn
		if shouldClose {
			c.stopConn = nil
		}
		c.mu.Unlock()
		if shouldClose {
			close(stopConn)
		}
		<-writerDone
	}()

	// Apply initial region unified node policy if enabled and sent on connect.
	if okPayload.RegionConfig != nil && okPayload.RegionConfig.Policy != nil && okPayload.RegionConfig.Policy.Enabled {
		c.handleRegionConfigSync(*okPayload.RegionConfig)
	}

	// Deliver any pending post-restart OTA result (success or rollback failure).
	c.mu.Lock()
	startupUpd := c.pendingStartupUpdate
	c.pendingStartupUpdate = nil
	c.mu.Unlock()
	if startupUpd != nil {
		c.sendEnvelope(hubproto.TypeNodeUpdateStatus, *startupUpd)
	}

	// Flush pending offline reports & initial local-only snapshot if region matches (never leak across region switch!).
	if cfg.Region.IsSet() && syncListsEnabled(cfg) {
		if allowInitialSnapshot {
			for _, rep := range pending {
				c.sendEnvelope(hubproto.TypeListsReport, rep)
			}
		}
		if allowInitialSnapshot && c.cb.GetLocalLists != nil {
			for _, ch := range hubproto.AllProviders {
				st := c.GetChannelSyncState(ch)
				if st.LastRegionKey != "" && st.LastRegionKey != curRegionKey {
					continue
				}
				localBL, localFT, localEX := c.localOnlyLists(ch)
				if len(localBL) > 0 || len(localFT) > 0 || len(localEX) > 0 {
					c.sendEnvelope(hubproto.TypeListsReport, hubproto.ListsReportPayload{
						Channel:              ch,
						AddBlacklist:         localBL,
						AddForceTest:         localFT,
						AddExempt:            localEX,
						Snapshot:             true,
						LastBlacklistResetAt: st.BlacklistResetAt,
						LastForceTestResetAt: st.ForceTestResetAt,
						LastExemptResetAt:    st.ExemptResetAt,
					})
				}
			}
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(pongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))
		return nil
	})

	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			if ctx.Err() == nil {
				c.logger.Warn("管理端 WebSocket 连接已断开，准备重连", "url", wsURL, "error", err)
			}
			return nil, false, connectedOK
		}
		_ = conn.SetReadDeadline(time.Now().Add(pongWait))

		var in hubproto.Envelope
		if err := json.Unmarshal(data, &in); err != nil {
			continue
		}
		switch in.Type {
		case hubproto.TypeRegionListsSync:
			syncPayload, err := hubproto.DecodePayload[hubproto.RegionListsSyncPayload](in)
			if err != nil {
				continue
			}
			curCfg := c.cb.GetConfig().NodeHub
			c.mu.Lock()
			c.policy = syncPayload.ConflictPolicy
			c.mu.Unlock()
			if !curCfg.Region.IsSet() || !syncListsEnabled(curCfg) || c.cb.ApplySyncLists == nil {
				continue
			}
			if err := c.cb.ApplySyncLists(syncPayload); err != nil {
				c.logger.Warn("应用管理端地区名单同步失败", "error", err)
			}

		case hubproto.TypeRegionConfigSync:
			rc, err := hubproto.DecodePayload[hubproto.RegionConfigSyncPayload](in)
			if err != nil {
				continue
			}
			c.handleRegionConfigSync(rc)

		case hubproto.TypeNodeRPCRequest:
			req, err := hubproto.DecodePayload[hubproto.NodeRPCRequestPayload](in)
			if err != nil || req.RequestID == "" {
				continue
			}
			go func(r hubproto.NodeRPCRequestPayload) {
				if c.cb.HandleNodeRPC == nil {
					c.sendEnvelope(hubproto.TypeNodeRPCResponse, hubproto.NodeRPCResponsePayload{
						RequestID: r.RequestID,
						OK:        false,
						Error:     "节点未启用远程配置处理器",
					})
					return
				}
				rpcCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
				defer cancel()
				resp := c.cb.HandleNodeRPC(rpcCtx, r)
				resp.RequestID = r.RequestID
				c.sendEnvelope(hubproto.TypeNodeRPCResponse, resp)
			}(req)

		case hubproto.TypeNodeWatchControl:
			ctrl, err := hubproto.DecodePayload[hubproto.NodeWatchControlPayload](in)
			if err != nil {
				continue
			}
			if c.cb.OnWatchControl != nil {
				c.cb.OnWatchControl(ctrl)
			}

		case hubproto.TypeProfilesCatalog:
			cat, err := hubproto.DecodePayload[hubproto.ProfilesCatalogPayload](in)
			if err != nil {
				continue
			}
			c.mu.Lock()
			c.profiles = cat.Profiles
			c.mu.Unlock()
			if c.cb.OnProfilesCatalog != nil {
				c.cb.OnProfilesCatalog()
			}

		case hubproto.TypeIPSourcesData:
			ipData, err := hubproto.DecodePayload[hubproto.IPSourcesDataPayload](in)
			if err != nil {
				continue
			}
			updated := c.writeHubIPSources(ipData.Sources)
			if len(updated) > 0 && c.cb.OnIPSources != nil {
				c.cb.OnIPSources(updated)
			}

		case hubproto.TypeNodeControl:
			ctrl, err := hubproto.DecodePayload[hubproto.NodeControlPayload](in)
			if err != nil {
				continue
			}
			if ctrl.Action == "kick" {
				c.setError("连接被管理端断开: " + ctrl.Reason)
				fatal := ctrl.Reason == "node_disabled" || ctrl.Reason == "node_removed"
				return nil, fatal, connectedOK
			}

		case hubproto.TypeNodeUpdate:
			upd, err := hubproto.DecodePayload[hubproto.NodeUpdatePayload](in)
			if err != nil {
				continue
			}
			if c.cb.OnNodeUpdate != nil {
				go c.cb.OnNodeUpdate(ctx, upd)
			} else {
				c.ReportUpdateStatus(hubproto.NodeUpdateStatusPayload{
					TaskID:        upd.TaskID,
					TargetVersion: upd.Version,
					Stage:         "failed",
					Message:       "节点未启用远程更新处理器",
					UpdatedAt:     time.Now().UTC(),
				})
			}
		}
	}
}

func (c *Client) writeHubIPSources(sources []hubproto.ProfileIPData) []string {
	cfg := c.cb.GetConfig()
	dir := config.HubSourcesDir(cfg)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		c.logger.Error("创建 hub-sources 目录失败", "error", err)
		return nil
	}
	var updated []string
	for _, src := range sources {
		slug := profileSlug(src.Name)
		target := filepath.Join(dir, slug+".txt")
		tmp := target + ".tmp"
		if err := os.WriteFile(tmp, []byte(src.IPsText), 0o600); err != nil {
			c.logger.Error("写入 hub IP 源缓存失败", "profile", src.Name, "error", err)
			continue
		}
		if err := os.Rename(tmp, target); err != nil {
			_ = os.Remove(tmp)
			continue
		}
		updated = append(updated, src.Name)
	}
	return updated
}

// PruneUnselectedCaches removes cached IP source files for profiles no longer selected.
func (c *Client) PruneUnselectedCaches(selected []string) {
	dir := config.HubSourcesDir(c.cb.GetConfig())
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	keep := make([]string, 0, len(selected))
	for _, s := range selected {
		keep = append(keep, profileSlug(s)+".txt")
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".txt") {
			continue
		}
		if !slices.Contains(keep, e.Name()) {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

func (c *Client) handleRegionConfigSync(rc hubproto.RegionConfigSyncPayload) {
	if rc.Policy == nil || !rc.Policy.Enabled {
		return
	}
	if c.cb.ApplyRegionConfig == nil {
		return
	}
	ack := hubproto.RegionConfigAckPayload{
		Channel:   rc.Channel,
		RegionKey: rc.RegionKey,
		Version:   rc.Policy.Version,
		UpdatedAt: time.Now().UTC(),
	}
	if err := c.cb.ApplyRegionConfig(rc); err != nil {
		ack.Applied = false
		ack.Error = err.Error()
		c.logger.Warn("应用管理端地区统一配置失败", "channel", rc.Channel, "region", rc.RegionKey, "version", rc.Policy.Version, "error", err)
	} else {
		ack.Applied = true
		p := hubproto.NormalizeProvider(rc.Channel)
		c.mu.Lock()
		if p == hubproto.ProviderCloudflare {
			c.syncState.LastRegionPolicyVersion = rc.Policy.Version
		} else {
			if c.syncState.Channels == nil {
				c.syncState.Channels = map[string]SyncState{}
			}
			entry := c.syncState.Channels[p]
			entry.LastRegionPolicyVersion = rc.Policy.Version
			c.syncState.Channels[p] = entry
		}
		st := c.syncState
		c.mu.Unlock()
		_ = c.saveSyncState(st)
		c.NotifyProfileUpdate()
	}
	c.sendEnvelope(hubproto.TypeRegionConfigAck, ack)
}

func (c *Client) setError(msg string) {
	c.mu.Lock()
	c.lastError = msg
	c.mu.Unlock()
}
