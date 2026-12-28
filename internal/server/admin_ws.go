package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/gorilla/websocket"
)

const (
	adminWSPingPeriod  = 25 * time.Second
	adminWSPongWait    = 75 * time.Second
	adminWSWriteWait   = 10 * time.Second
	adminWSThrottleDur = 300 * time.Millisecond
)

type adminWSClient struct {
	hub          *adminWSHub
	conn         *websocket.Conn
	sid          string
	send         chan []byte
	done         chan struct{}
	once         sync.Once
	watchNodeID  string
	watchChannel string
	watchRuntime bool
	watchLogs    bool
}

type adminWSRequest struct {
	Type       string         `json:"type"`
	RequestID  string         `json:"request_id"`
	Action     string         `json:"action"` // "get_config" | "set_config" | "get_config_file" | "set_config_file" | "get_runtime" | "action" | "test_speed_url"
	NodeID     string         `json:"node_id"`
	Channel    string         `json:"channel,omitempty"`
	LogChannel string         `json:"log_channel,omitempty"`
	Patch      map[string]any `json:"patch,omitempty"`
	ConfigJSON string         `json:"config_json,omitempty"`
	Op         string         `json:"op,omitempty"`
	URL        string         `json:"url,omitempty"`
	Runtime    bool           `json:"runtime,omitempty"`
	Logs       bool           `json:"logs,omitempty"`
}

func (c *adminWSClient) enqueue(data []byte) bool {
	select {
	case c.send <- data:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *adminWSClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *adminWSClient) writePump() {
	ticker := time.NewTicker(adminWSPingPeriod)
	defer func() {
		ticker.Stop()
		c.close()
	}()
	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(adminWSWriteWait))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(adminWSWriteWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

type adminWSHub struct {
	srv     *Server
	mu      sync.Mutex
	clients map[*adminWSClient]struct{}

	// Cache latest runtime snapshot & recent log ring per (nodeID, channel) for immediate replay to 2nd+ watchers.
	lastRuntime  map[string]map[string]json.RawMessage
	lastChannels map[string]map[string]json.RawMessage
	lastLogs     map[string]map[string][]string

	stopCh   chan struct{}
	stopOnce sync.Once

	throttleMu sync.Mutex
	timer      *time.Timer
	pending    bool
}

func newAdminWSHub(srv *Server) *adminWSHub {
	h := &adminWSHub{
		srv:          srv,
		clients:      make(map[*adminWSClient]struct{}),
		lastRuntime:  make(map[string]map[string]json.RawMessage),
		lastChannels: make(map[string]map[string]json.RawMessage),
		lastLogs:     make(map[string]map[string][]string),
		stopCh:       make(chan struct{}),
	}
	go h.watchLeaseRenewLoop()
	return h
}

func (h *adminWSHub) watchLeaseRenewLoop() {
	ticker := time.NewTicker(25 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-h.stopCh:
			return
		case <-ticker.C:
			h.renewWatchedNodes()
		}
	}
}

func (h *adminWSHub) renewWatchedNodes() {
	var expired []*adminWSClient
	nodeSet := make(map[string]struct{})
	h.mu.Lock()
	for c := range h.clients {
		if c.watchNodeID == "" || (!c.watchRuntime && !c.watchLogs) {
			continue
		}
		if h.srv != nil && h.srv.sessions != nil && !h.srv.sessions.valid(c.sid) {
			nodeSet[c.watchNodeID] = struct{}{}
			c.watchNodeID = ""
			c.watchRuntime = false
			c.watchLogs = false
			expired = append(expired, c)
			continue
		}
		nodeSet[c.watchNodeID] = struct{}{}
	}
	h.mu.Unlock()
	for _, c := range expired {
		h.srv.sendAdminWSRPCResponse(c, "", false, nil, "登录会话已过期，请刷新页面重新登录")
		c.close()
	}
	for nodeID := range nodeSet {
		h.syncNodeWatch(nodeID)
	}
}

func (h *adminWSHub) syncNodeWatch(nodeID string) {
	if nodeID == "" || h.srv == nil || h.srv.hub == nil {
		return
	}
	rtSet := make(map[string]bool)
	logSet := make(map[string]bool)
	h.mu.Lock()
	for c := range h.clients {
		if c.watchNodeID != nodeID {
			continue
		}
		if c.watchRuntime {
			rtSet[hubproto.NormalizeProvider(c.watchChannel)] = true
		}
		if c.watchLogs {
			logSet[hubproto.NormalizeLogChannel(c.watchChannel)] = true
		}
	}
	h.mu.Unlock()
	if len(rtSet) == 0 && len(logSet) == 0 {
		h.srv.hub.sendWatchControl(nodeID, hubproto.NodeWatchControlPayload{})
		return
	}
	node, ok := h.srv.hub.store.getNode(nodeID)
	if !ok || !node.Enabled || !node.HasCapability(hubproto.CapLiveStream) {
		return
	}
	rtChs := make([]string, 0, len(rtSet))
	for ch := range rtSet {
		rtChs = append(rtChs, ch)
	}
	sort.Strings(rtChs)
	logChs := make([]string, 0, len(logSet))
	for ch := range logSet {
		logChs = append(logChs, ch)
	}
	sort.Strings(logChs)
	primary := ""
	if len(rtChs) > 0 {
		primary = rtChs[0]
	} else if len(logChs) > 0 {
		primary = logChs[0]
	}
	primaryLog := ""
	if len(logChs) > 0 {
		primaryLog = logChs[0]
	}
	h.srv.hub.sendWatchControl(nodeID, hubproto.NodeWatchControlPayload{
		Channel:     primary,
		Channels:    rtChs,
		LogChannel:  primaryLog,
		LogChannels: logChs,
		Runtime:     len(rtChs) > 0,
		Logs:        len(logChs) > 0,
		TTLSec:      90,
	})
}

func (h *adminWSHub) sendWatchStatus(c *adminWSClient, nodeID string) {
	online := false
	liveCap := false
	if h.srv != nil && h.srv.hub != nil && nodeID != "" {
		online = h.srv.hub.isOnline(nodeID)
		if n, ok := h.srv.hub.store.getNode(nodeID); ok && n.Enabled {
			liveCap = n.HasCapability(hubproto.CapLiveStream)
		}
	}
	raw, err := json.Marshal(map[string]any{
		"type":         "watch_status",
		"node_id":      nodeID,
		"online":       online,
		"live_capable": liveCap,
	})
	if err == nil {
		c.enqueue(raw)
	}
}

func (h *adminWSHub) OnNodeConnectionChanged(nodeID string, online bool) {
	if nodeID == "" {
		return
	}
	liveCap := false
	if h.srv != nil && h.srv.hub != nil {
		if n, ok := h.srv.hub.store.getNode(nodeID); ok && n.Enabled {
			liveCap = n.HasCapability(hubproto.CapLiveStream)
		}
	}
	raw, err := json.Marshal(map[string]any{
		"type":         "watch_status",
		"node_id":      nodeID,
		"online":       online,
		"live_capable": liveCap,
	})
	var watchers []*adminWSClient
	h.mu.Lock()
	for c := range h.clients {
		if c.watchNodeID == nodeID && (c.watchRuntime || c.watchLogs) {
			watchers = append(watchers, c)
		}
	}
	h.mu.Unlock()
	if err == nil {
		for _, c := range watchers {
			c.enqueue(raw)
		}
	}
	if online && len(watchers) > 0 {
		h.syncNodeWatch(nodeID)
	}
}

func (h *adminWSHub) PushNodeRuntime(nodeID, channel string, raw json.RawMessage, channels map[string]json.RawMessage) {
	if nodeID == "" || len(raw) == 0 {
		return
	}
	ch := hubproto.NormalizeProvider(channel)
	msg, err := json.Marshal(map[string]any{
		"type":     "node_runtime",
		"node_id":  nodeID,
		"channel":  ch,
		"data":     raw,
		"channels": channels,
	})
	if err != nil {
		return
	}
	summaryMsg, _ := json.Marshal(map[string]any{
		"type":     "node_channels",
		"node_id":  nodeID,
		"channels": channels,
	})
	var targets []*adminWSClient
	var summaryTargets []*adminWSClient
	h.mu.Lock()
	if h.lastRuntime == nil {
		h.lastRuntime = make(map[string]map[string]json.RawMessage)
	}
	if h.lastChannels == nil {
		h.lastChannels = make(map[string]map[string]json.RawMessage)
	}
	if h.lastRuntime[nodeID] == nil {
		h.lastRuntime[nodeID] = make(map[string]json.RawMessage)
	}
	h.lastRuntime[nodeID][ch] = append(json.RawMessage(nil), raw...)
	if len(channels) > 0 {
		h.lastChannels[nodeID] = channels
	}
	for c := range h.clients {
		if c.watchNodeID == nodeID && c.watchRuntime {
			if c.watchChannel == "" || hubproto.NormalizeProvider(c.watchChannel) == ch {
				targets = append(targets, c)
			} else if len(channels) > 0 {
				summaryTargets = append(summaryTargets, c)
			}
		}
	}
	h.mu.Unlock()
	for _, c := range targets {
		c.enqueue(msg)
	}
	if len(summaryMsg) > 0 {
		for _, c := range summaryTargets {
			c.enqueue(summaryMsg)
		}
	}
}

func (h *adminWSHub) PushNodeLogs(nodeID string, payload hubproto.NodeLogPushPayload) {
	if nodeID == "" || (len(payload.Lines) == 0 && !payload.Reset) {
		return
	}
	ch := ""
	if strings.TrimSpace(payload.Channel) != "" {
		ch = hubproto.NormalizeLogChannel(payload.Channel)
	}
	msg, err := json.Marshal(map[string]any{
		"type":    "node_logs",
		"node_id": nodeID,
		"channel": ch,
		"data":    payload,
	})
	if err != nil {
		return
	}
	var targets []*adminWSClient
	h.mu.Lock()
	if ch != "" {
		if h.lastLogs == nil {
			h.lastLogs = make(map[string]map[string][]string)
		}
		if h.lastLogs[nodeID] == nil {
			h.lastLogs[nodeID] = make(map[string][]string)
		}
		if payload.Reset {
			cp := append([]string(nil), payload.Lines...)
			if len(cp) > 300 {
				cp = cp[len(cp)-300:]
			}
			h.lastLogs[nodeID][ch] = cp
		} else {
			cur := append(h.lastLogs[nodeID][ch], payload.Lines...)
			if len(cur) > 300 {
				cur = cur[len(cur)-300:]
			}
			h.lastLogs[nodeID][ch] = cur
		}
	}
	for c := range h.clients {
		if c.watchNodeID == nodeID && c.watchLogs {
			if ch == "" || hubproto.NormalizeLogChannel(c.watchChannel) == ch {
				targets = append(targets, c)
			}
		}
	}
	h.mu.Unlock()
	for _, c := range targets {
		c.enqueue(msg)
	}
}

func (h *adminWSHub) unregister(c *adminWSClient) {
	h.mu.Lock()
	oldNodeID := c.watchNodeID
	c.watchNodeID = ""
	c.watchRuntime = false
	c.watchLogs = false
	delete(h.clients, c)
	h.mu.Unlock()
	if oldNodeID != "" {
		h.syncNodeWatch(oldNodeID)
	}
}

func (h *adminWSHub) broadcast(data []byte) {
	h.mu.Lock()
	list := make([]*adminWSClient, 0, len(h.clients))
	for c := range h.clients {
		list = append(list, c)
	}
	h.mu.Unlock()
	for _, c := range list {
		c.enqueue(data)
	}
}

func (h *adminWSHub) hasClients() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.clients) > 0
}

func (h *adminWSHub) register(c *adminWSClient) {
	h.mu.Lock()
	h.clients[c] = struct{}{}
	h.mu.Unlock()
}

func (h *adminWSHub) closeAll() {
	h.stopOnce.Do(func() {
		close(h.stopCh)
	})
	h.throttleMu.Lock()
	if h.timer != nil {
		h.timer.Stop()
		h.timer = nil
	}
	h.pending = false
	h.throttleMu.Unlock()

	h.mu.Lock()
	list := make([]*adminWSClient, 0, len(h.clients))
	for c := range h.clients {
		list = append(list, c)
	}
	h.clients = make(map[*adminWSClient]struct{})
	h.mu.Unlock()
	for _, c := range list {
		c.close()
	}
}

// NotifyStateChanged schedules a coalesced snapshot push (300ms throttle).
func (h *adminWSHub) NotifyStateChanged() {
	if !h.hasClients() {
		return
	}
	h.throttleMu.Lock()
	if h.pending {
		h.throttleMu.Unlock()
		return
	}
	h.pending = true
	h.timer = time.AfterFunc(adminWSThrottleDur, func() {
		h.throttleMu.Lock()
		h.pending = false
		h.timer = nil
		h.throttleMu.Unlock()
		if !h.hasClients() {
			return
		}
		h.pushSnapshotNow()
	})
	h.throttleMu.Unlock()
}

func (h *adminWSHub) pushSnapshotNow() {
	snap := h.buildSnapshot()
	data, err := json.Marshal(map[string]any{
		"type": "snapshot",
		"data": snap,
	})
	if err != nil {
		return
	}
	h.broadcast(data)
}

// EmitAlert immediately broadcasts a real-time toast alert to all connected admin browsers.
func (h *adminWSHub) EmitAlert(level, message string) {
	if strings.TrimSpace(message) == "" || !h.hasClients() {
		return
	}
	if level == "" {
		level = "info"
	}
	data, err := json.Marshal(map[string]any{
		"type": "alert",
		"data": map[string]any{
			"level":   level,
			"message": message,
			"time":    time.Now().Local().Format("15:04:05"),
		},
	})
	if err != nil {
		return
	}
	h.broadcast(data)
}

type adminProfileLive struct {
	Name                    string `json:"name"`
	UniqueIPsWritten        int    `json:"unique_ips_written"`
	ReportedTotal           int    `json:"reported_total"`
	LastSuccessAt           string `json:"last_success_at"`
	LastVerifyAt            string `json:"last_verify_at"`
	LastVerifyRaw           int    `json:"last_verify_raw"`
	LastVerifyPassed        int    `json:"last_verify_passed"`
	LastVerifyProxyCount    int    `json:"last_verify_proxy_count"`
	LastVerifyOfficialCount int    `json:"last_verify_official_count"`
	LastVerifyTopColos      string `json:"last_verify_top_colos"`
	LastVerifyWarning       string `json:"last_verify_warning"`
}

type adminNodeLive struct {
	NodeID               string  `json:"node_id"`
	DeviceName           string  `json:"device_name"`
	Online               bool    `json:"online"`
	Enabled              bool    `json:"enabled"`
	Version              string  `json:"version"`
	RegionLabel          string  `json:"region_label"`
	RegionKey            string  `json:"region_key"`
	LastSeenAt           string  `json:"last_seen_at"`
	UpdateStage          string  `json:"update_stage"`
	UpdateStageLabel     string  `json:"update_stage_label"`
	UpdateTargetVersion  string  `json:"update_target_version"`
	UpdateMessage        string  `json:"update_message"`
	UpdateRetryAttempt    int                                    `json:"update_retry_attempt"`
	UpdateRetryMax        int                                    `json:"update_retry_max"`
	UpdateRetryState      string                                 `json:"update_retry_state"`
	UpdateUpdatedAtUnix   int64                                  `json:"update_updated_at_unix,omitempty"`
	LastOTASuccessTooltip string                                 `json:"last_ota_success_tooltip,omitempty"`
	RegionPolicyVersion  int64                                  `json:"region_policy_version"`
	RegionPolicyError    string                                 `json:"region_policy_error"`
	RegionPolicyVersions map[string]int64                       `json:"region_policy_versions,omitempty"`
	RegionPolicyErrors   map[string]string                      `json:"region_policy_errors,omitempty"`
	AllowRegionConfig    bool                                   `json:"allow_region_config"`
	RemoteCapable        bool                                   `json:"remote_capable"`
	MultiCDN             bool                                   `json:"multi_cdn"`
	OTAReady             bool                                   `json:"ota_ready"`
	MinMBps              float64                                `json:"min_mbps"`
	SpeedMode            string                                 `json:"speed_mode"`
	SpeedStreams         int                                    `json:"speed_streams"`
	ChannelMeta          map[string]hubproto.ChannelProfileMeta `json:"channel_meta,omitempty"`
	ContributedBlacklist int                                    `json:"contributed_blacklist"`
	ContributedForceTest int                                    `json:"contributed_force_test"`
	ContributedExempt    int                                    `json:"contributed_exempt"`
}

type adminRegionLive struct {
	Key           string `json:"key"`
	Channel       string `json:"channel"`
	Virtual       bool   `json:"virtual,omitempty"`
	Version       int64  `json:"version"`
	BL            int    `json:"bl"`
	FT            int    `json:"ft"`
	EX            int    `json:"ex"`
	PendingVotes  int    `json:"pending_votes"`
	PolicyEnabled bool   `json:"policy_enabled"`
	PolicyVersion int64  `json:"policy_version"`
}

type adminSnapshot struct {
	ServerTime string                      `json:"server_time"`
	Fetch      Status                      `json:"fetch"`
	FetchLabel string                      `json:"fetch_label"`
	Verify     VerifyLiveStatus            `json:"verify"`
	Counts     map[string]int              `json:"counts"`
	Profiles   map[string]adminProfileLive `json:"profiles"`
	Nodes      []adminNodeLive             `json:"nodes"`
	Regions    []adminRegionLive           `json:"regions"`
}

func (h *adminWSHub) buildSnapshot() adminSnapshot {
	s := h.srv
	cfg := s.cfgStore.get()
	st := s.getStatus()
	nodes := s.hub.store.listNodes()
	onlineMap := s.hub.onlineIDs()
	regGroups, blTotal, ftTotal, exTotal := s.hub.store.regionStats()
	regViews := s.hub.store.listRegionViews("")
	var verLive VerifyLiveStatus
	if s.verifier != nil {
		verLive = s.verifier.LiveStatus()
	}

	ipSum := 0
	sharedCount := 0
	profiles := make(map[string]adminProfileLive, len(cfg.Profiles))
	for name, p := range cfg.Profiles {
		if p == nil {
			continue
		}
		ipSum += p.UniqueIPsWritten
		if p.NodeShareEnabled {
			sharedCount++
		}
		rep := 0
		if p.ReportedTotal != nil {
			rep = *p.ReportedTotal
		}
		profiles[name] = adminProfileLive{
			Name:                    name,
			UniqueIPsWritten:        p.UniqueIPsWritten,
			ReportedTotal:           rep,
			LastSuccessAt:           p.LastSuccessAt,
			LastVerifyAt:            p.LastVerifyAt,
			LastVerifyRaw:           p.LastVerifyRaw,
			LastVerifyPassed:        p.LastVerifyPassed,
			LastVerifyProxyCount:    p.LastVerifyProxyCount,
			LastVerifyOfficialCount: p.LastVerifyOfficialCount,
			LastVerifyTopColos:      p.LastVerifyTopColos,
			LastVerifyWarning:       p.LastVerifyWarning,
		}
	}

	now := s.hub.store.now()
	nodeLives := make([]adminNodeLive, 0, len(nodes))
	for _, n := range nodes {
		updStage, updLabel, updTarget, updMsg := "", "", "", ""
		var updAtUnix int64
		if otaStatusVisible(n, now) {
			updStage = n.UpdateStage
			updLabel = otaStageLabel(n.UpdateStage)
			updTarget = n.UpdateTargetVersion
			updMsg = n.UpdateMessage
			if !n.UpdateUpdatedAt.IsZero() {
				updAtUnix = n.UpdateUpdatedAt.Unix()
			}
		}
		nodeLives = append(nodeLives, adminNodeLive{
			NodeID:                n.NodeID,
			DeviceName:            n.DeviceName,
			Online:                onlineMap[n.NodeID],
			Enabled:               n.Enabled,
			Version:               n.Version,
			RegionLabel:           n.Region.DisplayLabel(),
			RegionKey:             n.Region.Key(),
			LastSeenAt:            fmtTime(n.LastSeenAt),
			UpdateStage:           updStage,
			UpdateStageLabel:      updLabel,
			UpdateTargetVersion:   updTarget,
			UpdateMessage:         updMsg,
			UpdateRetryAttempt:    n.UpdateRetryAttempt,
			UpdateRetryMax:        n.UpdateRetryMax,
			UpdateRetryState:      n.UpdateRetryState,
			UpdateUpdatedAtUnix:   updAtUnix,
			LastOTASuccessTooltip: nodeLastOTASuccessTooltip(n),
			RegionPolicyVersion:  n.RegionPolicyVersion,
			RegionPolicyError:    n.RegionPolicyError,
			RegionPolicyVersions: n.RegionPolicyVersions,
			RegionPolicyErrors:   n.RegionPolicyErrors,
			AllowRegionConfig:    n.RegionConfigAllowed(),
			RemoteCapable:        n.HasCapability(hubproto.CapRemoteConfig),
			MultiCDN:             n.HasCapability(hubproto.CapMultiCDN),
			OTAReady:             n.OTAReady,
			MinMBps:              n.MinMBps,
			SpeedMode:            n.SpeedMode,
			SpeedStreams:         n.SpeedStreams,
			ChannelMeta:          n.ChannelMeta,
			ContributedBlacklist: n.ContributedBlacklist,
			ContributedForceTest: n.ContributedForceTest,
			ContributedExempt:    n.ContributedExempt,
		})
	}

	regLives := make([]adminRegionLive, 0, len(regViews))
	for _, rv := range regViews {
		rl := adminRegionLive{
			Key:          rv.Key,
			Channel:      rv.Channel,
			Virtual:      rv.Virtual,
			Version:      rv.Version,
			BL:           len(rv.Blacklist),
			FT:           len(rv.ForceTest),
			EX:           len(rv.Exempt),
			PendingVotes: len(rv.PendingVotes),
		}
		if rv.Policy != nil {
			rl.PolicyEnabled = rv.Policy.Enabled
			rl.PolicyVersion = rv.Policy.Version
		}
		regLives = append(regLives, rl)
	}

	return adminSnapshot{
		ServerTime: time.Now().Local().Format("2006-01-02 15:04:05"),
		Fetch:      st,
		FetchLabel: stateLabel(st.State),
		Verify:     verLive,
		Counts: map[string]int{
			"online_nodes":    len(onlineMap),
			"total_nodes":     len(nodes),
			"profiles_count":  len(cfg.Profiles),
			"shared_profiles": sharedCount,
			"ip_sum":          ipSum,
			"region_groups":   regGroups,
			"bl_total":        blTotal,
			"ft_total":        ftTotal,
			"ex_total":        exTotal,
			"lists_total":     blTotal + ftTotal + exTotal,
		},
		Profiles: profiles,
		Nodes:    nodeLives,
		Regions:  regLives,
	}
}

func sameOriginHost(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

var adminWSUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 8192,
	CheckOrigin:     sameOriginHost,
}

func (s *Server) handleAdminWS(w http.ResponseWriter, r *http.Request) {
	if !s.isAuthed(r) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if !sameOriginHost(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return
	}
	sid := ""
	if c, err := r.Cookie(sessionCookieName); err == nil {
		sid = c.Value
	}
	conn, err := adminWSUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	conn.SetReadLimit(2 * 1024 * 1024)
	client := &adminWSClient{
		hub:  s.adminWS,
		conn: conn,
		sid:  sid,
		send: make(chan []byte, 64),
		done: make(chan struct{}),
	}
	s.adminWS.register(client)
	defer func() {
		s.adminWS.unregister(client)
		client.close()
	}()

	_ = conn.SetReadDeadline(time.Now().Add(adminWSPongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(adminWSPongWait))
		return nil
	})

	go client.writePump()

	// Send immediate initial snapshot on connect.
	if data, err := json.Marshal(map[string]any{
		"type": "snapshot",
		"data": s.adminWS.buildSnapshot(),
	}); err == nil {
		client.enqueue(data)
	}

	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(adminWSPongWait))
		if msgType != websocket.TextMessage || len(raw) == 0 {
			continue
		}
		var req adminWSRequest
		if err := json.Unmarshal(raw, &req); err != nil {
			continue
		}
		switch req.Type {
		case "ping":
			if data, err := json.Marshal(map[string]any{"type": "pong"}); err == nil {
				client.enqueue(data)
			}
		case "rpc_request":
			if strings.TrimSpace(req.RequestID) != "" {
				go s.handleAdminWSRPC(client, req)
			}
		case "watch_node":
			if !s.sessions.valid(client.sid) {
				s.sendAdminWSRPCResponse(client, "", false, nil, "登录会话已过期，请刷新页面重新登录")
				time.AfterFunc(100*time.Millisecond, client.close)
				continue
			}
			newNodeID := strings.TrimSpace(req.NodeID)
			watchCh := ""
			if req.Logs {
				watchCh = hubproto.NormalizeLogChannel(req.Channel)
			} else {
				watchCh = hubproto.NormalizeProvider(req.Channel)
			}
			var replayRT json.RawMessage
			var replayChs map[string]json.RawMessage
			var replayLogs []string
			s.adminWS.mu.Lock()
			oldNodeID := client.watchNodeID
			if newNodeID != "" && (req.Runtime || req.Logs) {
				client.watchNodeID = newNodeID
				client.watchChannel = watchCh
				client.watchRuntime = req.Runtime
				client.watchLogs = req.Logs
				if req.Runtime {
					rtCh := hubproto.NormalizeProvider(watchCh)
					if m := s.adminWS.lastRuntime[newNodeID]; m != nil && len(m[rtCh]) > 0 {
						replayRT = append(json.RawMessage(nil), m[rtCh]...)
					}
					replayChs = s.adminWS.lastChannels[newNodeID]
				}
				if req.Logs {
					logCh := hubproto.NormalizeLogChannel(watchCh)
					if m := s.adminWS.lastLogs[newNodeID]; m != nil && len(m[logCh]) > 0 {
						replayLogs = append([]string(nil), m[logCh]...)
					}
				}
			} else {
				client.watchNodeID = ""
				client.watchChannel = ""
				client.watchRuntime = false
				client.watchLogs = false
			}
			s.adminWS.mu.Unlock()
			if oldNodeID != "" && (oldNodeID != newNodeID || (!req.Runtime && !req.Logs)) {
				s.adminWS.syncNodeWatch(oldNodeID)
			}
			if newNodeID != "" && (req.Runtime || req.Logs) {
				s.adminWS.sendWatchStatus(client, newNodeID)
				if len(replayRT) > 0 {
					if raw, err := json.Marshal(map[string]any{
						"type":     "node_runtime",
						"node_id":  newNodeID,
						"channel":  hubproto.NormalizeProvider(watchCh),
						"data":     replayRT,
						"channels": replayChs,
					}); err == nil {
						client.enqueue(raw)
					}
				} else if len(replayChs) > 0 {
					if raw, err := json.Marshal(map[string]any{
						"type":     "node_channels",
						"node_id":  newNodeID,
						"channels": replayChs,
					}); err == nil {
						client.enqueue(raw)
					}
				}
				if len(replayLogs) > 0 {
					if raw, err := json.Marshal(map[string]any{
						"type":    "node_logs",
						"node_id": newNodeID,
						"channel": hubproto.NormalizeLogChannel(watchCh),
						"data":    hubproto.NodeLogPushPayload{Channel: hubproto.NormalizeLogChannel(watchCh), Lines: replayLogs, Reset: true},
					}); err == nil {
						client.enqueue(raw)
					}
				}
				s.adminWS.syncNodeWatch(newNodeID)
			}
		case "unwatch_node":
			s.adminWS.mu.Lock()
			oldNodeID := client.watchNodeID
			client.watchNodeID = ""
			client.watchRuntime = false
			client.watchLogs = false
			s.adminWS.mu.Unlock()
			if oldNodeID != "" {
				s.adminWS.syncNodeWatch(oldNodeID)
			}
		}
	}
}

func (s *Server) sendAdminWSRPCResponse(c *adminWSClient, reqID string, ok bool, data any, errMsg string) {
	payload := map[string]any{
		"type":       "rpc_response",
		"request_id": reqID,
		"ok":         ok,
	}
	if ok {
		payload["data"] = data
	} else {
		payload["error"] = errMsg
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	c.enqueue(raw)
}

func (s *Server) handleAdminWSRPC(c *adminWSClient, req adminWSRequest) {
	reqID := strings.TrimSpace(req.RequestID)
	if !s.sessions.valid(c.sid) {
		s.sendAdminWSRPCResponse(c, reqID, false, nil, "登录会话已过期，请刷新页面重新登录")
		time.AfterFunc(100*time.Millisecond, c.close)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	switch strings.TrimSpace(req.Action) {
	case "get_config":
		out, _, err := s.execNodeRemoteGetConfigChannel(ctx, req.NodeID, req.Channel)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, out, "")
	case "set_config":
		data, _, err := s.execNodeRemoteSetConfigChannel(ctx, req.NodeID, req.Channel, req.Patch)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	case "get_config_file":
		data, _, err := s.execNodeRemoteGetConfigFile(ctx, req.NodeID)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	case "set_config_file":
		data, _, err := s.execNodeRemoteSetConfigFile(ctx, req.NodeID, req.ConfigJSON)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	case "get_runtime":
		data, _, err := s.execNodeRemoteGetRuntimeChannelLog(ctx, req.NodeID, req.Channel, req.LogChannel)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	case "test_speed_url":
		data, _, err := s.execNodeRemoteTestSpeedURL(ctx, req.NodeID, req.Channel, req.URL)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	case "action":
		data, _, err := s.execNodeRemoteActionChannel(ctx, req.NodeID, req.Channel, req.Op)
		if err != nil {
			s.sendAdminWSRPCResponse(c, reqID, false, nil, err.Error())
			return
		}
		s.sendAdminWSRPCResponse(c, reqID, true, data, "")
	default:
		s.sendAdminWSRPCResponse(c, reqID, false, nil, "未知操作")
	}
}

func (s *Server) notifyAdminState() {
	if s != nil && s.adminWS != nil {
		s.adminWS.NotifyStateChanged()
	}
}

func (s *Server) emitAdminAlert(level, msg string) {
	if s != nil && s.adminWS != nil {
		s.adminWS.EmitAlert(level, msg)
	}
}
