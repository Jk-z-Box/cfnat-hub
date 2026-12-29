package server

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
	"github.com/gorilla/websocket"
)

const (
	wsWriteWait  = 10 * time.Second
	wsPongWait   = 75 * time.Second
	wsPingPeriod = 25 * time.Second
	wsMaxMsgSize = 4 << 20
)

var wsUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin:     func(r *http.Request) bool { return true },
}

type wsClient struct {
	hub    *wsHub
	nodeID string
	conn   *websocket.Conn
	send   chan []byte
	done   chan struct{}
	once   sync.Once
}

func (c *wsClient) enqueue(msg []byte) bool {
	select {
	case c.send <- msg:
		return true
	case <-c.done:
		return false
	default:
		return false
	}
}

func (c *wsClient) sendJSON(msgType string, payload any) bool {
	data, err := hubproto.Encode(msgType, payload)
	if err != nil {
		return false
	}
	return c.enqueue(data)
}

func (c *wsClient) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

func (c *wsClient) writePump() {
	ticker := time.NewTicker(wsPingPeriod)
	defer func() {
		ticker.Stop()
		c.close()
	}()
	for {
		select {
		case <-c.done:
			return
		case msg := <-c.send:
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := c.conn.WriteMessage(websocket.TextMessage, msg); err != nil {
				return
			}
		case <-ticker.C:
			_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

type wsHub struct {
	srv   *Server
	store *hubStore

	mu      sync.RWMutex
	clients map[string]*wsClient

	rpcMu      sync.Mutex
	rpcPending map[string]chan hubproto.NodeRPCResponsePayload
}

func newWSHub(srv *Server, dataDir string) *wsHub {
	return &wsHub{
		srv:        srv,
		store:      newHubStore(dataDir),
		clients:    make(map[string]*wsClient),
		rpcPending: make(map[string]chan hubproto.NodeRPCResponsePayload),
	}
}

func (h *wsHub) reloadFromDisk() error {
	return h.store.reload()
}

func (h *wsHub) isOnline(nodeID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	_, ok := h.clients[nodeID]
	return ok
}

func (h *wsHub) onlineCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func (h *wsHub) onlineIDs() map[string]bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	out := make(map[string]bool, len(h.clients))
	for id := range h.clients {
		out[id] = true
	}
	return out
}

func (h *wsHub) register(c *wsClient) {
	h.mu.Lock()
	old := h.clients[c.nodeID]
	h.clients[c.nodeID] = c
	h.mu.Unlock()
	if old != nil && old != c {
		old.sendJSON(hubproto.TypeNodeControl, hubproto.NodeControlPayload{
			Action: "kick",
			Reason: "replaced_by_new_connection",
		})
		time.AfterFunc(80*time.Millisecond, old.close)
	}
}

func (h *wsHub) unregister(c *wsClient) {
	h.mu.Lock()
	if cur, ok := h.clients[c.nodeID]; ok && cur == c {
		delete(h.clients, c.nodeID)
	}
	h.mu.Unlock()
}

func (h *wsHub) kickNode(nodeID, reason string) {
	h.mu.Lock()
	c := h.clients[nodeID]
	if c != nil {
		delete(h.clients, nodeID)
	}
	h.mu.Unlock()
	if c != nil {
		c.sendJSON(hubproto.TypeNodeControl, hubproto.NodeControlPayload{
			Action: "kick",
			Reason: reason,
		})
		time.AfterFunc(80*time.Millisecond, c.close)
		if h.srv != nil && h.srv.adminWS != nil {
			h.srv.adminWS.OnNodeConnectionChanged(nodeID, false)
		}
	}
}

func (h *wsHub) sendNodeUpdate(nodeID string, payload hubproto.NodeUpdatePayload) bool {
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return false
	}
	return c.sendJSON(hubproto.TypeNodeUpdate, payload)
}

func (h *wsHub) sendWatchControl(nodeID string, ctrl hubproto.NodeWatchControlPayload) bool {
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return false
	}
	return c.sendJSON(hubproto.TypeNodeWatchControl, ctrl)
}

func (h *wsHub) CallNodeRPC(ctx context.Context, nodeID, method string, params any) (hubproto.NodeRPCResponsePayload, error) {
	return h.CallNodeRPCChannel(ctx, nodeID, "", method, params)
}

func nodeSupportsChannel(node *NodeRecord, ch string) bool {
	if node == nil {
		return false
	}
	p := hubproto.NormalizeProvider(ch)
	switch p {
	case hubproto.ProviderCloudflare:
		return true
	case hubproto.ProviderCloudFrontV6:
		return node.HasCapability(hubproto.CapCloudFrontV6)
	default:
		return node.HasCapability(hubproto.CapMultiCDN)
	}
}

func (h *wsHub) CallNodeRPCChannel(ctx context.Context, nodeID, channel, method string, params any) (hubproto.NodeRPCResponsePayload, error) {
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return hubproto.NodeRPCResponsePayload{}, errors.New("节点当前离线")
	}
	node, ok := h.store.getNode(nodeID)
	if !ok || !node.Enabled {
		return hubproto.NodeRPCResponsePayload{}, errors.New("节点不存在或已禁用")
	}
	if !node.HasCapability(hubproto.CapRemoteConfig) {
		return hubproto.NodeRPCResponsePayload{}, errors.New("该节点版本较旧，请先升级节点至 v1.5.0")
	}
	ch := hubproto.NormalizeProvider(channel)
	if !nodeSupportsChannel(node, ch) {
		if ch == hubproto.ProviderCloudFrontV6 {
			return hubproto.NodeRPCResponsePayload{}, errors.New("该节点版本不支持 CloudFront IPv6 通道，请先升级节点至 v1.13.9+")
		}
		return hubproto.NodeRPCResponsePayload{}, errors.New("该节点版本不支持多 CDN 通道，请先升级节点")
	}
	reqID, err := hubproto.RandomHex(8)
	if err != nil {
		return hubproto.NodeRPCResponsePayload{}, err
	}
	var rawParams json.RawMessage
	if params != nil {
		rawParams, err = json.Marshal(params)
		if err != nil {
			return hubproto.NodeRPCResponsePayload{}, err
		}
	}
	chMap := make(chan hubproto.NodeRPCResponsePayload, 1)
	h.rpcMu.Lock()
	h.rpcPending[reqID] = chMap
	h.rpcMu.Unlock()
	defer func() {
		h.rpcMu.Lock()
		delete(h.rpcPending, reqID)
		h.rpcMu.Unlock()
	}()

	rpcCh := ""
	if ch != hubproto.ProviderCloudflare {
		rpcCh = ch
	}
	if !c.sendJSON(hubproto.TypeNodeRPCRequest, hubproto.NodeRPCRequestPayload{
		RequestID: reqID,
		Channel:   rpcCh,
		Method:    method,
		Params:    rawParams,
	}) {
		return hubproto.NodeRPCResponsePayload{}, errors.New("发送远程指令失败（连接繁忙或已断开）")
	}

	// Always cap node RPC wait at 10s so the server returns a real error before the browser's 15s timeout fires.
	waitCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	select {
	case resp := <-chMap:
		return resp, nil
	case <-c.done:
		return hubproto.NodeRPCResponsePayload{}, errors.New("节点连接已断开")
	case <-waitCtx.Done():
		return hubproto.NodeRPCResponsePayload{}, errors.New("等待节点响应超时")
	}
}

func (h *wsHub) deliverRPCResponse(resp hubproto.NodeRPCResponsePayload) {
	if resp.RequestID == "" {
		return
	}
	h.rpcMu.Lock()
	ch := h.rpcPending[resp.RequestID]
	h.rpcMu.Unlock()
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

func (h *wsHub) BroadcastRegionConfig(regionKey string) int {
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	cfgPayload := h.store.exportRegionConfig(regionKey)
	if cfgPayload == nil {
		return 0
	}
	data, err := hubproto.Encode(hubproto.TypeRegionConfigSync, cfgPayload)
	if err != nil {
		return 0
	}
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.clients))
	for _, c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	sent := 0
	for _, c := range clients {
		node, ok := h.store.getNode(c.nodeID)
		if !ok || !node.Enabled || !node.Region.IsSet() || node.Region.Key() != baseKey {
			continue
		}
		if !node.RegionConfigAllowed() || !node.HasCapability(hubproto.CapRegionConfig) {
			continue
		}
		if !nodeSupportsChannel(node, ch) {
			continue
		}
		if c.enqueue(data) {
			sent++
		}
	}
	return sent
}

func (h *wsHub) pushRegionConfigToNode(nodeID string) bool {
	node, ok := h.store.getNode(nodeID)
	if !ok || !node.Enabled || !node.Region.IsSet() || !node.RegionConfigAllowed() || !node.HasCapability(hubproto.CapRegionConfig) {
		return false
	}
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return false
	}
	sent := false
	for _, ch := range hubproto.AllProviders {
		if !nodeSupportsChannel(node, ch) {
			continue
		}
		rk := hubproto.RegionProviderKey(node.Region.Key(), ch)
		cfgPayload := h.store.exportRegionConfig(rk)
		if cfgPayload != nil && cfgPayload.Policy != nil && cfgPayload.Policy.Enabled {
			if c.sendJSON(hubproto.TypeRegionConfigSync, cfgPayload) {
				sent = true
			}
		}
	}
	return sent
}

func (h *wsHub) sharedProfilesCatalog() []hubproto.ProfileSummary {
	cfg := h.srv.cfgStore.get()
	names := sortedKeys(cfg.Profiles)
	var out []hubproto.ProfileSummary
	for _, name := range names {
		p := cfg.Profiles[name]
		if p == nil || !p.NodeShareEnabled {
			continue
		}
		out = append(out, hubproto.ProfileSummary{
			Name:             name,
			Slug:             ProfileSlug(name),
			Provider:         hubproto.NormalizeProvider(p.Provider),
			UniqueIPsWritten: p.UniqueIPsWritten,
			LastSuccessAt:    p.LastSuccessAt,
			Query:            BuildQuery(p),
		})
	}
	return out
}

func (h *wsHub) loadProfileIPData(requested []string) []hubproto.ProfileIPData {
	cfg := h.srv.cfgStore.get()
	out := make([]hubproto.ProfileIPData, 0, len(requested))
	for _, name := range requested {
		p := cfg.Profiles[name]
		if p == nil || !p.NodeShareEnabled {
			continue
		}
		path := h.srv.profileDownloadPath(name)
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		text := string(data)
		count := 0
		for _, line := range strings.Split(text, "\n") {
			if strings.TrimSpace(line) != "" {
				count++
			}
		}
		out = append(out, hubproto.ProfileIPData{
			Name:      name,
			Slug:      ProfileSlug(name),
			Provider:  hubproto.NormalizeProvider(p.Provider),
			UpdatedAt: p.LastSuccessAt,
			IPsText:   text,
			Count:     count,
		})
	}
	return out
}

func (h *wsHub) BroadcastProfilesCatalog() {
	catalog := h.sharedProfilesCatalog()
	payload, err := hubproto.Encode(hubproto.TypeProfilesCatalog, hubproto.ProfilesCatalogPayload{Profiles: catalog})
	if err != nil {
		return
	}
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.clients))
	for _, c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		node, ok := h.store.getNode(c.nodeID)
		if !ok || !node.Enabled || !node.AllowIPSources {
			continue
		}
		c.enqueue(payload)
	}
}

func (h *wsHub) PushProfileIPsToSubscribers(profileName string) {
	items := h.loadProfileIPData([]string{profileName})
	if len(items) == 0 {
		return
	}
	payload, err := hubproto.Encode(hubproto.TypeIPSourcesData, hubproto.IPSourcesDataPayload{Sources: items})
	if err != nil {
		return
	}
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.clients))
	for _, c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		node, ok := h.store.getNode(c.nodeID)
		if !ok || !node.Enabled || !node.AllowIPSources {
			continue
		}
		if slices.Contains(node.SubscribedProfiles, profileName) {
			c.enqueue(payload)
		}
	}
}

func (h *wsHub) BroadcastRegionLists(regionKey string) {
	if regionKey == "" {
		return
	}
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	syncPayload := h.store.exportRegionLists(regionKey)
	msg, err := hubproto.Encode(hubproto.TypeRegionListsSync, syncPayload)
	if err != nil {
		return
	}
	h.mu.RLock()
	clients := make([]*wsClient, 0, len(h.clients))
	for _, c := range h.clients {
		clients = append(clients, c)
	}
	h.mu.RUnlock()
	for _, c := range clients {
		node, ok := h.store.getNode(c.nodeID)
		if !ok || !node.Enabled || !node.AllowDownload {
			continue
		}
		if !node.Region.IsSet() || node.Region.Key() != baseKey {
			continue
		}
		if !nodeSupportsChannel(node, ch) {
			continue
		}
		c.enqueue(msg)
	}
}

func (h *wsHub) BroadcastAllRegionLists() {
	h.store.mu.Lock()
	keys := sortedKeys(h.store.regions)
	h.store.mu.Unlock()
	for _, k := range keys {
		h.BroadcastRegionLists(k)
	}
}

func (h *wsHub) pushRegionListsToNode(nodeID string) {
	node, ok := h.store.getNode(nodeID)
	if !ok || !node.Enabled || !node.AllowDownload || !node.Region.IsSet() {
		return
	}
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return
	}
	for _, ch := range hubproto.AllProviders {
		if !nodeSupportsChannel(node, ch) {
			continue
		}
		rk := hubproto.RegionProviderKey(node.Region.Key(), ch)
		if ch == hubproto.ProviderCloudflare || h.store.hasRegionKey(rk) {
			c.sendJSON(hubproto.TypeRegionListsSync, h.store.exportRegionLists(rk))
		}
	}
}

func (h *wsHub) pushCatalogToNode(nodeID string) {
	node, ok := h.store.getNode(nodeID)
	if !ok || !node.Enabled {
		return
	}
	h.mu.RLock()
	c := h.clients[nodeID]
	h.mu.RUnlock()
	if c == nil {
		return
	}
	if node.AllowIPSources {
		c.sendJSON(hubproto.TypeProfilesCatalog, hubproto.ProfilesCatalogPayload{Profiles: h.sharedProfilesCatalog()})
	} else {
		c.sendJSON(hubproto.TypeProfilesCatalog, hubproto.ProfilesCatalogPayload{Profiles: []hubproto.ProfileSummary{}})
	}
}

var trustedProxyCIDRs = func() []*net.IPNet {
	// Official Cloudflare IPv4/IPv6 ranges so proxied requests keep real visitor IPs while blocking direct-port spoofing.
	raw := []string{
		"173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
		"141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
		"197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
		"104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
		"2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32",
		"2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32",
	}
	out := make([]*net.IPNet, 0, len(raw))
	for _, s := range raw {
		if _, n, err := net.ParseCIDR(s); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

func isTrustedProxyIP(rawHost string) bool {
	ip := net.ParseIP(strings.TrimSpace(rawHost))
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() {
		return true
	}
	for _, n := range trustedProxyCIDRs {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func clientIPFromRequest(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	if isTrustedProxyIP(host) {
		if cf := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); cf != "" {
			return cf
		}
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			if p := strings.TrimSpace(parts[0]); p != "" {
				return p
			}
		}
	}
	return host
}

func mergeNodeChannelMeta(n *NodeRecord, incoming map[string]hubproto.ChannelProfileMeta) {
	if n == nil || len(incoming) == 0 {
		return
	}
	if n.ChannelMeta == nil {
		n.ChannelMeta = make(map[string]hubproto.ChannelProfileMeta, len(incoming))
	}
	for rawCh, m := range incoming {
		ch := hubproto.NormalizeProvider(rawCh)
		m.SpeedMode = strings.ToLower(strings.TrimSpace(m.SpeedMode))
		n.ChannelMeta[ch] = m
		if ch == hubproto.ProviderCloudflare {
			if m.MinMBps > 0 {
				n.MinMBps = m.MinMBps
			}
			if m.SpeedMode != "" {
				n.SpeedMode = m.SpeedMode
			}
			if m.SpeedStreams > 0 {
				n.SpeedStreams = m.SpeedStreams
			}
		}
	}
}

func (h *wsHub) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	remoteIP := clientIPFromRequest(r)
	nonce, err := hubproto.RandomHex(32)
	if err != nil {
		_ = conn.Close()
		return
	}
	conn.SetReadLimit(wsMaxMsgSize)
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	chMsg, _ := hubproto.Encode(hubproto.TypeChallenge, hubproto.ChallengePayload{Nonce: nonce})
	if err := conn.WriteMessage(websocket.TextMessage, chMsg); err != nil {
		_ = conn.Close()
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		_ = conn.Close()
		return
	}
	var env hubproto.Envelope
	if err := json.Unmarshal(raw, &env); err != nil || env.Type != hubproto.TypeAuth {
		sendAuthErrorAndClose(conn, hubproto.ErrBadRequest, "无效的认证消息")
		return
	}
	authReq, err := hubproto.DecodePayload[hubproto.AuthPayload](env)
	if err != nil || strings.TrimSpace(authReq.NodeID) == "" {
		sendAuthErrorAndClose(conn, hubproto.ErrBadRequest, "缺少 node_id")
		return
	}
	authReq.NodeID = strings.TrimSpace(authReq.NodeID)
	if authReq.ConnMode != "cdn" {
		authReq.ConnMode = "port"
	}

	var node *NodeRecord
	switch authReq.Mode {
	case "pair":
		if blocked, _ := h.store.isRateLimited(remoteIP); blocked {
			sendAuthErrorAndClose(conn, hubproto.ErrRateLimited, "口令错误次数过多，请 15 分钟后再试")
			return
		}
		if matched := h.store.verifyPairHMAC(authReq.NodeID, nonce, authReq.AuthHMAC, authReq.DeviceName); matched == "" {
			h.store.recordAuthFail(remoteIP)
			sendAuthErrorAndClose(conn, hubproto.ErrInvalidPasscode, "对接口令无效或已过期")
			return
		}
		h.store.recordAuthSuccess(remoteIP)
		node, err = h.store.registerOrUpdateNode(authReq.NodeID, authReq.DeviceName, authReq.Region, authReq.ConnMode, remoteIP, authReq.Version, authReq.SubscribedProfiles)
		if err == nil {
			node, _ = h.store.updateNode(node.NodeID, func(n *NodeRecord) {
				if authReq.MinMBps > 0 {
					n.MinMBps = authReq.MinMBps
				}
				if authReq.SpeedMode != "" {
					n.SpeedMode = strings.ToLower(authReq.SpeedMode)
				}
				if authReq.SpeedStreams > 0 {
					n.SpeedStreams = authReq.SpeedStreams
				}
				mergeNodeChannelMeta(n, authReq.Channels)
				n.Arch = authReq.Arch
				n.InitSystem = authReq.InitSystem
				n.OTAReady = authReq.OTAReady
				if authReq.HostIPv6Ready != nil {
					v := *authReq.HostIPv6Ready
					n.HostIPv6Ready = &v
				}
				n.Capabilities = dedupStrings(authReq.Capabilities)
				if authReq.LastRegionPolicyVersion > 0 {
					n.RegionPolicyVersion = authReq.LastRegionPolicyVersion
				}
			})
		}
		if err != nil {
			sendAuthErrorAndClose(conn, hubproto.ErrBadRequest, "节点注册失败")
			return
		}
		if !node.Enabled {
			sendAuthErrorAndClose(conn, hubproto.ErrNodeDisabled, "该节点已被管理端禁用")
			return
		}
	case "token":
		existing, ok := h.store.getNode(authReq.NodeID)
		if !ok {
			sendAuthErrorAndClose(conn, hubproto.ErrNodeRemoved, "节点不存在或已被管理端移除，请重新输入口令对接")
			return
		}
		if !existing.Enabled {
			sendAuthErrorAndClose(conn, hubproto.ErrNodeDisabled, "该节点已被管理端禁用")
			return
		}
		if !hubproto.VerifyAuthHMAC(existing.Token, nonce, authReq.NodeID, authReq.AuthHMAC) {
			h.store.recordAuthFail(remoteIP)
			sendAuthErrorAndClose(conn, hubproto.ErrInvalidToken, "节点凭证无效，请重新输入口令对接")
			return
		}
		h.store.recordAuthSuccess(remoteIP)
		node, _ = h.store.updateNode(authReq.NodeID, func(n *NodeRecord) {
			if strings.TrimSpace(authReq.DeviceName) != "" {
				n.DeviceName = strings.TrimSpace(authReq.DeviceName)
			}
			n.Region = authReq.Region.Normalize()
			n.ConnMode = authReq.ConnMode
			n.RemoteIP = remoteIP
			n.Version = authReq.Version
			n.Arch = authReq.Arch
			n.InitSystem = authReq.InitSystem
			n.OTAReady = authReq.OTAReady
			if authReq.HostIPv6Ready != nil {
				v := *authReq.HostIPv6Ready
				n.HostIPv6Ready = &v
			}
			n.Capabilities = dedupStrings(authReq.Capabilities)
			if authReq.LastRegionPolicyVersion > 0 {
				n.RegionPolicyVersion = authReq.LastRegionPolicyVersion
			}
			if n.UpdateStage == "restarting" && n.UpdateTargetVersion != "" && normalizeVer(authReq.Version) == normalizeVer(n.UpdateTargetVersion) {
				n.UpdateStage = "success"
				n.UpdateMessage = "已成功升级至 " + authReq.Version
				n.UpdateUpdatedAt = h.store.now()
			} else if n.UpdateStage == "success" && n.UpdateTargetVersion != "" && normalizeVer(authReq.Version) != normalizeVer(n.UpdateTargetVersion) {
				// Manual upgrade/downgrade superseded the previous OTA success record.
				clearNodeOTAStatus(n)
			} else if n.UpdateStage == "failed" && n.UpdateTargetVersion != "" &&
				(normalizeVer(authReq.Version) == normalizeVer(n.UpdateTargetVersion) || updatecheck.IsNewer(authReq.Version, n.UpdateTargetVersion)) {
				// Node eventually reached or surpassed the failed target version; keep failed alerts when still rolled back below target.
				clearNodeOTAStatus(n)
			}
			if authReq.MinMBps > 0 {
				n.MinMBps = authReq.MinMBps
			}
			if authReq.SpeedMode != "" {
				n.SpeedMode = strings.ToLower(authReq.SpeedMode)
			}
			if authReq.SpeedStreams > 0 {
				n.SpeedStreams = authReq.SpeedStreams
			}
			mergeNodeChannelMeta(n, authReq.Channels)
			n.SubscribedProfiles = dedupStrings(authReq.SubscribedProfiles)
			n.LastSeenAt = h.store.now()
		})
	default:
		sendAuthErrorAndClose(conn, hubproto.ErrBadRequest, "不支持的认证模式")
		return
	}

	client := &wsClient{
		hub:    h,
		nodeID: node.NodeID,
		conn:   conn,
		send:   make(chan []byte, 64),
		done:   make(chan struct{}),
	}
	h.register(client)
	h.srv.ota.OnNodeConnected(node.NodeID, node.Version)
	if h.srv.adminWS != nil {
		h.srv.adminWS.OnNodeConnectionChanged(node.NodeID, true)
	}
	h.srv.notifyAdminState()
	defer func() {
		h.unregister(client)
		client.close()
		if !h.isOnline(node.NodeID) {
			if h.srv.adminWS != nil {
				h.srv.adminWS.OnNodeConnectionChanged(node.NodeID, false)
			}
		}
		h.srv.notifyAdminState()
	}()

	_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
	conn.SetPongHandler(func(string) error {
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		h.store.touchNodeLastSeen(node.NodeID, remoteIP, authReq.ConnMode, authReq.Version)
		return nil
	})

	go client.writePump()

	okPayload := hubproto.AuthOKPayload{
		NodeToken: node.Token,
		NodeInfo: hubproto.NodeInfo{
			NodeID:            node.NodeID,
			DeviceName:        node.DeviceName,
			Region:            node.Region,
			Enabled:           node.Enabled,
			AllowUpload:       node.AllowUpload,
			AllowDownload:     node.AllowDownload,
			AllowIPSources:    node.AllowIPSources,
			AllowRegionConfig: node.RegionConfigAllowed(),
		},
		ConflictPolicy: h.store.getAuth().ConflictPolicy,
		ServerTime:     time.Now().UTC(),
	}
	if node.AllowIPSources {
		okPayload.Profiles = h.sharedProfilesCatalog()
	} else {
		okPayload.Profiles = []hubproto.ProfileSummary{}
	}
	// Only push region lists if node has region set AND allow_download is enabled.
	if node.AllowDownload && node.Region.IsSet() {
		lists := h.store.exportRegionLists(node.Region.Key())
		okPayload.RegionLists = &lists
	}
	// Push region unified node policy on connect if enabled & supported by node.
	if node.RegionConfigAllowed() && node.Region.IsSet() && node.HasCapability(hubproto.CapRegionConfig) {
		if rc := h.store.exportRegionConfig(node.Region.Key()); rc != nil && rc.Policy != nil && rc.Policy.Enabled {
			okPayload.RegionConfig = rc
		}
	}
	client.sendJSON(hubproto.TypeAuthOK, okPayload)

	// Push secondary CDN channel lists & enabled policies ONLY to capable nodes.
	if node.Region.IsSet() {
		for _, ch := range hubproto.SecondaryProviders {
			if !nodeSupportsChannel(node, ch) {
				continue
			}
			rk := hubproto.RegionProviderKey(node.Region.Key(), ch)
			if node.AllowDownload {
				if h.store.hasRegionKey(rk) {
					lists := h.store.exportRegionLists(rk)
					client.sendJSON(hubproto.TypeRegionListsSync, lists)
				}
			}
			if node.RegionConfigAllowed() && node.HasCapability(hubproto.CapRegionConfig) {
				if rc := h.store.exportRegionConfig(rk); rc != nil && rc.Policy != nil && rc.Policy.Enabled {
					client.sendJSON(hubproto.TypeRegionConfigSync, rc)
				}
			}
		}
	}

	// Push subscribed IP source files immediately on connect if allowed.
	if node.AllowIPSources && len(node.SubscribedProfiles) > 0 {
		if items := h.loadProfileIPData(node.SubscribedProfiles); len(items) > 0 {
			client.sendJSON(hubproto.TypeIPSourcesData, hubproto.IPSourcesDataPayload{Sources: items})
		}
	}

	// Reader loop.
	for {
		_, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(wsPongWait))
		h.store.touchNodeLastSeen(node.NodeID, remoteIP, authReq.ConnMode, authReq.Version)

		var in hubproto.Envelope
		if err := json.Unmarshal(data, &in); err != nil {
			continue
		}
		curNode, ok := h.store.getNode(node.NodeID)
		if !ok || !curNode.Enabled {
			return
		}
		switch in.Type {
		case hubproto.TypeProfileUpdate:
			upd, err := hubproto.DecodePayload[hubproto.ProfileUpdatePayload](in)
			if err != nil {
				continue
			}
			oldRegionKey := curNode.Region.Key()
			newReg := upd.Region.Normalize()
			updated, err := h.store.updateNode(curNode.NodeID, func(n *NodeRecord) {
				if strings.TrimSpace(upd.DeviceName) != "" {
					n.DeviceName = strings.TrimSpace(upd.DeviceName)
				}
				n.Region = newReg
				if upd.MinMBps > 0 {
					n.MinMBps = upd.MinMBps
				}
				if upd.SpeedMode != "" {
					n.SpeedMode = strings.ToLower(upd.SpeedMode)
				}
				if upd.SpeedStreams > 0 {
					n.SpeedStreams = upd.SpeedStreams
				}
				mergeNodeChannelMeta(n, upd.Channels)
				if upd.HostIPv6Ready != nil {
					v := *upd.HostIPv6Ready
					n.HostIPv6Ready = &v
				}
				n.SubscribedProfiles = dedupStrings(upd.SubscribedProfiles)
				n.LastSeenAt = h.store.now()
			})
			if err != nil || updated == nil {
				continue
			}
			if updated.Region.IsSet() && updated.Region.Key() != oldRegionKey {
				for _, ch := range hubproto.AllProviders {
					if !nodeSupportsChannel(updated, ch) {
						continue
					}
					rk := hubproto.RegionProviderKey(updated.Region.Key(), ch)
					if updated.AllowDownload && (ch == hubproto.ProviderCloudflare || h.store.hasRegionKey(rk)) {
						client.sendJSON(hubproto.TypeRegionListsSync, h.store.exportRegionLists(rk))
					}
					if updated.RegionConfigAllowed() && updated.HasCapability(hubproto.CapRegionConfig) {
						if rc := h.store.exportRegionConfig(rk); rc != nil && rc.Policy != nil && rc.Policy.Enabled {
							client.sendJSON(hubproto.TypeRegionConfigSync, rc)
						}
					}
				}
			}
			if updated.AllowIPSources && len(updated.SubscribedProfiles) > 0 {
				if items := h.loadProfileIPData(updated.SubscribedProfiles); len(items) > 0 {
					client.sendJSON(hubproto.TypeIPSourcesData, hubproto.IPSourcesDataPayload{Sources: items})
				}
			}
			h.srv.notifyAdminState()

		case hubproto.TypeListsReport:
			if !curNode.AllowUpload || !curNode.Region.IsSet() {
				continue
			}
			rep, err := hubproto.DecodePayload[hubproto.ListsReportPayload](in)
			if err != nil {
				continue
			}
			regKey, changed, pushBack, err := h.store.applyNodeListsReport(curNode.NodeID, curNode.Region, rep)
			if err == nil && regKey != "" {
				if changed {
					h.BroadcastRegionLists(regKey)
				} else if pushBack && curNode.AllowDownload {
					client.sendJSON(hubproto.TypeRegionListsSync, h.store.exportRegionLists(regKey))
				}
				h.srv.notifyAdminState()
			}

		case hubproto.TypeIPSourcesRequest:
			if !curNode.AllowIPSources {
				client.sendJSON(hubproto.TypeIPSourcesData, hubproto.IPSourcesDataPayload{Sources: []hubproto.ProfileIPData{}})
				continue
			}
			req, err := hubproto.DecodePayload[hubproto.IPSourcesRequestPayload](in)
			if err != nil {
				continue
			}
			_, _ = h.store.updateNode(curNode.NodeID, func(n *NodeRecord) {
				n.SubscribedProfiles = dedupStrings(req.Profiles)
			})
			items := h.loadProfileIPData(req.Profiles)
			client.sendJSON(hubproto.TypeIPSourcesData, hubproto.IPSourcesDataPayload{Sources: items})

		case hubproto.TypeNodeUpdateStatus:
			st, err := hubproto.DecodePayload[hubproto.NodeUpdateStatusPayload](in)
			if err != nil {
				continue
			}
			h.srv.ota.HandleNodeStatus(curNode.NodeID, st)

		case hubproto.TypeRegionConfigAck:
			ack, err := hubproto.DecodePayload[hubproto.RegionConfigAckPayload](in)
			if err != nil {
				continue
			}
			ackCh := hubproto.NormalizeProvider(ack.Channel)
			_, _ = h.store.updateNode(curNode.NodeID, func(n *NodeRecord) {
				if n.RegionPolicyVersions == nil {
					n.RegionPolicyVersions = make(map[string]int64)
				}
				if n.RegionPolicyErrors == nil {
					n.RegionPolicyErrors = make(map[string]string)
				}
				if ack.Applied {
					n.RegionPolicyVersions[ackCh] = ack.Version
					delete(n.RegionPolicyErrors, ackCh)
					if ackCh == hubproto.ProviderCloudflare {
						n.RegionPolicyVersion = ack.Version
						n.RegionPolicyError = ""
					}
				} else {
					n.RegionPolicyErrors[ackCh] = ack.Error
					if ackCh == hubproto.ProviderCloudflare {
						n.RegionPolicyError = ack.Error
					}
				}
			})
			if !ack.Applied {
				h.srv.emitAdminAlert("warn", "节点 "+curNode.DeviceName+" ["+hubproto.ProviderDisplayName(ackCh)+"] 应用地区统一配置失败："+ack.Error)
			}
			h.srv.notifyAdminState()

		case hubproto.TypeNodeRPCResponse:
			resp, err := hubproto.DecodePayload[hubproto.NodeRPCResponsePayload](in)
			if err != nil {
				continue
			}
			h.deliverRPCResponse(resp)

		case hubproto.TypeNodeRuntimePush:
			p, err := hubproto.DecodePayload[hubproto.NodeRuntimePushPayload](in)
			if err != nil {
				continue
			}
			if h.srv.adminWS != nil {
				h.srv.adminWS.PushNodeRuntime(curNode.NodeID, hubproto.NormalizeProvider(p.Channel), p.Data, p.Channels)
			}

		case hubproto.TypeNodeLogPush:
			p, err := hubproto.DecodePayload[hubproto.NodeLogPushPayload](in)
			if err != nil {
				continue
			}
			if h.srv.adminWS != nil {
				h.srv.adminWS.PushNodeLogs(curNode.NodeID, p)
			}
		}
	}
}

func sendAuthErrorAndClose(conn *websocket.Conn, code, msg string) {
	data, _ := hubproto.Encode(hubproto.TypeAuthError, hubproto.AuthErrorPayload{Code: code, Message: msg})
	_ = conn.SetWriteDeadline(time.Now().Add(wsWriteWait))
	_ = conn.WriteMessage(websocket.TextMessage, data)
	_ = conn.Close()
}
