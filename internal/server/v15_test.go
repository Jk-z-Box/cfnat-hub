package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/gorilla/websocket"
)

func TestAdminWSAuthOriginAndLiveEvents(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.5.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/admin"

	// 1. Unauthenticated must be rejected.
	if _, resp, err := websocket.DefaultDialer.Dial(wsURL, nil); err == nil {
		t.Fatal("expected unauthenticated /ws/admin dial to fail")
	} else if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}

	sid := srv.sessions.create("admin")
	hdr := http.Header{}
	hdr.Set("Cookie", sessionCookieName+"="+sid)

	// 2. Cross-origin must be rejected (CSWSH protection).
	badHdr := hdr.Clone()
	badHdr.Set("Origin", "https://evil.example.com")
	if _, resp, err := websocket.DefaultDialer.Dial(wsURL, badHdr); err == nil {
		t.Fatal("expected cross-origin /ws/admin dial to fail")
	} else if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for bad origin, got %d", resp.StatusCode)
	}

	// 3. Valid auth + same origin receives initial snapshot and live alert.
	hdr.Set("Origin", ts.URL)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("expected valid /ws/admin dial to succeed, got %v", err)
	}
	defer conn.Close()

	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, raw, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("failed reading initial snapshot: %v", err)
	}
	var env struct {
		Type string          `json:"type"`
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &env); err != nil || env.Type != "snapshot" {
		t.Fatalf("expected initial snapshot, got %s", string(raw))
	}

	srv.emitAdminAlert("warn", "test alert message")
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	_, rawAlert, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("failed reading live alert: %v", err)
	}
	if !strings.Contains(string(rawAlert), "test alert message") {
		t.Fatalf("expected alert payload, got %s", string(rawAlert))
	}
}

func TestClearAllListsSingleAndGlobal(t *testing.T) {
	hs := newHubStore(t.TempDir())
	cur := time.Now()
	hs.nowFn = func() time.Time { return cur }

	regA := region.Region{Province: "广东省", City: "广州市", District: "天河区", ISP: "电信"}
	regB := region.Region{Province: "浙江省", City: "杭州市", District: "西湖区", ISP: "联通"}
	keyA, keyB := regA.Key(), regB.Key()

	_, _ = hs.manualAddIPs(keyA, listTypeBlacklist, []string{"1.1.1.1", "1.1.1.2"})
	_, _ = hs.manualAddIPs(keyA, listTypeForceTest, []string{"1.1.1.3"})
	_, _ = hs.manualAddIPs(keyA, listTypeExempt, []string{"1.1.1.4"})
	if _, err := hs.manualToggleLock(keyA, "1.1.1.1"); err != nil {
		t.Fatal(err)
	}
	_, _ = hs.manualAddIPs(keyB, listTypeBlacklist, []string{"2.2.2.1"})
	_, _ = hs.manualAddIPs(keyB, listTypeExempt, []string{"2.2.2.2"})

	// Single-region clear preserving locked entries.
	cur = cur.Add(2 * time.Second)
	cleared, err := hs.manualClearGroup(keyA, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if cleared != 3 {
		t.Fatalf("expected 3 unlocked entries cleared in A, got %d", cleared)
	}
	expA := hs.exportRegionLists(keyA)
	if len(expA.Blacklist) != 1 || expA.Blacklist[0] != "1.1.1.1" {
		t.Fatalf("expected locked 1.1.1.1 preserved, got %+v", expA)
	}
	if expA.BlacklistResetAt == 0 || expA.ForceTestResetAt == 0 || expA.ExemptResetAt == 0 {
		t.Fatalf("expected all 3 reset watermarks set, got %+v", expA)
	}

	// Global clear INCLUDING locked entries must keep group skeletons & watermarks intact.
	cur = cur.Add(2 * time.Second)
	regs, total, err := hs.manualClearAllRegions(true)
	if err != nil {
		t.Fatal(err)
	}
	if len(regs) != 2 || total != 3 {
		t.Fatalf("expected 2 regions & 3 entries cleared globally, got regs=%v total=%d", regs, total)
	}
	for _, k := range []string{keyA, keyB} {
		exp := hs.exportRegionLists(k)
		if len(exp.Blacklist) != 0 || len(exp.ForceTest) != 0 || len(exp.Exempt) != 0 {
			t.Fatalf("expected %s completely empty, got %+v", k, exp)
		}
		if exp.Version == 0 || exp.BlacklistResetAt == 0 || exp.ForceTestResetAt == 0 || exp.ExemptResetAt == 0 {
			t.Fatalf("expected skeleton + watermarks preserved for %s, got %+v", k, exp)
		}
	}
}

func TestOTAAutoRetryAndRollbackStop(t *testing.T) {
	oldBackoffs := otaRetryBackoffs
	otaRetryBackoffs = []time.Duration{25 * time.Millisecond, 25 * time.Millisecond}
	defer func() { otaRetryBackoffs = oldBackoffs }()

	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.5.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed a node record with OTA ready.
	_, _ = srv.hub.store.registerOrUpdateNode("n1", "Box1", region.Region{}, "port", "127.0.0.1", "v1.4.2", nil)
	_, _ = srv.hub.store.updateNode("n1", func(n *NodeRecord) {
		n.Arch = "amd64"
		n.OTAReady = true
	})

	// 1. Rollback failure must NOT retry.
	srv.ota.registerRetryEntry("n1", "t-rb", PushUpdateRequest{MaxRetries: 3}, hubproto.NodeUpdatePayload{TaskID: "t-rb", Version: "v1.5.0"}, 0)
	srv.ota.HandleNodeStatus("n1", hubproto.NodeUpdateStatusPayload{
		TaskID:        "t-rb",
		TargetVersion: "v1.5.0",
		Stage:         "failed",
		Message:       "新版本启动失败，已自动回滚至 v1.4.2",
	})
	rec, _ := srv.hub.store.getNode("n1")
	if rec.UpdateRetryState != "stopped_rollback" {
		t.Fatalf("expected stopped_rollback, got %q", rec.UpdateRetryState)
	}

	// 2. Retryable failure schedules retry and increments attempt; CancelRetry stops it cleanly.
	srv.ota.registerRetryEntry("n1", "t-net", PushUpdateRequest{MaxRetries: 2}, hubproto.NodeUpdatePayload{TaskID: "t-net", Version: "v1.5.0"}, 0)
	srv.ota.HandleNodeStatus("n1", hubproto.NodeUpdateStatusPayload{
		TaskID:        "t-net",
		TargetVersion: "v1.5.0",
		Stage:         "failed",
		Message:       "下载超时",
	})
	rec, _ = srv.hub.store.getNode("n1")
	if rec.UpdateRetryState != "waiting_retry" || rec.UpdateRetryAttempt != 1 {
		t.Fatalf("expected waiting_retry attempt 1, got state=%q attempt=%d", rec.UpdateRetryState, rec.UpdateRetryAttempt)
	}
	if !srv.ota.CancelRetry("n1") {
		t.Fatal("expected CancelRetry to return true")
	}
	rec, _ = srv.hub.store.getNode("n1")
	if rec.UpdateRetryState != "cancelled" {
		t.Fatalf("expected cancelled state, got %q", rec.UpdateRetryState)
	}
}

func TestCleanURLNoSuffixesAndRegionPolicy(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.5.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	sid := srv.sessions.create("admin")

	// /switch_tab sets cookie and redirects cleanly to "/".
	req := httptest.NewRequest(http.MethodGet, "/switch_tab?tab=nodes", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/" {
		t.Fatalf("expected 303 -> /, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
	var tabCookie *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == tabCookieName {
			tabCookie = c
		}
	}
	if tabCookie == nil || tabCookie.Value != "nodes" {
		t.Fatalf("expected cfnat_tab=nodes, got %+v", tabCookie)
	}

	// GET "/" with tab cookie renders nodes tab directly with clean URL JS & WS client.
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	req2.AddCookie(tabCookie)
	rr2 := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr2, req2)
	body := rr2.Body.String()
	if !strings.Contains(body, "节点远程更新（OTA）") || !strings.Contains(body, "/ws/admin") || !strings.Contains(body, "history.replaceState") {
		t.Fatalf("expected nodes tab + /ws/admin + replaceState on clean /")
	}

	// Region policy validation + token preservation.
	reg := region.Region{Province: "广东省", City: "揭阳市", District: "榕城区", ISP: "电信"}
	tok := "secret-tok"
	lat := 250
	saved, err := srv.hub.store.setRegionPolicy(reg.Key(), hubproto.RegionNodePolicy{
		Enabled:      true,
		MaxLatencyMS: &lat,
		SpeedToken:   &tok,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if saved.Policy.Version != 1 || !saved.Policy.SpeedTokenSet {
		t.Fatalf("unexpected saved policy: %+v", saved.Policy)
	}
	// Updating with blank token preserves existing secret.
	empty := ""
	saved2, err := srv.hub.store.setRegionPolicy(reg.Key(), hubproto.RegionNodePolicy{
		Enabled:      true,
		MaxLatencyMS: &lat,
		SpeedToken:   &empty,
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if saved2.Policy.Version != 2 || saved2.Policy.SpeedToken == nil || *saved2.Policy.SpeedToken != "secret-tok" {
		t.Fatalf("expected token preserved on blank save, got %+v", saved2.Policy)
	}
	// Bad latency must be rejected.
	badLat := 5
	if _, err := srv.hub.store.setRegionPolicy(reg.Key(), hubproto.RegionNodePolicy{Enabled: true, MaxLatencyMS: &badLat}, false); err == nil {
		t.Fatal("expected invalid max_latency_ms to fail validation")
	}

	// CallNodeRPC on offline node returns clean error.
	if _, err := srv.hub.CallNodeRPC(context.Background(), "offline-node", "get_config", nil); err == nil {
		t.Fatal("expected CallNodeRPC on offline node to fail")
	}
}

func TestNodeNameSpecialCharsDoNotBreakInlineJS(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.5.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	nodeName := `Boyuan's "Home" \Test`
	rec, err := srv.hub.store.registerOrUpdateNode("n-quote", nodeName, region.Region{}, "port", "127.0.0.1", "v1.5.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) {
		n.Enabled = true
		n.OTAReady = true
		n.Capabilities = []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig}
	})
	// Mark node online in ws hub for button rendering.
	srv.hub.mu.Lock()
	srv.hub.clients[rec.NodeID] = &wsClient{nodeID: rec.NodeID}
	srv.hub.mu.Unlock()
	defer func() {
		srv.hub.mu.Lock()
		delete(srv.hub.clients, rec.NodeID)
		srv.hub.mu.Unlock()
	}()

	sid := srv.sessions.create("admin")
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	req.AddCookie(&http.Cookie{Name: tabCookieName, Value: "nodes"})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	body := rr.Body.String()

	if !strings.Contains(body, `data-open-remote-node="`+rec.NodeID+`"`) {
		t.Fatalf("expected data-open-remote-node attribute")
	}
	if !strings.Contains(body, `onclick="openRemoteNodeModal(this.dataset.openRemoteNode, this.dataset.nodeName)"`) {
		t.Fatalf("expected dataset-based openRemoteNodeModal onclick handler")
	}
	if !strings.Contains(body, `data-confirm="`) || !strings.Contains(body, `onsubmit="return confirm(this.dataset.confirm);"`) {
		t.Fatalf("expected dataset-based confirm handlers for node actions")
	}
	if strings.Contains(body, `openRemoteNodeModal('`) {
		t.Fatalf("found unsafe inline-quoted openRemoteNodeModal call in rendered HTML")
	}
}

func TestAdminWSNodeRPCEndToEndAndJSONAuth(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.5.2"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 1. Unauthenticated /hub/node/remote_config returns 401 JSON (not HTML).
	rrUnauth := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrUnauth, httptest.NewRequest(http.MethodGet, "/hub/node/remote_config?node_id=abc", nil))
	if rrUnauth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rrUnauth.Code)
	}
	if ct := rrUnauth.Header().Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Fatalf("expected application/json, got %q", ct)
	}
	var unauthBody map[string]any
	if err := json.Unmarshal(rrUnauth.Body.Bytes(), &unauthBody); err != nil || unauthBody["ok"] != false {
		t.Fatalf("expected ok:false JSON body, got %s", rrUnauth.Body.String())
	}

	// Set fixed passcode so our mock node can pair cleanly.
	if err := srv.hub.store.saveFixedPasscode(true, "pair-pass-123"); err != nil {
		t.Fatal(err)
	}

	reg := region.Region{Province: "广东省", City: "揭阳市", District: "榕城区", ISP: "电信"}
	lat := 200
	pm := "http"
	if _, err := srv.hub.store.setRegionPolicy(reg.Key(), hubproto.RegionNodePolicy{
		Enabled:      true,
		MaxLatencyMS: &lat,
		ProbeMode:    &pm,
	}, false); err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	baseWS := "ws" + strings.TrimPrefix(ts.URL, "http")

	// 2. Connect mock node over /ws/node.
	nodeConn, _, err := websocket.DefaultDialer.Dial(baseWS+hubproto.DefaultWSPath, nil)
	if err != nil {
		t.Fatalf("mock node dial failed: %v", err)
	}
	defer nodeConn.Close()

	_, chRaw, err := nodeConn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var chEnv hubproto.Envelope
	if err := json.Unmarshal(chRaw, &chEnv); err != nil {
		t.Fatal(err)
	}
	ch, err := hubproto.DecodePayload[hubproto.ChallengePayload](chEnv)
	if err != nil {
		t.Fatal(err)
	}
	nodeID := "mock-node-1"
	authMsg, _ := hubproto.Encode(hubproto.TypeAuth, hubproto.AuthPayload{
		Mode:         "pair",
		NodeID:       nodeID,
		DeviceName:   "Jason's Mock",
		Region:       reg,
		ConnMode:     "port",
		Version:      "v1.5.0",
		Capabilities: []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig},
		AuthHMAC:     hubproto.ComputeAuthHMAC("pair-pass-123", ch.Nonce, nodeID),
	})
	if err := nodeConn.WriteMessage(websocket.TextMessage, authMsg); err != nil {
		t.Fatal(err)
	}
	// Read auth_ok.
	if _, okRaw, err := nodeConn.ReadMessage(); err != nil || !strings.Contains(string(okRaw), hubproto.TypeAuthOK) {
		t.Fatalf("expected auth_ok, got %s err=%v", string(okRaw), err)
	}

	// Capture patch sent to set_config.
	gotSetPatch := make(chan map[string]any, 1)
	go func() {
		for {
			_, raw, err := nodeConn.ReadMessage()
			if err != nil {
				return
			}
			var env hubproto.Envelope
			if err := json.Unmarshal(raw, &env); err != nil || env.Type != hubproto.TypeNodeRPCRequest {
				continue
			}
			req, err := hubproto.DecodePayload[hubproto.NodeRPCRequestPayload](env)
			if err != nil {
				continue
			}
			var resp hubproto.NodeRPCResponsePayload
			resp.RequestID = req.RequestID
			resp.OK = true
			switch req.Method {
			case "get_config":
				resp.Data = json.RawMessage(`{"schema_version":2,"listen":"127.0.0.1:1234","pool_size":10,"max_latency_ms":200}`)
			case "set_config":
				var p map[string]any
				_ = json.Unmarshal(req.Params, &p)
				gotSetPatch <- p
				resp.Data = json.RawMessage(`{"message":"配置已保存并生效"}`)
			case "get_config_file":
				resp.Data = json.RawMessage(`{"config_json":"{\"pool_size\":10}","config_path":"/etc/cfnat/config.json"}`)
			case "set_config_file":
				resp.Data = json.RawMessage(`{"message":"配置文件已验证并保存生效","config_json":"{\"pool_size\":20}"}`)
			case "get_runtime":
				resp.Data = json.RawMessage(`{"status":"running","targets":[],"logs":["line1"]}`)
			case "action":
				resp.Data = json.RawMessage(`{"message":"已触发节点重新扫描"}`)
			}
			out, _ := hubproto.Encode(hubproto.TypeNodeRPCResponse, resp)
			_ = nodeConn.WriteMessage(websocket.TextMessage, out)
		}
	}()

	// Wait briefly until server registers the mock node.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !srv.hub.isOnline(nodeID) {
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.hub.isOnline(nodeID) {
		t.Fatal("mock node did not come online")
	}

	// 3. Connect authenticated admin WS client.
	sid := srv.sessions.create("admin")
	hdr := http.Header{}
	hdr.Set("Cookie", sessionCookieName+"="+sid)
	hdr.Set("Origin", ts.URL)
	adminConn, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws/admin", hdr)
	if err != nil {
		t.Fatalf("admin ws dial failed: %v", err)
	}
	defer adminConn.Close()

	// Helper to send rpc_request and await matching rpc_response.
	sendRPC := func(req map[string]any) map[string]any {
		t.Helper()
		b, _ := json.Marshal(req)
		if err := adminConn.WriteMessage(websocket.TextMessage, b); err != nil {
			t.Fatalf("admin write failed: %v", err)
		}
		_ = adminConn.SetReadDeadline(time.Now().Add(3 * time.Second))
		for {
			_, raw, err := adminConn.ReadMessage()
			if err != nil {
				t.Fatalf("admin read failed: %v", err)
			}
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				continue
			}
			if msg["type"] == "rpc_response" && msg["request_id"] == req["request_id"] {
				return msg
			}
		}
	}

	// get_config
	r1 := sendRPC(map[string]any{"type": "rpc_request", "request_id": "r1", "action": "get_config", "node_id": nodeID})
	if r1["ok"] != true {
		t.Fatalf("expected get_config ok, got %+v", r1)
	}
	data1 := r1["data"].(map[string]any)
	rawMF, _ := json.Marshal(data1["managed_fields"])
	if !strings.Contains(string(rawMF), "max_latency_ms") {
		t.Fatalf("expected max_latency_ms in managed_fields, got %s", string(rawMF))
	}

	// set_config strips region-locked max_latency_ms and all 3 probe mode fields while keeping pool_size.
	r2 := sendRPC(map[string]any{
		"type": "rpc_request", "request_id": "r2", "action": "set_config", "node_id": nodeID,
		"patch": map[string]any{
			"pool_size":           16,
			"max_latency_ms":      999,
			"scan_probe_mode":     "icmp",
			"health_probe_mode":   "icmp",
			"recovery_probe_mode": "icmp",
		},
	})
	if r2["ok"] != true {
		t.Fatalf("expected set_config ok, got %+v", r2)
	}
	select {
	case p := <-gotSetPatch:
		for _, lockedKey := range []string{"max_latency_ms", "scan_probe_mode", "health_probe_mode", "recovery_probe_mode"} {
			if _, locked := p[lockedKey]; locked {
				t.Fatalf("expected %s stripped, got %+v", lockedKey, p)
			}
		}
		if p["pool_size"] != float64(16) {
			t.Fatalf("expected pool_size=16, got %+v", p)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("mock node did not receive set_config")
	}

	// get_config_file & set_config_file round-trip over /ws/admin.
	rgf := sendRPC(map[string]any{"type": "rpc_request", "request_id": "rgf", "action": "get_config_file", "node_id": nodeID})
	if rgf["ok"] != true {
		t.Fatalf("expected get_config_file ok, got %+v", rgf)
	}
	rsf := sendRPC(map[string]any{"type": "rpc_request", "request_id": "rsf", "action": "set_config_file", "node_id": nodeID, "config_json": `{"pool_size":20}`})
	if rsf["ok"] != true {
		t.Fatalf("expected set_config_file ok, got %+v", rsf)
	}

	// get_runtime & action
	r3 := sendRPC(map[string]any{"type": "rpc_request", "request_id": "r3", "action": "get_runtime", "node_id": nodeID})
	if r3["ok"] != true {
		t.Fatalf("expected get_runtime ok, got %+v", r3)
	}
	r4 := sendRPC(map[string]any{"type": "rpc_request", "request_id": "r4", "action": "action", "node_id": nodeID, "op": "scan"})
	if r4["ok"] != true {
		t.Fatalf("expected action ok, got %+v", r4)
	}

	// Session expiry must be rejected on subsequent rpc_request.
	srv.sessions.delete(sid)
	r5 := sendRPC(map[string]any{"type": "rpc_request", "request_id": "r5", "action": "get_runtime", "node_id": nodeID})
	if r5["ok"] != false || !strings.Contains(r5["error"].(string), "过期") {
		t.Fatalf("expected expired session error, got %+v", r5)
	}
}

func TestAdminWSLiveNodeStreamingRelay(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.7.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	if err := srv.hub.store.saveFixedPasscode(true, "live-pass-123"); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	baseWS := "ws" + strings.TrimPrefix(ts.URL, "http")

	nodeConn, _, err := websocket.DefaultDialer.Dial(baseWS+hubproto.DefaultWSPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer nodeConn.Close()

	_, chRaw, err := nodeConn.ReadMessage()
	if err != nil {
		t.Fatal(err)
	}
	var chEnv hubproto.Envelope
	_ = json.Unmarshal(chRaw, &chEnv)
	ch, _ := hubproto.DecodePayload[hubproto.ChallengePayload](chEnv)
	nodeID := "live-node-1"
	authMsg, _ := hubproto.Encode(hubproto.TypeAuth, hubproto.AuthPayload{
		Mode:         "pair",
		NodeID:       nodeID,
		DeviceName:   "Live Box",
		ConnMode:     "port",
		Version:      "v1.7.0",
		Capabilities: []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig, hubproto.CapLiveStream},
		AuthHMAC:     hubproto.ComputeAuthHMAC("live-pass-123", ch.Nonce, nodeID),
	})
	if err := nodeConn.WriteMessage(websocket.TextMessage, authMsg); err != nil {
		t.Fatal(err)
	}
	if _, _, err := nodeConn.ReadMessage(); err != nil {
		t.Fatal(err)
	}

	watchCh := make(chan hubproto.NodeWatchControlPayload, 8)
	go func() {
		for {
			_, raw, err := nodeConn.ReadMessage()
			if err != nil {
				return
			}
			var env hubproto.Envelope
			if err := json.Unmarshal(raw, &env); err != nil {
				continue
			}
			if env.Type == hubproto.TypeNodeWatchControl {
				ctrl, err := hubproto.DecodePayload[hubproto.NodeWatchControlPayload](env)
				if err == nil {
					watchCh <- ctrl
				}
			}
		}
	}()

	sid := srv.sessions.create("admin")
	hdr := http.Header{}
	hdr.Set("Cookie", sessionCookieName+"="+sid)
	hdr.Set("Origin", ts.URL)
	adminConn, _, err := websocket.DefaultDialer.Dial(baseWS+"/ws/admin", hdr)
	if err != nil {
		t.Fatal(err)
	}
	defer adminConn.Close()

	// 1. Admin sends watch_node -> node receives TypeNodeWatchControl{Runtime:true, Logs:false}.
	_ = adminConn.WriteJSON(map[string]any{"type": "watch_node", "node_id": nodeID, "runtime": true, "logs": false})
	select {
	case ctrl := <-watchCh:
		if !ctrl.Runtime || ctrl.Logs {
			t.Fatalf("unexpected watch control: %+v", ctrl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for node watch control")
	}

	// 2. Node pushes live runtime -> admin receives node_runtime immediately.
	rtMsg, _ := hubproto.Encode(hubproto.TypeNodeRuntimePush, hubproto.NodeRuntimePushPayload{
		Data: json.RawMessage(`{"status":"running","targets_total":78}`),
	})
	_ = nodeConn.WriteMessage(websocket.TextMessage, rtMsg)
	_ = adminConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	foundRT := false
	for !foundRT {
		_, raw, err := adminConn.ReadMessage()
		if err != nil {
			t.Fatalf("failed reading live node_runtime: %v", err)
		}
		if strings.Contains(string(raw), `"type":"node_runtime"`) && strings.Contains(string(raw), `"targets_total":78`) {
			foundRT = true
		}
	}

	// 3. Switch to logs -> push log lines -> admin receives node_logs immediately.
	_ = adminConn.WriteJSON(map[string]any{"type": "watch_node", "node_id": nodeID, "runtime": false, "logs": true})
	select {
	case ctrl := <-watchCh:
		if ctrl.Runtime || !ctrl.Logs {
			t.Fatalf("expected logs=true runtime=false, got %+v", ctrl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for logs watch control")
	}
	logMsg, _ := hubproto.Encode(hubproto.TypeNodeLogPush, hubproto.NodeLogPushPayload{
		Lines: []string{"2026-12-25T01:00:00Z live log line"},
		Reset: true,
	})
	_ = nodeConn.WriteMessage(websocket.TextMessage, logMsg)
	_ = adminConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	foundLog := false
	for !foundLog {
		_, raw, err := adminConn.ReadMessage()
		if err != nil {
			t.Fatalf("failed reading live node_logs: %v", err)
		}
		if strings.Contains(string(raw), `"type":"node_logs"`) && strings.Contains(string(raw), "live log line") {
			foundLog = true
		}
	}

	// 4. unwatch_node stops node stream immediately.
	_ = adminConn.WriteJSON(map[string]any{"type": "unwatch_node"})
	select {
	case ctrl := <-watchCh:
		if ctrl.Runtime || ctrl.Logs {
			t.Fatalf("expected watch stopped, got %+v", ctrl)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for stop watch control")
	}
}
