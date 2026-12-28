package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/gorilla/websocket"
)

func TestManualAddIPsMultiCDNKeyIsolation(t *testing.T) {
	st := newHubStore(t.TempDir())
	cfKey := "广东省/广州市|电信"
	cloudfrontKey := hubproto.RegionProviderKey(cfKey, hubproto.ProviderCloudFront)
	gcoreKey := hubproto.RegionProviderKey(cfKey, hubproto.ProviderGcore)

	if _, err := st.manualAddIPs(cloudfrontKey, listTypeBlacklist, []string{"13.32.1.1"}); err != nil {
		t.Fatalf("manualAddIPs cloudfront: %v", err)
	}
	if _, err := st.manualAddIPs(gcoreKey, listTypeExempt, []string{"92.223.124.1"}); err != nil {
		t.Fatalf("manualAddIPs gcore: %v", err)
	}

	if st.hasRegionKey(cfKey) {
		t.Fatalf("expected cloudflare region %q to remain untouched, but it was created", cfKey)
	}
	cfLists := st.exportRegionLists(cloudfrontKey)
	if len(cfLists.Blacklist) != 1 || cfLists.Blacklist[0] != "13.32.1.1" {
		t.Fatalf("unexpected cloudfront blacklist: %+v", cfLists.Blacklist)
	}
	gcLists := st.exportRegionLists(gcoreKey)
	if len(gcLists.Exempt) != 1 || gcLists.Exempt[0] != "92.223.124.1" {
		t.Fatalf("unexpected gcore exempt: %+v", gcLists.Exempt)
	}
}

func TestParseColoSetGcoreNumericPoPs(t *testing.T) {
	got := parseColoSet(hubproto.ProviderGcore, "sg1, hk2, AMS1")
	for _, want := range []string{"SG1", "HK2", "AMS1"} {
		if !got[want] {
			t.Fatalf("expected Gcore PoP %s in %+v", want, got)
		}
	}
	cfGot := parseColoSet(hubproto.ProviderCloudflare, "sg1, hkg")
	if cfGot["SG1"] || !cfGot["HKG"] {
		t.Fatalf("unexpected Cloudflare PoP set: %+v", cfGot)
	}
}

func TestTouchNodeLastSeenThrottlesDiskWrites(t *testing.T) {
	dir := t.TempDir()
	st := newHubStore(dir)
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	st.nowFn = func() time.Time { return now }

	n := &NodeRecord{
		NodeID:     "n-throttle",
		DeviceName: "test",
		Enabled:    true,
		RemoteIP:   "1.2.3.4",
		ConnMode:   "cdn",
		Version:    "v1.13.1",
	}
	st.mu.Lock()
	st.nodes[n.NodeID] = n
	_ = st.saveNodesLocked()
	st.mu.Unlock()

	p := filepath.Join(dir, "hub_nodes.json")
	info1, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat nodes file: %v", err)
	}
	firstSaveAt := st.lastNodesSaveAt

	// Advance only 5s with identical metadata -> must NOT rewrite disk file.
	now = now.Add(5 * time.Second)
	st.touchNodeLastSeen("n-throttle", "1.2.3.4", "cdn", "v1.13.1")
	if !st.lastNodesSaveAt.Equal(firstSaveAt) {
		t.Fatalf("expected lastNodesSaveAt unchanged within 30s throttle window")
	}
	if !st.nodes["n-throttle"].LastSeenAt.Equal(now) {
		t.Fatalf("expected in-memory LastSeenAt updated")
	}
	_ = info1

	// Advance 31s -> MUST flush to disk.
	now = now.Add(31 * time.Second)
	st.touchNodeLastSeen("n-throttle", "1.2.3.4", "cdn", "v1.13.1")
	if !st.lastNodesSaveAt.Equal(now) {
		t.Fatalf("expected disk flush after >=30s elapsed")
	}

	// Metadata change -> immediate flush even within 1s.
	now = now.Add(1 * time.Second)
	st.touchNodeLastSeen("n-throttle", "1.2.3.4", "cdn", "v1.13.2")
	if !st.lastNodesSaveAt.Equal(now) {
		t.Fatalf("expected immediate disk flush on version change")
	}
}

func TestValidateRegionNodePolicyAlignedBounds(t *testing.T) {
	icmp := "icmp"
	thr5 := 5
	win0 := 0
	p := &hubproto.RegionNodePolicy{
		ProbeMode:                &icmp,
		BlacklistFailThreshold:   &thr5,
		BlacklistFailWindowHours: &win0,
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, p); err != nil {
		t.Fatalf("expected aligned policy bounds to pass: %v", err)
	}
	thr6 := 6
	p.BlacklistFailThreshold = &thr6
	if err := validateRegionNodePolicy(hubproto.ProviderCloudflare, p); err == nil {
		t.Fatalf("expected blacklist_fail_threshold=6 to fail")
	}

	// Verify all 9 v1.13.8 fields validate, normalize, and appear in ManagedFieldNames.
	mode := "PER_SUBNET"
	bits := 24
	cnt := 2
	unlim := true
	tcpTO := 1200
	fullProbe := true
	maxPerSub := 1
	exMaxPool := 20
	standbyIv := "0"
	p9 := &hubproto.RegionNodePolicy{
		Enabled:                      true,
		IPSampleMode:                 &mode,
		SampleSubnetBits:             &bits,
		SubnetSampleCount:            &cnt,
		ScanUnlimitedCandidates:      &unlim,
		ScanTCPTimeoutMS:             &tcpTO,
		ScanFullProbe:                &fullProbe,
		MaxIPsPerSubnet:              &maxPerSub,
		ExemptMaxPoolSize:            &exMaxPool,
		ExemptStandbyRefreshInterval: &standbyIv,
	}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, p9); err != nil {
		t.Fatalf("expected 9 new policy fields valid, got: %v", err)
	}
	if *p9.IPSampleMode != "per_subnet" || *p9.ExemptStandbyRefreshInterval != "0s" {
		t.Fatalf("expected normalized mode=per_subnet iv=0s, got mode=%q iv=%q", *p9.IPSampleMode, *p9.ExemptStandbyRefreshInterval)
	}
	if got := len(p9.ManagedFieldNames()); got != 9 {
		t.Fatalf("expected 9 managed field names, got %d: %v", got, p9.ManagedFieldNames())
	}
	badMode := "bogus"
	pBad := &hubproto.RegionNodePolicy{IPSampleMode: &badMode}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, pBad); err == nil {
		t.Fatal("expected invalid ip_sample_mode rejected")
	}
	badCap := 1001
	pBad = &hubproto.RegionNodePolicy{ExemptMaxPoolSize: &badCap}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, pBad); err == nil {
		t.Fatal("expected exempt_max_pool_size=1001 rejected")
	}
	badIv := "30s"
	pBad = &hubproto.RegionNodePolicy{ExemptStandbyRefreshInterval: &badIv}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFront, pBad); err == nil {
		t.Fatal("expected exempt_standby_refresh_interval=30s rejected")
	}

	// Verify IPv6 channel policy validates SampleSubnetBits in 32..64.
	bits48 := 48
	pV6 := &hubproto.RegionNodePolicy{SampleSubnetBits: &bits48}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFrontV6, pV6); err != nil {
		t.Fatalf("expected cloudfront_v6 sample_subnet_bits=48 valid, got: %v", err)
	}
	bits24 := 24
	pV6Bad := &hubproto.RegionNodePolicy{SampleSubnetBits: &bits24}
	if err := validateRegionNodePolicy(hubproto.ProviderCloudFrontV6, pV6Bad); err == nil {
		t.Fatal("expected cloudfront_v6 sample_subnet_bits=24 rejected")
	}

	// Verify old-node isolation gate for cloudfront_v6.
	oldMulti := &NodeRecord{Capabilities: []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig, hubproto.CapMultiCDN}}
	if nodeSupportsChannel(oldMulti, hubproto.ProviderCloudFrontV6) {
		t.Fatal("CapMultiCDN-only node must NOT receive cloudfront_v6")
	}
	if !nodeSupportsChannel(oldMulti, hubproto.ProviderCloudFront) || !nodeSupportsChannel(oldMulti, hubproto.ProviderGcore) {
		t.Fatal("CapMultiCDN node must continue supporting cloudfront and gcore")
	}
	newV6 := &NodeRecord{Capabilities: []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig, hubproto.CapMultiCDN, hubproto.CapCloudFrontV6}}
	if !nodeSupportsChannel(newV6, hubproto.ProviderCloudFrontV6) {
		t.Fatal("CapCloudFrontV6 node must support cloudfront_v6")
	}
}

func TestRequirePostBlocksGETMutations(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), Port: 0, DisableSched: true})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	sid := srv.sessions.create("admin")

	for _, path := range []string{"/hub/lists/clear_all?scope=all", "/panel_settings?panel_username=x", "/hub/node/delete?node_id=x", "/save"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		if rr.Code != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s: expected 405, got %d", path, rr.Code)
		}
	}

	// GET on /switch_tab must remain allowed.
	req := httptest.NewRequest(http.MethodGet, "/switch_tab?tab=nodes", nil)
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("GET /switch_tab: expected 303, got %d", rr.Code)
	}
}

func TestExecNodeRemoteSetConfigStripsWarmupSecsWhenManaged(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), Port: 0, DisableSched: true})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()

	reg := region.Region{Province: "广东省", City: "广州市", ISP: "电信"}
	warm := 1500
	if _, err := srv.hub.store.setRegionPolicy(reg.Key(), hubproto.RegionNodePolicy{
		Enabled:       true,
		SpeedWarmupMS: &warm,
	}, false); err != nil {
		t.Fatalf("setRegionPolicy: %v", err)
	}

	node := &NodeRecord{
		NodeID:       "n-lock",
		DeviceName:   "lock-test",
		Region:       reg,
		Enabled:      true,
		Capabilities: []string{hubproto.CapRemoteConfig, hubproto.CapRegionConfig, hubproto.CapMultiCDN},
	}
	srv.hub.store.mu.Lock()
	srv.hub.store.nodes[node.NodeID] = node
	srv.hub.store.mu.Unlock()

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	fakeClient := &wsClient{
		nodeID: node.NodeID,
		send:   make(chan []byte, 4),
		done:   make(chan struct{}),
	}
	srv.hub.register(fakeClient)

	errCh := make(chan error, 1)
	go func() {
		_, _, callErr := srv.execNodeRemoteSetConfigChannel(context.Background(), node.NodeID, hubproto.ProviderCloudflare, map[string]any{
			"speed_warmup_ms":   500,
			"speed_warmup_secs": 0.5,
			"pool_size":         12,
		})
		errCh <- callErr
	}()

	var rawMsg []byte
	select {
	case rawMsg = <-fakeClient.send:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for rpc request")
	}
	var env hubproto.Envelope
	if err := json.Unmarshal(rawMsg, &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	req, err := hubproto.DecodePayload[hubproto.NodeRPCRequestPayload](env)
	if err != nil {
		t.Fatalf("decode rpc payload: %v", err)
	}
	params := string(req.Params)
	if strings.Contains(params, "speed_warmup_ms") || strings.Contains(params, "speed_warmup_secs") {
		t.Fatalf("expected managed warmup fields stripped, got %s", params)
	}
	if !strings.Contains(params, `"pool_size":12`) {
		t.Fatalf("expected unmanaged pool_size kept, got %s", params)
	}
	srv.hub.deliverRPCResponse(hubproto.NodeRPCResponsePayload{RequestID: req.RequestID, OK: true, Data: json.RawMessage(`{}`)})
	if err := <-errCh; err != nil {
		t.Fatalf("execNodeRemoteSetConfigChannel failed: %v", err)
	}
}

func TestCallNodeRPCChannelWakesOnDisconnect(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), Port: 0, DisableSched: true})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()

	node := &NodeRecord{
		NodeID:       "n-disc",
		DeviceName:   "disc-test",
		Enabled:      true,
		Capabilities: []string{hubproto.CapRemoteConfig},
	}
	srv.hub.store.mu.Lock()
	srv.hub.store.nodes[node.NodeID] = node
	srv.hub.store.mu.Unlock()

	fc := &wsClient{
		nodeID: node.NodeID,
		send:   make(chan []byte, 4),
		done:   make(chan struct{}),
	}
	srv.hub.register(fc)

	started := time.Now()
	go func() {
		time.Sleep(60 * time.Millisecond)
		close(fc.done)
	}()
	_, err = srv.hub.CallNodeRPCChannel(context.Background(), node.NodeID, hubproto.ProviderCloudflare, "get_config", nil)
	if err == nil || !strings.Contains(err.Error(), "断开") {
		t.Fatalf("expected disconnect error, got %v", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("expected fast fail on disconnect, took %s", elapsed)
	}
}

func TestAdminWSPingPong(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), Port: 0, DisableSched: true})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	sid := srv.sessions.create("admin")

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws/admin"
	hdr := http.Header{}
	hdr.Add("Cookie", sessionCookieName+"="+sid)
	conn, _, err := websocket.DefaultDialer.Dial(wsURL, hdr)
	if err != nil {
		t.Fatalf("dial /ws/admin: %v", err)
	}
	defer conn.Close()

	// Drain initial snapshot.
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil {
		t.Fatalf("read snapshot: %v", err)
	}
	if err := conn.WriteMessage(websocket.TextMessage, []byte(`{"type":"ping"}`)); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("read pong: %v", err)
	}
	if !strings.Contains(string(msg), `"type":"pong"`) {
		t.Fatalf("expected pong message, got %s", string(msg))
	}
}
