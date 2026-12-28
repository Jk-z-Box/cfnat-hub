package server

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

func TestMultiCDNMinMBpsIsolationAndLegacyFallback(t *testing.T) {
	st := newHubStore(t.TempDir())
	reg := region.Region{Province: "广东省", City: "揭阳市", District: "榕城区", ISP: "联通"}

	// Node A: modern v1.13.3 node with CF 16 MB/s, AWS 3 MB/s, Gcore disabled post-pool (default 2 MB/s).
	nodeA := &NodeRecord{
		NodeID:       "nA",
		DeviceName:   "A",
		Region:       reg,
		Enabled:      true,
		AllowUpload:  true,
		Capabilities: []string{hubproto.CapMultiCDN},
		MinMBps:      16,
		SpeedMode:    "http",
		SpeedStreams: 4,
		ChannelMeta: map[string]hubproto.ChannelProfileMeta{
			hubproto.ProviderCloudflare: {Enabled: true, SpeedTestEnabled: true, PostPoolEnabled: true, MinMBps: 16, SpeedMode: "http", SpeedStreams: 4},
			hubproto.ProviderCloudFront: {Enabled: true, PostPoolEnabled: true, MinMBps: 3, SpeedMode: "http", SpeedStreams: 1},
			hubproto.ProviderGcore:      {Enabled: true, PostPoolEnabled: false, MinMBps: 2, SpeedMode: "http", SpeedStreams: 1},
		},
	}
	// Node B: legacy node without ChannelMeta (CF 25 MB/s). MUST NOT pollute AWS or Gcore!
	nodeB := &NodeRecord{
		NodeID:       "nB",
		DeviceName:   "B",
		Region:       reg,
		Enabled:      true,
		AllowUpload:  true,
		MinMBps:      25,
		SpeedMode:    "http",
		SpeedStreams: 4,
	}
	// Node C: modern node with Gcore active at 5 MB/s. Must NOT mismatch against Node A's disabled Gcore (2 MB/s).
	nodeC := &NodeRecord{
		NodeID:       "nC",
		DeviceName:   "C",
		Region:       reg,
		Enabled:      true,
		AllowUpload:  true,
		Capabilities: []string{hubproto.CapMultiCDN},
		ChannelMeta: map[string]hubproto.ChannelProfileMeta{
			hubproto.ProviderCloudflare: {Enabled: true, SpeedTestEnabled: true, PostPoolEnabled: true, MinMBps: 16, SpeedMode: "http", SpeedStreams: 4},
			hubproto.ProviderCloudFront: {Enabled: true, PostPoolEnabled: true, MinMBps: 3, SpeedMode: "http", SpeedStreams: 1},
			hubproto.ProviderGcore:      {Enabled: true, PostPoolEnabled: true, MinMBps: 5, SpeedMode: "http", SpeedStreams: 1},
		},
	}
	st.mu.Lock()
	st.nodes[nodeA.NodeID] = nodeA
	st.nodes[nodeB.NodeID] = nodeB
	st.nodes[nodeC.NodeID] = nodeC

	if got := st.maxRegionMinMBpsLocked(reg.Key()); got != 25 {
		t.Fatalf("expected CF max min_mbps 25, got %v", got)
	}
	awsKey := hubproto.RegionProviderKey(reg.Key(), hubproto.ProviderCloudFront)
	if got := st.maxRegionMinMBpsLocked(awsKey); got != 3 {
		t.Fatalf("expected CloudFront max min_mbps 3 (never borrowing CF 16/25!), got %v", got)
	}
	gcKey := hubproto.RegionProviderKey(reg.Key(), hubproto.ProviderGcore)
	if got := st.maxRegionMinMBpsLocked(gcKey); got != 5 {
		t.Fatalf("expected Gcore max min_mbps 5, got %v", got)
	}
	st.mu.Unlock()

	mismatches := regionMinMBpsMismatches([]*NodeRecord{nodeA, nodeB, nodeC})
	joined := strings.Join(mismatches, " ; ")
	if !strings.Contains(joined, "[Cloudflare]") || !strings.Contains(joined, "16 MB/s") || !strings.Contains(joined, "25 MB/s") {
		t.Fatalf("expected Cloudflare mismatch warning, got: %v", mismatches)
	}
	if strings.Contains(joined, "[AWS CloudFront]") {
		t.Fatalf("unexpected CloudFront mismatch: %v", mismatches)
	}
	if strings.Contains(joined, "[Gcore CDN]") {
		t.Fatalf("unexpected Gcore mismatch (Node A post_pool_enabled=false must be ignored): %v", mismatches)
	}
}

func TestListRegionViewsSynthesizesPeerVirtualChannels(t *testing.T) {
	st := newHubStore(t.TempDir())
	regMulti := region.Region{Province: "广东省", City: "揭阳市", District: "榕城区", ISP: "联通"}
	regLegacy := region.Region{Province: "北京市", City: "北京市", ISP: "电信"}

	st.mu.Lock()
	st.nodes["m1"] = &NodeRecord{NodeID: "m1", Region: regMulti, Enabled: true, Capabilities: []string{hubproto.CapMultiCDN}}
	st.nodes["l1"] = &NodeRecord{NodeID: "l1", Region: regLegacy, Enabled: true}
	st.mu.Unlock()

	views := st.listRegionViews("")
	// Expect: regLegacy -> CF only (1); regMulti -> CF, CloudFront, Gcore (3) => total 4 virtual views.
	if len(views) != 4 {
		t.Fatalf("expected 4 views (1 legacy + 3 multi-CDN), got %d: %+v", len(views), views)
	}
	if st.hasRegionKey(hubproto.RegionProviderKey(regMulti.Key(), hubproto.ProviderGcore)) {
		t.Fatalf("synthesizing virtual view MUST NOT persist to h.regions")
	}
	var order []string
	for _, v := range views {
		if v.BaseRegionKey == regMulti.Key() {
			order = append(order, v.Channel)
			if !v.Virtual {
				t.Fatalf("expected virtual flag on %s", v.Key)
			}
		}
	}
	want := "cloudflare,cloudfront,gcore"
	if strings.Join(order, ",") != want {
		t.Fatalf("expected order %s, got %s", want, strings.Join(order, ","))
	}

	// Search by IP must omit empty virtual groups.
	if found := st.listRegionViews("1.2.3.4"); len(found) != 0 {
		t.Fatalf("expected 0 groups when searching unmatched IP, got %d", len(found))
	}
}

func TestHandleHubListsClearVirtualGroupNoOp(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), Port: 0, DisableSched: true})
	if err != nil {
		t.Fatalf("new server: %v", err)
	}
	defer srv.Close()
	sid := srv.sessions.create("admin")

	virtualKey := "广东省/揭阳市/榕城区|联通::gcore"
	form := url.Values{"region_key": {virtualKey}, "list_type": {"blacklist"}}
	req := httptest.NewRequest(http.MethodPost, "/hub/lists/clear", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: sessionCookieName, Value: sid})
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect on virtual group clear, got %d", rr.Code)
	}
	if srv.hub.store.hasRegionKey(virtualKey) {
		t.Fatalf("virtual clear must not create persisted group")
	}
}
