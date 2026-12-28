package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	updatecheck "github.com/Jk-z-Box/cfnat-hub/internal/update"
)

func testFakeELF(size int) []byte {
	if size < 2048 {
		size = 2048
	}
	b := bytes.Repeat([]byte{0x90}, size)
	copy(b[:4], []byte{0x7f, 'E', 'L', 'F'})
	return b
}

func testSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestOTAReleaseCacheAndSignedDownload(t *testing.T) {
	nodeBin := testFakeELF(4096)
	nodeSHA := testSHA(nodeBin)
	sums := fmt.Sprintf("%s  cfnat-linux-amd64\n", nodeSHA)

	var binHits atomic.Int32
	var mockGH *httptest.Server
	mockGH = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jk-z-Box/cfnat-hub/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{
				{
					TagName: "v1.2.0",
					Assets: []ghAsset{
						{Name: "cfnat-linux-amd64", BrowserDownloadURL: mockGH.URL + "/dl/cfnat-linux-amd64", Size: int64(len(nodeBin))},
						{Name: "SHA256SUMS", BrowserDownloadURL: mockGH.URL + "/dl/SHA256SUMS", Size: int64(len(sums))},
					},
				},
			})
		case "/dl/cfnat-linux-amd64":
			binHits.Add(1)
			_, _ = w.Write(nodeBin)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(sums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGH.Close()

	srv, err := New(Options{
		DataDir:       t.TempDir(),
		DisableSched:  true,
		Version:       "v1.1.1",
		GitHubAPIBase: mockGH.URL,
		GitHubRawBase: mockGH.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Ensure cache hits GitHub only once across repeated calls.
	for i := 0; i < 2; i++ {
		tag, _, sha, sz, err := srv.ota.EnsureNodeRelease(context.Background(), "v1.2.0", "amd64")
		if err != nil {
			t.Fatalf("EnsureNodeRelease failed: %v", err)
		}
		if tag != "v1.2.0" || sha != nodeSHA || sz != int64(len(nodeBin)) {
			t.Fatalf("unexpected release meta: tag=%s sha=%s sz=%d", tag, sha, sz)
		}
	}
	if binHits.Load() != 1 {
		t.Fatalf("expected binary cached after 1 fetch, got %d hits", binHits.Load())
	}

	// Register an enabled node for HMAC download auth testing.
	rec, err := srv.hub.store.registerOrUpdateNode("n1", "node-1", region.Region{Province: "广东省"}, "port", "127.0.0.1", "v1.1.1", nil)
	if err != nil {
		t.Fatal(err)
	}

	ts := strconv.FormatInt(time.Now().Unix(), 10)
	sig := hubproto.ComputeDownloadSig(rec.Token, rec.NodeID, ts, "v1.2.0", "amd64")

	// Valid request succeeds.
	req := httptest.NewRequest(http.MethodGet, "/api/node/release?source=hub_proxy&version=v1.2.0&arch=amd64", nil)
	req.Header.Set("X-Node-ID", rec.NodeID)
	req.Header.Set("X-Node-Timestamp", ts)
	req.Header.Set("X-Node-Signature", sig)
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	body, _ := io.ReadAll(rr.Body)
	if !bytes.Equal(body, nodeBin) {
		t.Fatal("downloaded body mismatch")
	}

	// Bad signature rejected.
	reqBad := httptest.NewRequest(http.MethodGet, "/api/node/release?source=hub_proxy&version=v1.2.0&arch=amd64", nil)
	reqBad.Header.Set("X-Node-ID", rec.NodeID)
	reqBad.Header.Set("X-Node-Timestamp", ts)
	reqBad.Header.Set("X-Node-Signature", "deadbeef")
	rrBad := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrBad, reqBad)
	if rrBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for bad sig, got %d", rrBad.Code)
	}

	// Expired timestamp rejected.
	oldTS := strconv.FormatInt(time.Now().Add(-10*time.Minute).Unix(), 10)
	oldSig := hubproto.ComputeDownloadSig(rec.Token, rec.NodeID, oldTS, "v1.2.0", "amd64")
	reqExp := httptest.NewRequest(http.MethodGet, "/api/node/release?source=hub_proxy&version=v1.2.0&arch=amd64", nil)
	reqExp.Header.Set("X-Node-ID", rec.NodeID)
	reqExp.Header.Set("X-Node-Timestamp", oldTS)
	reqExp.Header.Set("X-Node-Signature", oldSig)
	rrExp := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrExp, reqExp)
	if rrExp.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired ts, got %d", rrExp.Code)
	}

	// Disabled node rejected.
	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) { n.Enabled = false })
	reqDis := httptest.NewRequest(http.MethodGet, "/api/node/release?source=hub_proxy&version=v1.2.0&arch=amd64", nil)
	reqDis.Header.Set("X-Node-ID", rec.NodeID)
	reqDis.Header.Set("X-Node-Timestamp", ts)
	reqDis.Header.Set("X-Node-Signature", sig)
	rrDis := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rrDis, reqDis)
	if rrDis.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disabled node, got %d", rrDis.Code)
	}
}

func TestCustomPackageUploadValidationAndLifecycle(t *testing.T) {
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.2.0"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Reject non-ELF upload.
	if _, err := srv.ota.SaveCustomPackage("v1.2.1-test", "amd64", "bad.bin", "note", bytes.NewReader(bytes.Repeat([]byte("X"), 2048))); err == nil {
		t.Fatal("expected non-ELF upload to fail")
	}

	// Accept valid ELF upload.
	bin := testFakeELF(3072)
	pkg, err := srv.ota.SaveCustomPackage("v1.2.1-test", "amd64", "cfnat-linux-amd64", "canary", bytes.NewReader(bin))
	if err != nil {
		t.Fatalf("SaveCustomPackage failed: %v", err)
	}
	if pkg.SHA256 != testSHA(bin) || pkg.Size != int64(len(bin)) {
		t.Fatalf("unexpected custom package metadata: %+v", pkg)
	}
	list := srv.ota.ListCustomPackages()
	if len(list) != 1 || list[0].Tag != "v1.2.1-test" {
		t.Fatalf("unexpected custom package list: %+v", list)
	}
	if err := srv.ota.DeleteCustomPackage("v1.2.1-test", "amd64"); err != nil {
		t.Fatalf("DeleteCustomPackage failed: %v", err)
	}
	if len(srv.ota.ListCustomPackages()) != 0 {
		t.Fatal("expected empty custom package list after deletion")
	}
}

func TestManifestDecouplesServerAndNodeVersions(t *testing.T) {
	binV122 := testFakeELF(4096)
	shaV122 := testSHA(binV122)
	sumsV122 := fmt.Sprintf("%s  cfnat-linux-amd64\n", shaV122)

	var v122Hits atomic.Int32
	var mockGH *httptest.Server
	mockGH = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jk-z-Box/cfnat-hub/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{
				{
					TagName: "v1.2.3",
					Body:    `server only fix<!-- cfnat-hub-manifest:{"server_version":"v1.2.3","node_version":"v1.2.2","server_tag":"v1.2.3","node_tag":"v1.2.2"} -->`,
					Assets:  []ghAsset{},
				},
				{
					TagName: "v1.2.2",
					Body:    `both updated<!-- cfnat-hub-manifest:{"server_version":"v1.2.2","node_version":"v1.2.2","server_tag":"v1.2.2","node_tag":"v1.2.2"} -->`,
					Assets: []ghAsset{
						{Name: "cfnat-linux-amd64", BrowserDownloadURL: mockGH.URL + "/v122/cfnat-linux-amd64", Size: int64(len(binV122))},
						{Name: "SHA256SUMS", BrowserDownloadURL: mockGH.URL + "/v122/SHA256SUMS", Size: int64(len(sumsV122))},
					},
				},
			})
		case "/v122/cfnat-linux-amd64":
			v122Hits.Add(1)
			_, _ = w.Write(binV122)
		case "/v122/SHA256SUMS":
			_, _ = w.Write([]byte(sumsV122))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGH.Close()

	srv, err := New(Options{
		DataDir:       t.TempDir(),
		DisableSched:  true,
		Version:       "v1.2.2",
		GitHubAPIBase: mockGH.URL,
		GitHubRawBase: mockGH.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	st, err := srv.ota.CheckReleases(context.Background())
	if err != nil {
		t.Fatalf("CheckReleases failed: %v", err)
	}
	if st.LatestServerVersion != "v1.2.3" || st.LatestNodeVersion != "v1.2.2" {
		t.Fatalf("unexpected manifest versions: server=%s node=%s", st.LatestServerVersion, st.LatestNodeVersion)
	}
	hasUpd, latestSrv := srv.ota.HasServerUpdate()
	if !hasUpd || latestSrv != "v1.2.3" {
		t.Fatalf("expected server update v1.2.3, got has=%v latest=%s", hasUpd, latestSrv)
	}

	// Empty version resolves node binary from v1.2.2 release assets, not v1.2.3!
	tag, _, sha, _, err := srv.ota.EnsureNodeRelease(context.Background(), "", "amd64")
	if err != nil {
		t.Fatalf("EnsureNodeRelease failed: %v", err)
	}
	if tag != "v1.2.2" || sha != shaV122 || v122Hits.Load() != 1 {
		t.Fatalf("expected node release resolved from v1.2.2, got tag=%s sha=%s hits=%d", tag, sha, v122Hits.Load())
	}

	// PushUpdate with empty version skips a node already running v1.2.2.
	rec, err := srv.hub.store.registerOrUpdateNode("n122", "node-122", region.Region{Province: "广东省"}, "port", "127.0.0.1", "v1.2.2", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) { n.Arch = "amd64"; n.OTAReady = true })
	// Register a fake online client so it reaches the version check.
	srv.hub.mu.Lock()
	srv.hub.clients[rec.NodeID] = &wsClient{nodeID: rec.NodeID, send: make(chan []byte, 4), done: make(chan struct{})}
	srv.hub.mu.Unlock()
	sum := srv.ota.PushUpdate(context.Background(), []string{rec.NodeID}, PushUpdateRequest{Source: "hub_proxy"})
	if sum.Dispatched != 0 || len(sum.Skipped) != 1 || !bytes.Contains([]byte(sum.Skipped[0]), []byte("已是最新")) {
		t.Fatalf("expected v1.2.2 node skipped as up-to-date, got %+v", sum)
	}
}

func TestAssetFallbackDecouplesWhenManifestMissing(t *testing.T) {
	mockGH := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jk-z-Box/cfnat-hub/releases":
			_ = json.NewEncoder(w).Encode([]ghRelease{
				{
					TagName: "v1.13.4",
					Body:    "node only release without manifest comment",
					Assets: []ghAsset{
						{Name: "cfnat-linux-amd64", BrowserDownloadURL: "https://example.com/v1134/node", Size: 1024},
						{Name: "SHA256SUMS", BrowserDownloadURL: "https://example.com/v1134/sums", Size: 64},
					},
				},
				{
					TagName: "v1.13.3",
					Body:    "both components release",
					Assets: []ghAsset{
						{Name: "cfnat-linux-amd64", BrowserDownloadURL: "https://example.com/v1133/node", Size: 1024},
						{Name: "cfnat-hub-server-linux-amd64", BrowserDownloadURL: "https://example.com/v1133/srv", Size: 1024},
						{Name: "SHA256SUMS", BrowserDownloadURL: "https://example.com/v1133/sums", Size: 128},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGH.Close()

	srv, err := New(Options{
		DataDir:       t.TempDir(),
		DisableSched:  true,
		Version:       "v1.13.3",
		GitHubAPIBase: mockGH.URL,
		GitHubRawBase: mockGH.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	st, err := srv.ota.CheckReleases(context.Background())
	if err != nil {
		t.Fatalf("CheckReleases failed: %v", err)
	}
	if st.LatestServerVersion != "v1.13.3" || st.LatestServerTag != "v1.13.3" {
		t.Fatalf("expected server latest v1.13.3, got ver=%s tag=%s", st.LatestServerVersion, st.LatestServerTag)
	}
	if st.LatestNodeVersion != "v1.13.4" || st.LatestNodeTag != "v1.13.4" {
		t.Fatalf("expected node latest v1.13.4, got ver=%s tag=%s", st.LatestNodeVersion, st.LatestNodeTag)
	}
	hasUpd, latestSrv := srv.ota.HasServerUpdate()
	if hasUpd || latestSrv != "v1.13.3" {
		t.Fatalf("expected server v1.13.3 NOT outdated, got has=%v latest=%s", hasUpd, latestSrv)
	}
}

func TestOTAStatusLifecycleAndCleanup(t *testing.T) {
	now := time.Now().UTC()

	// 1. Visibility helper rules.
	if !otaStatusVisible(&NodeRecord{Version: "v1.13.5", UpdateStage: "success", UpdateTargetVersion: "v1.13.5", UpdateUpdatedAt: now.Add(-1 * time.Minute)}, now) {
		t.Fatal("expected fresh matching success visible")
	}
	if otaStatusVisible(&NodeRecord{Version: "v1.13.5", UpdateStage: "success", UpdateTargetVersion: "v1.13.5", UpdateUpdatedAt: now.Add(-4 * time.Minute)}, now) {
		t.Fatal("expected success >3m hidden")
	}
	if otaStatusVisible(&NodeRecord{Version: "v1.13.4", UpdateStage: "success", UpdateTargetVersion: "v1.4.2", UpdateUpdatedAt: now}, now) {
		t.Fatal("expected mismatched old success (v1.4.2 on v1.13.4 node) hidden")
	}
	if !otaStatusVisible(&NodeRecord{Version: "v1.13.4", UpdateStage: "failed", UpdateTargetVersion: "v1.13.5", UpdateUpdatedAt: now.Add(-24 * time.Hour)}, now) {
		t.Fatal("expected failed rollback state visible until dismissed or upgraded")
	}

	// 2. Reconnect cleanup logic matches ws_hub.go.
	srv, err := New(Options{DataDir: t.TempDir(), DisableSched: true, Version: "v1.13.5"})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	rec, err := srv.hub.store.registerOrUpdateNode("n-life", "life-node", region.Region{Province: "广东省"}, "port", "127.0.0.1", "v1.13.4", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) {
		n.UpdateStage = "failed"
		n.UpdateTargetVersion = "v1.13.5"
		n.UpdateMessage = "boom"
		n.UpdateUpdatedAt = now
	})

	// Staying below target keeps failed alert.
	if n, _ := srv.hub.store.getNode(rec.NodeID); !(n.UpdateStage == "failed" && !updatecheck.IsNewer(n.Version, n.UpdateTargetVersion)) {
		t.Fatalf("expected failed alert kept while below target, got %+v", n)
	}

	// 3. Dismiss endpoint rejects active stages and clears failed/success.
	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) { n.UpdateStage = "restarting" })
	req := httptest.NewRequest(http.MethodPost, "/hub/ota/dismiss", strings.NewReader("node_id="+rec.NodeID))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rr := httptest.NewRecorder()
	srv.handleHubOTADismiss(rr, req)
	if rr.Code != http.StatusConflict {
		t.Fatalf("expected 409 when dismissing active OTA, got %d: %s", rr.Code, rr.Body.String())
	}

	_, _ = srv.hub.store.updateNode(rec.NodeID, func(n *NodeRecord) { n.UpdateStage = "failed" })
	req = httptest.NewRequest(http.MethodPost, "/hub/ota/dismiss", strings.NewReader("node_id="+rec.NodeID))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	rr = httptest.NewRecorder()
	srv.handleHubOTADismiss(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 when dismissing failed OTA, got %d: %s", rr.Code, rr.Body.String())
	}
	if n, _ := srv.hub.store.getNode(rec.NodeID); n.UpdateStage != "" || n.UpdateTargetVersion != "" {
		t.Fatalf("expected OTA fields cleared after dismiss, got stage=%q target=%q", n.UpdateStage, n.UpdateTargetVersion)
	}

	// 4. Duplicate success reports for the same target version are idempotent (no duplicate timestamp bump/alert).
	t0 := now.Add(-10 * time.Second).Truncate(time.Second)
	srv.ota.HandleNodeStatus(rec.NodeID, hubproto.NodeUpdateStatusPayload{
		TaskID:        "task-dup",
		TargetVersion: "v1.13.5",
		Stage:         "success",
		Message:       "已成功升级至 v1.13.5",
		UpdatedAt:     t0,
	})
	first, _ := srv.hub.store.getNode(rec.NodeID)
	srv.ota.HandleNodeStatus(rec.NodeID, hubproto.NodeUpdateStatusPayload{
		TaskID:        "task-dup",
		TargetVersion: "v1.13.5",
		Stage:         "success",
		Message:       "已成功升级至 v1.13.5",
		UpdatedAt:     now,
	})
	second, _ := srv.hub.store.getNode(rec.NodeID)
	if !second.UpdateUpdatedAt.Equal(first.UpdateUpdatedAt) {
		t.Fatalf("expected duplicate same-target success to be idempotent, first=%v second=%v", first.UpdateUpdatedAt, second.UpdateUpdatedAt)
	}
}
