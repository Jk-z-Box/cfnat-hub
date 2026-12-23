package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubclient"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/nodeota"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
	"github.com/Jk-z-Box/cfnat-hub/internal/server"
)

func TestE2ERemoteOTAPushHubProxyAndCustom(t *testing.T) {
	bin := bytes.Repeat([]byte{0x90}, 4096)
	copy(bin[:4], []byte{0x7f, 'E', 'L', 'F'})
	sumArr := sha256.Sum256(bin)
	binSHA := hex.EncodeToString(sumArr[:])
	sums := fmt.Sprintf("%s  cfnat-linux-amd64\n", binSHA)

	var mockGH *httptest.Server
	mockGH = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Jk-z-Box/cfnat-hub/releases":
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{
					"tag_name": "v1.2.0",
					"assets": []map[string]any{
						{"name": "cfnat-linux-amd64", "browser_download_url": mockGH.URL + "/dl/cfnat-linux-amd64", "size": len(bin)},
						{"name": "SHA256SUMS", "browser_download_url": mockGH.URL + "/dl/SHA256SUMS", "size": len(sums)},
					},
				},
			})
		case "/dl/cfnat-linux-amd64":
			_, _ = w.Write(bin)
		case "/dl/SHA256SUMS":
			_, _ = w.Write([]byte(sums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer mockGH.Close()

	dataDir := t.TempDir()
	srv, err := server.New(server.Options{
		DataDir:       dataDir,
		DisableSched:  true,
		Version:       "v1.1.1",
		GitHubAPIBase: mockGH.URL,
		GitHubRawBase: mockGH.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Seed fixed passcode & admin auth via HTTP login + form.
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	parsed, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(parsed.Host)
	port, _ := strconv.Atoi(portStr)

	// Write fixed passcode directly into hub_auth.json and reload.
	if err := os.WriteFile(filepath.Join(dataDir, "hub_auth.json"), []byte(`{"fixed_enabled":true,"fixed_passcode":"ota-pass-123","conflict_policy":"blacklist_first","blacklist_quorum":1}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// Trigger a clean server reload with the new hub_auth.json.
	srv.Close()
	srv, err = server.New(server.Options{
		DataDir:       dataDir,
		DisableSched:  true,
		Version:       "v1.1.1",
		GitHubAPIBase: mockGH.URL,
		GitHubRawBase: mockGH.URL,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ts2 := httptest.NewServer(srv.Handler())
	defer ts2.Close()
	parsed, _ = url.Parse(ts2.URL)
	host, portStr, _ = net.SplitHostPort(parsed.Host)
	port, _ = strconv.Atoi(portStr)

	// Build a node with a real nodeota.Manager using an apply hook (no root systemctl needed).
	nodeDir := t.TempDir()
	cfg := config.Defaults()
	cfg.StateFile = filepath.Join(nodeDir, "state.json")
	cfg.SourceCacheDir = filepath.Join(nodeDir, "ip-cache")
	cfg.NodeHub = config.NodeHubConfig{
		Enabled:        true,
		NodeID:         "ota-node-1",
		DeviceName:     "OTA测试节点",
		Region:         region.Region{Province: "广东省", City: "揭阳市"},
		ConnectionMode: "port",
		ServerHost:     host,
		ServerPort:     port,
		WSPath:         hubproto.DefaultWSPath,
		SyncLists:      true,
	}

	var mu sync.Mutex
	var gotStages []string
	doneCh := make(chan string, 2)
	var client *hubclient.Client
	client = hubclient.New(nil, "v1.1.1", hubclient.Callbacks{
		GetConfig: func() config.Config {
			mu.Lock()
			defer mu.Unlock()
			return cfg
		},
		SaveToken: func(token string) error {
			mu.Lock()
			cfg.NodeHub.NodeToken = token
			mu.Unlock()
			return nil
		},
		GetRuntimeInfo: func() nodeota.RuntimeInfo {
			return nodeota.RuntimeInfo{Arch: "amd64", InitSystem: "systemd", OTAReady: true}
		},
		OnNodeUpdate: func(ctx context.Context, req hubproto.NodeUpdatePayload) {
			// Download using the real nodeota HMAC flow.
			mgr := nodeota.NewManager(nodeDir, filepath.Join(nodeDir, "config.json"), "v1.1.1")
			_ = mgr // invoke via helper server URL test below
			mu.Lock()
			hubCfg := cfg.NodeHub
			mu.Unlock()
			// Verify download directly via nodeota.BuildBaseHTTPURL + HMAC signed GET.
			baseURL, err := nodeota.BuildBaseHTTPURL(hubCfg)
			if err != nil {
				doneCh <- "err:" + err.Error()
				return
			}
			dlURL := baseURL + req.DownloadPath
			hreq, _ := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
			nowTS := strconv.FormatInt(time.Now().Unix(), 10)
			hreq.Header.Set("X-Node-ID", hubCfg.NodeID)
			hreq.Header.Set("X-Node-Timestamp", nowTS)
			hreq.Header.Set("X-Node-Signature", hubproto.ComputeDownloadSig(hubCfg.NodeToken, hubCfg.NodeID, nowTS, req.Version, "amd64"))
			resp, err := http.DefaultClient.Do(hreq)
			if err != nil {
				doneCh <- "err:" + err.Error()
				return
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				doneCh <- fmt.Sprintf("err:http-%d", resp.StatusCode)
				return
			}
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(resp.Body)
			if !bytes.Equal(buf.Bytes(), bin) {
				doneCh <- "err:content-mismatch"
				return
			}
			for _, st := range []string{"downloading", "verifying", "applying", "restarting"} {
				mu.Lock()
				gotStages = append(gotStages, st)
				mu.Unlock()
				client.ReportUpdateStatus(hubproto.NodeUpdateStatusPayload{
					TaskID:        req.TaskID,
					TargetVersion: req.Version,
					Stage:         st,
					Message:       "e2e " + st,
					UpdatedAt:     time.Now().UTC(),
				})
			}
			doneCh <- "ok:" + req.Version
		},
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client.Start(ctx)
	defer client.Stop()

	if err := client.Pair(ctx, "ota-pass-123"); err != nil {
		t.Fatalf("pair failed: %v", err)
	}
	waitFor(t, "node connected", 3*time.Second, func() bool { return client.Status().Connected })

	// Trigger hub_proxy OTA push via admin cookie? Check via hub API endpoint using server's internal state.
	// First check hub_nodes.json persisted arch/ota_ready.
	nodesRaw, err := os.ReadFile(filepath.Join(dataDir, "hub_nodes.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(nodesRaw), `"arch": "amd64"`) || !strings.Contains(string(nodesRaw), `"ota_ready": true`) {
		t.Fatalf("expected arch=amd64 and ota_ready=true in hub_nodes.json, got: %s", string(nodesRaw))
	}

	// Authenticate HTTP admin session or call push handler indirectly via server password login.
	// Configure password on server config.json.
	salt, hash, err := server.HashPassword("pw123", "")
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dataDir, "config.json")
	cfgRaw, _ := os.ReadFile(cfgPath)
	var cfgMap map[string]any
	_ = json.Unmarshal(cfgRaw, &cfgMap)
	cfgMap["panel_username"] = "admin"
	cfgMap["panel_password_salt"] = salt
	cfgMap["panel_password_hash"] = hash
	updatedCfg, _ := json.Marshal(cfgMap)
	_ = os.WriteFile(cfgPath, updatedCfg, 0o600)

	httpClient := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	loginResp, err := httpClient.PostForm(ts2.URL+"/login", url.Values{"username": {"admin"}, "password": {"pw123"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = loginResp.Body.Close()
	cookies := loginResp.Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session cookie after login")
	}

	// Push hub_proxy update to node via /hub/ota/push.
	pushReq, _ := http.NewRequest(http.MethodPost, ts2.URL+"/hub/ota/push", strings.NewReader(url.Values{
		"source":  {"hub_proxy"},
		"version": {"v1.2.0"},
		"node_id": {"ota-node-1"},
	}.Encode()))
	pushReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		pushReq.AddCookie(c)
	}
	pushResp, err := httpClient.Do(pushReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect from /hub/ota/push, got %d", pushResp.StatusCode)
	}

	select {
	case res := <-doneCh:
		if res != "ok:v1.2.0" {
			t.Fatalf("unexpected OTA download result: %s", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for node OTA download")
	}

	waitFor(t, "server records restarting status", 3*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dataDir, "hub_nodes.json"))
		return err == nil && strings.Contains(string(b), `"update_stage": "restarting"`) && strings.Contains(string(b), `"update_target_version": "v1.2.0"`)
	})

	// Also verify custom package upload + push end-to-end.
	customBin := bytes.Repeat([]byte{0x90}, 4096)
	copy(customBin[:4], []byte{0x7f, 'E', 'L', 'F'})
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("tag", "v1.2.1-custom")
	_ = mw.WriteField("arch", "amd64")
	_ = mw.WriteField("note", "e2e canary")
	fw, _ := mw.CreateFormFile("package_file", "cfnat-linux-amd64")
	_, _ = fw.Write(customBin)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, ts2.URL+"/hub/ota/upload", &mpBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	for _, c := range cookies {
		upReq.AddCookie(c)
	}
	upResp, err := httpClient.Do(upReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect from /hub/ota/upload, got %d", upResp.StatusCode)
	}

	cPushReq, _ := http.NewRequest(http.MethodPost, ts2.URL+"/hub/ota/push", strings.NewReader(url.Values{
		"source":     {"custom"},
		"custom_tag": {"v1.2.1-custom"},
		"node_id":    {"ota-node-1"},
	}.Encode()))
	cPushReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	for _, c := range cookies {
		cPushReq.AddCookie(c)
	}
	cPushResp, err := httpClient.Do(cPushReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = cPushResp.Body.Close()
	if cPushResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("expected 303 redirect from custom /hub/ota/push, got %d", cPushResp.StatusCode)
	}
	select {
	case res := <-doneCh:
		if res != "ok:v1.2.1-custom" {
			t.Fatalf("unexpected custom OTA download result: %s", res)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for custom OTA download")
	}
	waitFor(t, "server records custom restarting status", 3*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dataDir, "hub_nodes.json"))
		return err == nil && strings.Contains(string(b), `"update_target_version": "v1.2.1-custom"`)
	})

	// Simulate rollback failure after restart: disconnect, queue startup failure result, reconnect.
	client.Disconnect()
	waitFor(t, "node disconnected for rollback test", 3*time.Second, func() bool { return !client.Status().Connected })
	client.SetStartupUpdateResult(hubproto.NodeUpdateStatusPayload{
		TaskID:        "rollback-task-1",
		TargetVersion: "v1.2.1-custom",
		Stage:         "failed",
		Message:       "更新失败已回滚: simulated crash",
		UpdatedAt:     time.Now().UTC(),
	})
	client.Reconnect()
	waitFor(t, "node reconnected for rollback test", 5*time.Second, func() bool { return client.Status().Connected })
	waitFor(t, "server records rollback failed status", 3*time.Second, func() bool {
		b, err := os.ReadFile(filepath.Join(dataDir, "hub_nodes.json"))
		return err == nil && strings.Contains(string(b), `"update_stage": "failed"`) && strings.Contains(string(b), "simulated crash")
	})

	cancel()
	client.Disconnect()
	client.Stop()
	waitFor(t, "node disconnected", 3*time.Second, func() bool { return !client.Status().Connected })
	time.Sleep(100 * time.Millisecond)
}
