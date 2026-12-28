package nodeota

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

func makeFakeELF(size int) []byte {
	if size < 2048 {
		size = 2048
	}
	b := bytes.Repeat([]byte{0x90}, size)
	copy(b[:4], []byte{0x7f, 'E', 'L', 'F'})
	return b
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestExecuteHubProxySuccessAndVerifyHeaders(t *testing.T) {
	bin := makeFakeELF(4096)
	wantSHA := sha256Hex(bin)

	var gotNodeID, gotTS, gotSig string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotNodeID = r.Header.Get("X-Node-ID")
		gotTS = r.Header.Get("X-Node-Timestamp")
		gotSig = r.Header.Get("X-Node-Signature")
		_, _ = w.Write(bin)
	}))
	defer srv.Close()

	// Parse host:port from srv.URL
	u := srv.URL[len("http://"):]
	host := u
	port := 80
	for i := len(u) - 1; i >= 0; i-- {
		if u[i] == ':' {
			host = u[:i]
			_, _ = filepath.Match("*", "")
			p := 0
			for _, ch := range u[i+1:] {
				p = p*10 + int(ch-'0')
			}
			port = p
			break
		}
	}

	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "config.json"), "v1.1.1")
	mgr.runtimeFn = func() RuntimeInfo {
		return RuntimeInfo{Arch: "amd64", InitSystem: "systemd", OTAReady: true}
	}
	applied := false
	mgr.applyFn = func(ctx context.Context, req hubproto.NodeUpdatePayload, stagedPath string, rt RuntimeInfo, report func(hubproto.NodeUpdateStatusPayload)) error {
		applied = true
		data, err := os.ReadFile(stagedPath)
		if err != nil {
			return err
		}
		if !bytes.Equal(data, bin) {
			t.Fatalf("staged binary mismatch")
		}
		emit(report, req.TaskID, req.Version, "restarting", "test restart")
		return nil
	}

	var mu sync.Mutex
	var stages []string
	mgr.Execute(context.Background(), config.NodeHubConfig{
		NodeID:         "node-abc",
		NodeToken:      "tok-secret-123",
		ConnectionMode: "port",
		ServerHost:     host,
		ServerPort:     port,
	}, hubproto.NodeUpdatePayload{
		TaskID:       "task-1",
		Version:      "v1.2.0",
		Source:       "hub_proxy",
		DownloadPath: "/api/node/release?source=hub_proxy&version=v1.2.0&arch=amd64",
		SHA256:       wantSHA,
		Size:         int64(len(bin)),
	}, func(st hubproto.NodeUpdateStatusPayload) {
		mu.Lock()
		stages = append(stages, st.Stage)
		mu.Unlock()
	})

	if !applied {
		t.Fatal("expected applyFn to be called")
	}
	if !hubproto.VerifyDownloadSig("tok-secret-123", gotNodeID, gotTS, "v1.2.0", "amd64", gotSig) {
		t.Fatalf("server received invalid HMAC signature: id=%s ts=%s sig=%s", gotNodeID, gotTS, gotSig)
	}
	wantStages := []string{"downloading", "verifying", "applying", "restarting"}
	if len(stages) != len(wantStages) {
		t.Fatalf("stages=%v, want %v", stages, wantStages)
	}
	for i := range wantStages {
		if stages[i] != wantStages[i] {
			t.Fatalf("stage[%d]=%s, want %s", i, stages[i], wantStages[i])
		}
	}
}

func TestExecuteRejectsBadSHAAndNonELF(t *testing.T) {
	bin := makeFakeELF(2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/nonelf" {
			_, _ = w.Write(bytes.Repeat([]byte("A"), 2048))
			return
		}
		_, _ = w.Write(bin)
	}))
	defer srv.Close()

	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "config.json"), "v1.1.1")
	mgr.runtimeFn = func() RuntimeInfo {
		return RuntimeInfo{Arch: "amd64", InitSystem: "systemd", OTAReady: true}
	}
	mgr.applyFn = func(context.Context, hubproto.NodeUpdatePayload, string, RuntimeInfo, func(hubproto.NodeUpdateStatusPayload)) error {
		t.Fatal("applyFn must not be called on verification failure")
		return nil
	}

	// Bad SHA256
	var lastStage string
	mgr.Execute(context.Background(), config.NodeHubConfig{}, hubproto.NodeUpdatePayload{
		TaskID:      "t-bad-sha",
		Version:     "v1.2.0",
		Source:      "github",
		DownloadURL: srv.URL + "/elf",
		SHA256:      "0000000000000000000000000000000000000000000000000000000000000000",
	}, func(st hubproto.NodeUpdateStatusPayload) {
		lastStage = st.Stage
	})
	if lastStage != "failed" {
		t.Fatalf("expected failed stage for bad SHA, got %s", lastStage)
	}

	// Non-ELF file with matching SHA256
	nonELF := bytes.Repeat([]byte("A"), 2048)
	lastStage = ""
	mgr.Execute(context.Background(), config.NodeHubConfig{}, hubproto.NodeUpdatePayload{
		TaskID:      "t-nonelf",
		Version:     "v1.2.0",
		Source:      "github",
		DownloadURL: srv.URL + "/nonelf",
		SHA256:      sha256Hex(nonELF),
	}, func(st hubproto.NodeUpdateStatusPayload) {
		lastStage = st.Stage
	})
	if lastStage != "failed" {
		t.Fatalf("expected failed stage for non-ELF binary, got %s", lastStage)
	}
}

func TestExecuteRejectsNotOTAReady(t *testing.T) {
	dir := t.TempDir()
	mgr := NewManager(dir, filepath.Join(dir, "config.json"), "v1.1.1")
	mgr.runtimeFn = func() RuntimeInfo {
		return RuntimeInfo{Arch: "amd64", InitSystem: "systemd", OTAReady: false}
	}
	var got hubproto.NodeUpdateStatusPayload
	mgr.Execute(context.Background(), config.NodeHubConfig{}, hubproto.NodeUpdatePayload{
		TaskID:  "t-noready",
		Version: "v1.2.0",
		Source:  "hub_proxy",
		SHA256:  "abc",
	}, func(st hubproto.NodeUpdateStatusPayload) {
		got = st
	})
	if got.Stage != "failed" {
		t.Fatalf("expected failed when OTAReady=false, got %+v", got)
	}
}

func TestConsumeStartupResult(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "update-result.json")
	if err := os.WriteFile(p, []byte(`{"task_id":"x1","status":"failed","error":"boom"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := ConsumeStartupResult(dir)
	if res == nil || res.TaskID != "x1" || res.Status != "failed" || res.Error != "boom" {
		t.Fatalf("unexpected startup result: %+v", res)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("expected update-result.json to be removed after consumption")
	}
}

func TestConsumeFreshStartupResult(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "update-result.json")

	// 1. Fresh matching success is returned and deleted.
	if err := os.WriteFile(p, []byte(`{"task_id":"t1","status":"success","version":"v1.13.5"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res := ConsumeFreshStartupResult(dir, "v1.13.5", 5*time.Minute)
	if res == nil || res.TaskID != "t1" || res.Status != "success" {
		t.Fatalf("expected fresh matching success, got %+v", res)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("expected file deleted after fresh read")
	}

	// 2. Stale ghost file (> maxAge) is discarded and deleted.
	if err := os.WriteFile(p, []byte(`{"task_id":"t2","status":"success","version":"v1.13.5"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Now().Add(-10 * time.Minute)
	if err := os.Chtimes(p, oldTime, oldTime); err != nil {
		t.Fatal(err)
	}
	if res := ConsumeFreshStartupResult(dir, "v1.13.5", 5*time.Minute); res != nil {
		t.Fatalf("expected stale ghost result discarded, got %+v", res)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatal("expected stale ghost file removed")
	}

	// 3. Success report with mismatched version is discarded.
	if err := os.WriteFile(p, []byte(`{"task_id":"t3","status":"success","version":"v1.4.2"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if res := ConsumeFreshStartupResult(dir, "v1.13.5", 5*time.Minute); res != nil {
		t.Fatalf("expected mismatched success discarded, got %+v", res)
	}

	// 4. Failure rollback report keeps reporting even when running version differs from target version.
	if err := os.WriteFile(p, []byte(`{"task_id":"t4","status":"failed","version":"v1.13.5","error":"rollback"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res = ConsumeFreshStartupResult(dir, "v1.13.4", 5*time.Minute)
	if res == nil || res.Status != "failed" || res.Error != "rollback" {
		t.Fatalf("expected rollback failure preserved, got %+v", res)
	}
}
