package update

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestParseReleaseManifest(t *testing.T) {
	// Server-only release pointing node_version back to v1.2.2
	body := "Release notes\n<!-- cfnat-hub-manifest:{\"server_version\":\"v1.2.3\",\"node_version\":\"v1.2.2\",\"server_tag\":\"v1.2.3\",\"node_tag\":\"v1.2.2\"} -->\n"
	m := ParseReleaseManifest("v1.2.3", body)
	if m.ServerVersion != "v1.2.3" || m.ServerTag != "v1.2.3" || m.NodeVersion != "v1.2.2" || m.NodeTag != "v1.2.2" {
		t.Fatalf("unexpected manifest: %+v", m)
	}
	if IsNewer(m.NodeVersion, "v1.2.2") {
		t.Fatal("expected node v1.2.2 NOT outdated on server-only v1.2.3")
	}
	if !IsNewer(m.ServerVersion, "v1.2.2") {
		t.Fatal("expected server v1.2.2 outdated on v1.2.3")
	}

	// Missing manifest falls back to tag_name
	mFallback := ParseReleaseManifest("v1.2.1", "Plain release notes")
	if mFallback.ServerVersion != "v1.2.1" || mFallback.NodeVersion != "v1.2.1" || mFallback.ServerTag != "v1.2.1" || mFallback.NodeTag != "v1.2.1" {
		t.Fatalf("unexpected fallback manifest: %+v", mFallback)
	}

	// Malformed manifest safely falls back to tag_name
	mBad := ParseReleaseManifest("v1.2.1", "<!-- cfnat-hub-manifest:{bad json} -->")
	if mBad.ServerVersion != "v1.2.1" || mBad.NodeVersion != "v1.2.1" {
		t.Fatalf("unexpected malformed fallback manifest: %+v", mBad)
	}
}

func TestCheckUsesManifestNodeVersion(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(releaseResponse{
			TagName: "v1.2.3",
			Body:    "server fix\n<!-- cfnat-hub-manifest:{\"server_version\":\"v1.2.3\",\"node_version\":\"v1.2.2\",\"server_tag\":\"v1.2.3\",\"node_tag\":\"v1.2.2\"} -->",
			HTMLURL: "https://example.com/v1.2.3",
		})
	}))
	defer srv.Close()

	res, err := Check(context.Background(), Config{Repository: "Jk-z-Box/cfnat-hub", APIBase: srv.URL}, "v1.2.2")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.LatestVersion != "v1.2.2" || res.UpdateAvailable {
		t.Fatalf("expected node v1.2.2 up-to-date, got %+v", res)
	}

	resOld, err := Check(context.Background(), Config{Repository: "Jk-z-Box/cfnat-hub", APIBase: srv.URL}, "v1.2.0")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if resOld.LatestVersion != "v1.2.2" || !resOld.UpdateAvailable {
		t.Fatalf("expected node v1.2.0 outdated -> v1.2.2, got %+v", resOld)
	}
}

func TestParseReleaseManifestWithAssets(t *testing.T) {
	// Missing manifest + node-only assets => only node version populated
	mNode := ParseReleaseManifestWithAssets("v1.13.4", "node UI polish", []string{
		"cfnat-linux-amd64", "cfnat-linux-arm64", "cfnat-linux-386", "SHA256SUMS",
	})
	if mNode.NodeVersion != "v1.13.4" || mNode.NodeTag != "v1.13.4" || mNode.ServerVersion != "" || mNode.ServerTag != "" {
		t.Fatalf("unexpected node-only asset manifest: %+v", mNode)
	}

	// Missing manifest + server-only assets => only server version populated
	mSrv := ParseReleaseManifestWithAssets("v1.13.5", "server fix", []string{
		"cfnat-hub-server-linux-amd64", "SHA256SUMS",
	})
	if mSrv.ServerVersion != "v1.13.5" || mSrv.ServerTag != "v1.13.5" || mSrv.NodeVersion != "" || mSrv.NodeTag != "" {
		t.Fatalf("unexpected server-only asset manifest: %+v", mSrv)
	}

	// Missing manifest + both asset kinds => both populated
	mBoth := ParseReleaseManifestWithAssets("v1.13.3", "both", []string{
		"cfnat-linux-amd64", "cfnat-hub-server-linux-amd64", "SHA256SUMS",
	})
	if mBoth.ServerVersion != "v1.13.3" || mBoth.NodeVersion != "v1.13.3" {
		t.Fatalf("unexpected both-assets manifest: %+v", mBoth)
	}

	// Missing manifest + empty assets => fallback to tag for both
	mEmpty := ParseReleaseManifestWithAssets("v1.13.3", "plain", nil)
	if mEmpty.ServerVersion != "v1.13.3" || mEmpty.NodeVersion != "v1.13.3" {
		t.Fatalf("unexpected empty-assets manifest: %+v", mEmpty)
	}

	// Explicit manifest always wins even if assets differ
	body := `notes <!-- cfnat-hub-manifest:{"server_version":"v1.13.3","node_version":"v1.13.4","server_tag":"v1.13.3","node_tag":"v1.13.4"} -->`
	mExplicit := ParseReleaseManifestWithAssets("v1.13.4", body, []string{"cfnat-hub-server-linux-amd64"})
	if mExplicit.ServerVersion != "v1.13.3" || mExplicit.ServerTag != "v1.13.3" || mExplicit.NodeVersion != "v1.13.4" || mExplicit.NodeTag != "v1.13.4" {
		t.Fatalf("explicit manifest should override assets, got %+v", mExplicit)
	}
}

func TestCheckIgnoresServerOnlyReleaseWithoutManifest(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(releaseResponse{
			TagName: "v1.13.5",
			Body:    "server only fix without manifest",
			HTMLURL: "https://example.com/v1.13.5",
			Assets: []struct {
				Name               string `json:"name"`
				BrowserDownloadURL string `json:"browser_download_url"`
			}{
				{Name: "cfnat-hub-server-linux-amd64", BrowserDownloadURL: "https://example.com/srv"},
				{Name: "SHA256SUMS", BrowserDownloadURL: "https://example.com/sums"},
			},
		})
	}))
	defer srv.Close()

	res, err := Check(context.Background(), Config{Repository: "Jk-z-Box/cfnat-hub", APIBase: srv.URL}, "v1.13.4")
	if err != nil {
		t.Fatalf("Check failed: %v", err)
	}
	if res.LatestVersion != "" || res.UpdateAvailable {
		t.Fatalf("expected node update NOT triggered by server-only release, got %+v", res)
	}
}
