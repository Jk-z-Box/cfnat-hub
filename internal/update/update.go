package update

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Repository string
	APIBase    string
}

// ReleaseManifest describes independent server and node versions embedded in a GitHub Release body.
type ReleaseManifest struct {
	ServerVersion string `json:"server_version"`
	NodeVersion   string `json:"node_version"`
	ServerTag     string `json:"server_tag"`
	NodeTag       string `json:"node_tag"`
}

var manifestCommentRe = regexp.MustCompile(`(?s)<!--\s*cfnat-hub-manifest:\s*(\{.*?\})\s*-->`)

// ParseReleaseManifest extracts the embedded component version manifest from a GitHub Release body.
// If missing or malformed, it safely falls back to tagName for both server and node.
func ParseReleaseManifest(tagName, body string) ReleaseManifest {
	tag := strings.TrimSpace(tagName)
	fallbackVer := normalizeVersion(tag)
	out := ReleaseManifest{
		ServerVersion: fallbackVer,
		NodeVersion:   fallbackVer,
		ServerTag:     tag,
		NodeTag:       tag,
	}
	matches := manifestCommentRe.FindStringSubmatch(body)
	if len(matches) < 2 {
		return out
	}
	var parsed ReleaseManifest
	if err := json.Unmarshal([]byte(matches[1]), &parsed); err != nil {
		return out
	}
	if strings.TrimSpace(parsed.ServerVersion) != "" {
		out.ServerVersion = normalizeVersion(parsed.ServerVersion)
	}
	if strings.TrimSpace(parsed.NodeVersion) != "" {
		out.NodeVersion = normalizeVersion(parsed.NodeVersion)
	}
	if strings.TrimSpace(parsed.ServerTag) != "" {
		out.ServerTag = strings.TrimSpace(parsed.ServerTag)
	}
	if strings.TrimSpace(parsed.NodeTag) != "" {
		out.NodeTag = strings.TrimSpace(parsed.NodeTag)
	}
	return out
}

// ParseReleaseManifestWithAssets extracts the embedded component version manifest from a GitHub Release body.
// Explicit manifest comments always take highest priority. If missing or malformed, it inspects assetNames:
// node-only assets (cfnat-linux-*) only report node_version, server-only assets (cfnat-hub-server-*) only report
// server_version, and mixed or empty asset lists fall back to tagName for both components.
func ParseReleaseManifestWithAssets(tagName, body string, assetNames []string) ReleaseManifest {
	tag := strings.TrimSpace(tagName)
	fallbackVer := normalizeVersion(tag)
	if matches := manifestCommentRe.FindStringSubmatch(body); len(matches) >= 2 {
		var parsed ReleaseManifest
		if err := json.Unmarshal([]byte(matches[1]), &parsed); err == nil {
			if strings.TrimSpace(parsed.ServerVersion) != "" || strings.TrimSpace(parsed.NodeVersion) != "" {
				return ParseReleaseManifest(tagName, body)
			}
		}
	}
	var hasServer, hasNode bool
	for _, name := range assetNames {
		n := strings.TrimSpace(name)
		if strings.HasPrefix(n, "cfnat-hub-server-") {
			hasServer = true
		} else if strings.HasPrefix(n, "cfnat-linux-") {
			hasNode = true
		}
	}
	if hasNode && !hasServer {
		return ReleaseManifest{
			NodeVersion: fallbackVer,
			NodeTag:     tag,
		}
	}
	if hasServer && !hasNode {
		return ReleaseManifest{
			ServerVersion: fallbackVer,
			ServerTag:     tag,
		}
	}
	return ReleaseManifest{
		ServerVersion: fallbackVer,
		NodeVersion:   fallbackVer,
		ServerTag:     tag,
		NodeTag:       tag,
	}
}

type Result struct {
	CurrentVersion  string     `json:"current_version"`
	LatestVersion   string     `json:"latest_version,omitempty"`
	UpdateAvailable bool       `json:"update_available"`
	ReleaseURL      string     `json:"release_url,omitempty"`
	PackageURL      string     `json:"package_url,omitempty"`
	CheckedAt       *time.Time `json:"checked_at,omitempty"`
}

type releaseResponse struct {
	TagName string `json:"tag_name"`
	Body    string `json:"body"`
	HTMLURL string `json:"html_url"`
	Assets  []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

func Check(ctx context.Context, cfg Config, currentVersion string) (Result, error) {
	repo := strings.TrimSpace(cfg.Repository)
	if repo == "" {
		repo = "Jk-z-Box/cfnat-hub"
	}
	apiBase := strings.TrimRight(strings.TrimSpace(cfg.APIBase), "/")
	if apiBase == "" {
		apiBase = "https://api.github.com"
	}
	now := time.Now().UTC()
	result := Result{CurrentVersion: normalizeVersion(currentVersion), CheckedAt: &now}
	url := fmt.Sprintf("%s/repos/%s/releases/latest", apiBase, repo)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return result, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "cfnat-linux-update-checker")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return result, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return result, fmt.Errorf("GitHub Releases API 返回状态码 %d", resp.StatusCode)
	}
	var release releaseResponse
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return result, err
	}
	assetNames := make([]string, 0, len(release.Assets))
	for _, a := range release.Assets {
		assetNames = append(assetNames, a.Name)
	}
	manifest := ParseReleaseManifestWithAssets(release.TagName, release.Body, assetNames)
	result.LatestVersion = manifest.NodeVersion
	result.ReleaseURL = release.HTMLURL
	result.PackageURL = packageURL(release)
	if manifest.NodeVersion == "" {
		result.UpdateAvailable = false
	} else {
		result.UpdateAvailable = IsNewer(result.LatestVersion, result.CurrentVersion)
	}
	return result, nil
}

func packageURL(release releaseResponse) string {
	want := fmt.Sprintf("cfnat-linux-%s.tar.gz", normalizeVersion(release.TagName))
	for _, asset := range release.Assets {
		if asset.Name == want {
			return asset.BrowserDownloadURL
		}
	}
	for _, asset := range release.Assets {
		if strings.HasSuffix(asset.Name, ".tar.gz") && strings.Contains(asset.Name, "cfnat-linux") {
			return asset.BrowserDownloadURL
		}
	}
	return ""
}

func IsNewer(latest, current string) bool {
	latestParts, okLatest := semverParts(latest)
	currentParts, okCurrent := semverParts(current)
	if !okLatest || !okCurrent {
		return false
	}
	for i := 0; i < 3; i++ {
		if latestParts[i] > currentParts[i] {
			return true
		}
		if latestParts[i] < currentParts[i] {
			return false
		}
	}
	return false
}

func semverParts(value string) ([3]int, bool) {
	var parts [3]int
	value = strings.TrimPrefix(normalizeVersion(value), "v")
	matches := regexp.MustCompile(`^([0-9]+)\.([0-9]+)\.([0-9]+)`).FindStringSubmatch(value)
	if matches == nil {
		return parts, false
	}
	for i := 0; i < 3; i++ {
		parsed, err := strconv.Atoi(matches[i+1])
		if err != nil {
			return parts, false
		}
		parts[i] = parsed
	}
	return parts, true
}

func normalizeVersion(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return "dev"
	}
	if regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+`).MatchString(value) {
		return "v" + value
	}
	return value
}
