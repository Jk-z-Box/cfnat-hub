package hubproto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

const (
	// DefaultWSPath is the WebSocket endpoint path shared between server and nodes.
	DefaultWSPath = "/ws/node"

	// List types for the 3-list mutually exclusive state machine.
	ListBlacklist = "blacklist"
	ListForceTest = "force_test"
	ListExempt    = "exempt"

	// Conflict policies for reconciling blacklist vs force_test vs exempt within the same region.
	PolicyBlacklistFirst = "blacklist_first"
	PolicyLatestWins     = "latest_wins"
	PolicyExemptFirst    = "exempt_first"

	// Message types (Server -> Node).
	TypeChallenge       = "challenge"
	TypeAuthOK          = "auth_ok"
	TypeAuthError       = "auth_error"
	TypeRegionListsSync = "region_lists_sync"
	TypeProfilesCatalog = "profiles_catalog"
	TypeIPSourcesData   = "ip_sources_data"
	TypeNodeControl     = "node_control"
	TypeNodeUpdate      = "node_update"

	// Message types (Node -> Server).
	TypeAuth             = "auth"
	TypeProfileUpdate    = "profile_update"
	TypeListsReport      = "lists_report"
	TypeIPSourcesRequest = "ip_sources_request"
	TypeNodeUpdateStatus = "node_update_status"

	// Auth error codes.
	ErrInvalidPasscode = "invalid_passcode"
	ErrRateLimited     = "rate_limited"
	ErrNodeDisabled    = "node_disabled"
	ErrNodeRemoved     = "node_removed"
	ErrInvalidToken    = "invalid_token"
	ErrBadRequest      = "bad_request"
)

// Envelope is the JSON wrapper sent across the WebSocket connection.
type Envelope struct {
	Type    string          `json:"type"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

func Encode(msgType string, payload any) ([]byte, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return json.Marshal(Envelope{Type: msgType, Payload: raw})
}

func DecodePayload[T any](env Envelope) (T, error) {
	var out T
	if len(env.Payload) == 0 {
		return out, nil
	}
	err := json.Unmarshal(env.Payload, &out)
	return out, err
}

// ComputeAuthHMAC computes HMAC-SHA256(secret, nonce+":"+nodeID) as lowercase hex.
func ComputeAuthHMAC(secret, nonce, nodeID string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(secret)))
	mac.Write([]byte(nonce))
	mac.Write([]byte(":"))
	mac.Write([]byte(nodeID))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyAuthHMAC performs a constant-time comparison against expected HMAC.
func VerifyAuthHMAC(secret, nonce, nodeID, candidateHex string) bool {
	if strings.TrimSpace(secret) == "" || candidateHex == "" {
		return false
	}
	expected := ComputeAuthHMAC(secret, nonce, nodeID)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(candidateHex))))
}

// ComputeDownloadSig computes HMAC-SHA256(token, nodeID+":"+ts+":"+version+":"+arch) as lowercase hex.
func ComputeDownloadSig(token, nodeID, ts, version, arch string) string {
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(token)))
	mac.Write([]byte(nodeID))
	mac.Write([]byte(":"))
	mac.Write([]byte(ts))
	mac.Write([]byte(":"))
	mac.Write([]byte(version))
	mac.Write([]byte(":"))
	mac.Write([]byte(arch))
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyDownloadSig performs a constant-time comparison against expected HTTP release download HMAC.
func VerifyDownloadSig(token, nodeID, ts, version, arch, candidateHex string) bool {
	if strings.TrimSpace(token) == "" || candidateHex == "" {
		return false
	}
	expected := ComputeDownloadSig(token, nodeID, ts, version, arch)
	return hmac.Equal([]byte(expected), []byte(strings.ToLower(strings.TrimSpace(candidateHex))))
}

// RandomHex generates n random bytes encoded as lowercase hex.
func RandomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// NormalizeConflictPolicy ensures only supported conflict policies are used.
func NormalizeConflictPolicy(p string) string {
	switch strings.TrimSpace(p) {
	case PolicyLatestWins:
		return PolicyLatestWins
	case PolicyExemptFirst:
		return PolicyExemptFirst
	default:
		return PolicyBlacklistFirst
	}
}

// CleanHost strips scheme, path, and trailing slashes from a user-entered host or domain.
func CleanHost(raw string) string {
	h := strings.TrimSpace(raw)
	for _, prefix := range []string{"https://", "http://", "wss://", "ws://"} {
		if len(h) >= len(prefix) && strings.EqualFold(h[:len(prefix)], prefix) {
			h = h[len(prefix):]
		}
	}
	if idx := strings.IndexAny(h, "/?#"); idx >= 0 {
		h = h[:idx]
	}
	return strings.TrimRight(strings.TrimSpace(h), "/")
}

// ProfileSummary describes a Shodan profile shared with nodes.
type ProfileSummary struct {
	Name             string `json:"name"`
	Slug             string `json:"slug"`
	UniqueIPsWritten int    `json:"unique_ips_written"`
	LastSuccessAt    string `json:"last_success_at,omitempty"`
	Query            string `json:"query,omitempty"`
}

// ProfileIPData carries the latest IP list contents of a shared Shodan profile.
type ProfileIPData struct {
	Name      string `json:"name"`
	Slug      string `json:"slug"`
	UpdatedAt string `json:"updated_at,omitempty"`
	IPsText   string `json:"ips_text"`
	Count     int    `json:"count"`
}

// RegionListsSyncPayload pushes deduplicated 3-list state for a region.
type RegionListsSyncPayload struct {
	RegionKey        string   `json:"region_key"`
	Version          int64    `json:"version"`
	ConflictPolicy   string   `json:"conflict_policy"`
	BlacklistQuorum  int      `json:"blacklist_quorum"`
	Blacklist        []string `json:"blacklist"`
	ForceTest        []string `json:"force_test"`
	Exempt           []string `json:"exempt"`
	Deleted          []string `json:"deleted,omitempty"`
	BlacklistResetAt int64    `json:"blacklist_reset_at,omitempty"`
	ForceTestResetAt int64    `json:"force_test_reset_at,omitempty"`
	ExemptResetAt    int64    `json:"exempt_reset_at,omitempty"`
}

// NodeInfo summarizes server-side metadata for an authenticated node.
type NodeInfo struct {
	NodeID         string        `json:"node_id"`
	DeviceName     string        `json:"device_name"`
	Region         region.Region `json:"region"`
	Enabled        bool          `json:"enabled"`
	AllowUpload    bool          `json:"allow_upload"`
	AllowDownload  bool          `json:"allow_download"`
	AllowIPSources bool          `json:"allow_ip_sources"`
}

// Server -> Node payloads.
type ChallengePayload struct {
	Nonce string `json:"nonce"`
}

type AuthOKPayload struct {
	NodeToken      string                  `json:"node_token"`
	NodeInfo       NodeInfo                `json:"node_info"`
	ConflictPolicy string                  `json:"conflict_policy"`
	Profiles       []ProfileSummary        `json:"profiles"`
	RegionLists    *RegionListsSyncPayload `json:"region_lists,omitempty"`
	ServerTime     time.Time               `json:"server_time"`
}

type AuthErrorPayload struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type ProfilesCatalogPayload struct {
	Profiles []ProfileSummary `json:"profiles"`
}

type IPSourcesDataPayload struct {
	Sources []ProfileIPData `json:"sources"`
}

type NodeControlPayload struct {
	Action string `json:"action"` // "kick" | "refresh_config"
	Reason string `json:"reason,omitempty"`
}

// NodeUpdatePayload instructs a node to download, verify, and apply a binary update.
type NodeUpdatePayload struct {
	TaskID       string `json:"task_id"`
	Version      string `json:"version"`
	Source       string `json:"source"` // "hub_proxy" | "github" | "custom"
	DownloadPath string `json:"download_path,omitempty"`
	DownloadURL  string `json:"download_url,omitempty"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size,omitempty"`
	Force        bool   `json:"force,omitempty"`
}

// NodeUpdateStatusPayload reports live OTA progress from a node to the management server.
type NodeUpdateStatusPayload struct {
	TaskID        string    `json:"task_id"`
	TargetVersion string    `json:"target_version"`
	Stage         string    `json:"stage"` // "downloading" | "verifying" | "applying" | "restarting" | "success" | "failed"
	Message       string    `json:"message,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Node -> Server payloads.
type AuthPayload struct {
	Mode                 string        `json:"mode"` // "pair" | "token"
	NodeID               string        `json:"node_id"`
	DeviceName           string        `json:"device_name"`
	Region               region.Region `json:"region"`
	ConnMode             string        `json:"conn_mode"` // "port" | "cdn"
	Version              string        `json:"version,omitempty"`
	Arch                 string        `json:"arch,omitempty"`
	InitSystem           string        `json:"init_system,omitempty"`
	OTAReady             bool          `json:"ota_ready,omitempty"`
	MinMBps              float64       `json:"min_mbps,omitempty"`
	SpeedMode            string        `json:"speed_mode,omitempty"`
	SpeedStreams         int           `json:"speed_streams,omitempty"`
	AuthHMAC             string        `json:"auth_hmac"`
	SubscribedProfiles   []string      `json:"subscribed_profiles,omitempty"`
	LastRegionKey        string        `json:"last_region_key,omitempty"`
	LastBlacklistResetAt int64         `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt int64         `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt    int64         `json:"last_exempt_reset_at,omitempty"`
}

type ProfileUpdatePayload struct {
	DeviceName           string        `json:"device_name"`
	Region               region.Region `json:"region"`
	MinMBps              float64       `json:"min_mbps,omitempty"`
	SpeedMode            string        `json:"speed_mode,omitempty"`
	SpeedStreams         int           `json:"speed_streams,omitempty"`
	SubscribedProfiles   []string      `json:"subscribed_profiles,omitempty"`
	LastRegionKey        string        `json:"last_region_key,omitempty"`
	LastBlacklistResetAt int64         `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt int64         `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt    int64         `json:"last_exempt_reset_at,omitempty"`
}

type ListsReportPayload struct {
	AddBlacklist         []string `json:"add_blacklist,omitempty"`
	RemoveBlacklist      []string `json:"remove_blacklist,omitempty"`
	AddForceTest         []string `json:"add_force_test,omitempty"`
	RemoveForceTest      []string `json:"remove_force_test,omitempty"`
	AddExempt            []string `json:"add_exempt,omitempty"`
	RemoveExempt         []string `json:"remove_exempt,omitempty"`
	MoveToForceTest      []string           `json:"move_to_force_test,omitempty"`
	RecoveredSpeeds      map[string]float64 `json:"recovered_speeds,omitempty"`
	EvictExempt          []string           `json:"evict_exempt,omitempty"`
	MinMBps              float64            `json:"min_mbps,omitempty"`
	Manual               bool               `json:"manual,omitempty"`
	Snapshot             bool     `json:"snapshot,omitempty"`
	LastBlacklistResetAt int64    `json:"last_blacklist_reset_at,omitempty"`
	LastForceTestResetAt int64    `json:"last_force_test_reset_at,omitempty"`
	LastExemptResetAt    int64    `json:"last_exempt_reset_at,omitempty"`
}

type IPSourcesRequestPayload struct {
	Profiles []string `json:"profiles"`
}
