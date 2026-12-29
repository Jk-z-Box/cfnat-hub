package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

const (
	listTypeBlacklist = hubproto.ListBlacklist
	listTypeForceTest = hubproto.ListForceTest
	listTypeExempt    = hubproto.ListExempt
	listTypeDeleted   = "deleted" // legacy v1.0.0 migration only

	rateLimitMaxFails = 5
	rateLimitBlockDur = 15 * time.Minute

	recentDeleteTTL       = 7 * 24 * time.Hour
	recentDeleteMaxCount  = 2000
	defaultBlacklistQuorum = 1
	defaultRecoverCooldown = 60 // minutes
)

type OneTimeCode struct {
	ID        string     `json:"id"`
	Code      string     `json:"code"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	Used      bool       `json:"used"`
	UsedBy    string     `json:"used_by,omitempty"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
}

type HubAuthConfig struct {
	FixedEnabled           bool          `json:"fixed_enabled"`
	FixedPasscode          string        `json:"fixed_passcode"`
	TOTPEnabled            bool          `json:"totp_enabled"`
	TOTPSecret             string        `json:"totp_secret"`
	TOTPVerified           bool          `json:"totp_verified"`
	TOTPPendingSecret      string        `json:"totp_pending_secret,omitempty"`
	OneTimeCodes           []OneTimeCode `json:"one_time_codes"`
	ConflictPolicy         string        `json:"conflict_policy"`
	BlacklistQuorum        int           `json:"blacklist_quorum"`
	RecoverCooldownMinutes int           `json:"recover_cooldown_minutes"`
}

type NodeRecord struct {
	NodeID               string        `json:"node_id"`
	DeviceName           string        `json:"device_name"`
	Region               region.Region `json:"region"`
	Token                string        `json:"token"`
	ConnMode             string        `json:"conn_mode"`
	RemoteIP             string        `json:"remote_ip"`
	Version              string        `json:"version"`
	Arch                 string        `json:"arch,omitempty"`
	InitSystem           string        `json:"init_system,omitempty"`
	OTAReady             bool          `json:"ota_ready,omitempty"`
	HostIPv6Ready        *bool         `json:"host_ipv6_ready,omitempty"`
	MinMBps              float64                                `json:"min_mbps,omitempty"`
	SpeedMode            string                                 `json:"speed_mode,omitempty"`
	SpeedStreams         int                                    `json:"speed_streams,omitempty"`
	ChannelMeta          map[string]hubproto.ChannelProfileMeta `json:"channel_meta,omitempty"`
	UpdateTaskID         string        `json:"update_task_id,omitempty"`
	UpdateTargetVersion  string        `json:"update_target_version,omitempty"`
	UpdateStage          string        `json:"update_stage,omitempty"`
	UpdateMessage        string        `json:"update_message,omitempty"`
	UpdateUpdatedAt      time.Time     `json:"update_updated_at,omitempty"`
	UpdateRetryAttempt   int           `json:"update_retry_attempt,omitempty"`
	UpdateRetryMax       int           `json:"update_retry_max,omitempty"`
	UpdateRetryState     string        `json:"update_retry_state,omitempty"`
	Capabilities         []string      `json:"capabilities,omitempty"`
	AllowRegionConfig    *bool             `json:"allow_region_config,omitempty"`
	RegionPolicyVersion  int64             `json:"region_policy_version,omitempty"`
	RegionPolicyError    string            `json:"region_policy_error,omitempty"`
	RegionPolicyVersions map[string]int64  `json:"region_policy_versions,omitempty"`
	RegionPolicyErrors   map[string]string `json:"region_policy_errors,omitempty"`
	Enabled              bool          `json:"enabled"`
	AllowUpload          bool          `json:"allow_upload"`
	AllowDownload        bool          `json:"allow_download"`
	AllowIPSources       bool          `json:"allow_ip_sources"`
	SubscribedProfiles   []string      `json:"subscribed_profiles,omitempty"`
	Note                 string        `json:"note,omitempty"`
	CreatedAt            time.Time     `json:"created_at"`
	LastSeenAt           time.Time     `json:"last_seen_at"`
	ContributedBlacklist int           `json:"contributed_blacklist"`
	ContributedForceTest int           `json:"contributed_force_test"`
	ContributedExempt    int           `json:"contributed_exempt"`
}

func (n *NodeRecord) RegionConfigAllowed() bool {
	if n == nil || n.AllowRegionConfig == nil {
		return true
	}
	return *n.AllowRegionConfig
}

func (n *NodeRecord) HasCapability(cap string) bool {
	if n == nil {
		return false
	}
	return slices.Contains(n.Capabilities, cap)
}

type RegionIPEntry struct {
	IP           string    `json:"ip"`
	ListType     string    `json:"list_type"` // "blacklist" | "force_test" | "exempt"
	UpdatedAt    time.Time `json:"updated_at"`
	LastSource   string    `json:"last_source,omitempty"`
	RequiredMBps float64   `json:"required_mbps,omitempty"`
	Locked       bool      `json:"locked,omitempty"`
	// Legacy v1.0.0 read compatibility only.
	Sources []string `json:"sources,omitempty"`
	Manual  bool     `json:"manual,omitempty"`
}

type RegionGroup struct {
	Region           region.Region             `json:"region"`
	Version          int64                     `json:"version"`
	UpdatedAt        time.Time                 `json:"updated_at"`
	Entries          map[string]*RegionIPEntry `json:"entries"`
	RecentDeletes    map[string]time.Time      `json:"recent_deletes,omitempty"`
	BlacklistVotes   map[string][]string       `json:"blacklist_votes,omitempty"`
	BlacklistResetAt time.Time                 `json:"blacklist_reset_at,omitempty"`
	ForceTestResetAt time.Time                 `json:"force_test_reset_at,omitempty"`
	ExemptResetAt    time.Time                 `json:"exempt_reset_at,omitempty"`
	Policy           *hubproto.RegionNodePolicy `json:"policy,omitempty"`
}

type rateLimitEntry struct {
	Fails        int
	BlockedUntil time.Time
}

type hubStore struct {
	mu              sync.Mutex
	dataDir         string
	auth            HubAuthConfig
	nodes           map[string]*NodeRecord
	regions         map[string]*RegionGroup
	rateLimiter     map[string]*rateLimitEntry
	lastNodesSaveAt time.Time
	nowFn           func() time.Time
}

func newHubStore(dataDir string) *hubStore {
	hs := &hubStore{
		dataDir:     dataDir,
		nodes:       make(map[string]*NodeRecord),
		regions:     make(map[string]*RegionGroup),
		rateLimiter: make(map[string]*rateLimitEntry),
		nowFn:       time.Now,
	}
	hs.auth = HubAuthConfig{
		ConflictPolicy:         hubproto.PolicyBlacklistFirst,
		BlacklistQuorum:        defaultBlacklistQuorum,
		RecoverCooldownMinutes: defaultRecoverCooldown,
	}
	_ = hs.reload()
	return hs
}

func (h *hubStore) authPath() string    { return filepath.Join(h.dataDir, "hub_auth.json") }
func (h *hubStore) nodesPath() string   { return filepath.Join(h.dataDir, "hub_nodes.json") }
func (h *hubStore) regionsPath() string { return filepath.Join(h.dataDir, "hub_regions.json") }

func (h *hubStore) now() time.Time {
	if h.nowFn != nil {
		return h.nowFn()
	}
	return time.Now()
}

func clampAuthConfig(a *HubAuthConfig) {
	a.ConflictPolicy = hubproto.NormalizeConflictPolicy(a.ConflictPolicy)
	if a.BlacklistQuorum < 1 {
		a.BlacklistQuorum = 1
	}
	if a.BlacklistQuorum > 10 {
		a.BlacklistQuorum = 10
	}
	if a.RecoverCooldownMinutes < 0 {
		a.RecoverCooldownMinutes = 0
	}
	if a.RecoverCooldownMinutes > 10080 {
		a.RecoverCooldownMinutes = 10080
	}
}

func ensureGroupMaps(g *RegionGroup) {
	if g.Entries == nil {
		g.Entries = make(map[string]*RegionIPEntry)
	}
	if g.RecentDeletes == nil {
		g.RecentDeletes = make(map[string]time.Time)
	}
	if g.BlacklistVotes == nil {
		g.BlacklistVotes = make(map[string][]string)
	}
}

func (h *hubStore) reload() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if data, err := os.ReadFile(h.authPath()); err == nil {
		a := HubAuthConfig{
			ConflictPolicy:         hubproto.PolicyBlacklistFirst,
			BlacklistQuorum:        defaultBlacklistQuorum,
			RecoverCooldownMinutes: defaultRecoverCooldown,
		}
		if json.Unmarshal(data, &a) == nil {
			clampAuthConfig(&a)
			h.auth = a
		}
	}
	if data, err := os.ReadFile(h.nodesPath()); err == nil {
		var n map[string]*NodeRecord
		if json.Unmarshal(data, &n) == nil && n != nil {
			h.nodes = n
		}
	}
	if data, err := os.ReadFile(h.regionsPath()); err == nil {
		var r map[string]*RegionGroup
		if json.Unmarshal(data, &r) == nil && r != nil {
			for k, g := range r {
				ensureGroupMaps(g)
				// Migrate legacy v1.0.0 entries seamlessly.
				for ip, e := range g.Entries {
					if e == nil {
						delete(g.Entries, ip)
						continue
					}
					if e.ListType == listTypeDeleted {
						g.RecentDeletes[ip] = e.UpdatedAt
						delete(g.Entries, ip)
						continue
					}
					if e.LastSource == "" && len(e.Sources) > 0 {
						e.LastSource = e.Sources[len(e.Sources)-1]
					}
					// Clear legacy sticky fields so v1.1.0 explicit lock governs cleanly.
					e.Sources = nil
					e.Manual = false
				}
				h.pruneRecentDeletesLocked(g)
				r[k] = g
			}
			h.regions = r
		}
	}
	return nil
}

func (h *hubStore) pruneRecentDeletesLocked(g *RegionGroup) {
	if len(g.RecentDeletes) == 0 {
		return
	}
	cutoff := h.now().Add(-recentDeleteTTL)
	for ip, ts := range g.RecentDeletes {
		if ts.Before(cutoff) {
			delete(g.RecentDeletes, ip)
		}
	}
	if len(g.RecentDeletes) > recentDeleteMaxCount {
		type kv struct {
			ip string
			ts time.Time
		}
		items := make([]kv, 0, len(g.RecentDeletes))
		for ip, ts := range g.RecentDeletes {
			items = append(items, kv{ip: ip, ts: ts})
		}
		sort.Slice(items, func(i, j int) bool { return items[i].ts.After(items[j].ts) })
		keep := make(map[string]time.Time, recentDeleteMaxCount)
		for i := 0; i < recentDeleteMaxCount; i++ {
			keep[items[i].ip] = items[i].ts
		}
		g.RecentDeletes = keep
	}
}

func (h *hubStore) saveAuthLocked() error    { return writeJSONAtomic(h.authPath(), h.auth) }
func (h *hubStore) saveNodesLocked() error {
	h.lastNodesSaveAt = h.now()
	return writeJSONAtomic(h.nodesPath(), h.nodes)
}
func (h *hubStore) saveRegionsLocked() error { return writeJSONAtomic(h.regionsPath(), h.regions) }

func generateRandomCode(alphabet string, length int) string {
	var b strings.Builder
	b.Grow(length)
	max := big.NewInt(int64(len(alphabet)))
	for i := 0; i < length; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			b.WriteByte(alphabet[i%len(alphabet)])
			continue
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String()
}

func GenerateFixedPasscode() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	return generateRandomCode(alpha, 16)
}

func GenerateOneTimeCodeString() string {
	const alpha = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	raw := generateRandomCode(alpha, 8)
	return "OTP-" + raw[:4] + "-" + raw[4:]
}

func (h *hubStore) getAuth() HubAuthConfig {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := h.auth
	clampAuthConfig(&cp)
	cp.OneTimeCodes = append([]OneTimeCode(nil), h.auth.OneTimeCodes...)
	return cp
}

func (h *hubStore) pruneExpiredOTPLocked(now time.Time) {
	kept := make([]OneTimeCode, 0, len(h.auth.OneTimeCodes))
	for _, c := range h.auth.OneTimeCodes {
		if !c.Used && now.After(c.ExpiresAt.Add(time.Hour)) {
			continue
		}
		if c.Used && c.UsedAt != nil && now.After(c.UsedAt.Add(24*time.Hour)) {
			continue
		}
		kept = append(kept, c)
	}
	if len(kept) > 50 {
		kept = kept[len(kept)-50:]
	}
	h.auth.OneTimeCodes = kept
}

func (h *hubStore) saveFixedPasscode(enabled bool, passcode string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auth.FixedEnabled = enabled
	h.auth.FixedPasscode = strings.TrimSpace(passcode)
	return h.saveAuthLocked()
}

func (h *hubStore) setConflictPolicy(policy string) (string, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auth.ConflictPolicy = hubproto.NormalizeConflictPolicy(policy)
	clampAuthConfig(&h.auth)
	for _, g := range h.regions {
		h.enforceCIDRExclusivityLocked(g, h.auth.ConflictPolicy)
		g.Version++
		g.UpdatedAt = h.now()
	}
	if err := h.saveRegionsLocked(); err != nil {
		return h.auth.ConflictPolicy, err
	}
	return h.auth.ConflictPolicy, h.saveAuthLocked()
}

func (h *hubStore) setListSettings(policy string, quorum, cooldownMins int) (HubAuthConfig, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auth.ConflictPolicy = hubproto.NormalizeConflictPolicy(policy)
	h.auth.BlacklistQuorum = quorum
	h.auth.RecoverCooldownMinutes = cooldownMins
	clampAuthConfig(&h.auth)
	for _, g := range h.regions {
		h.enforceCIDRExclusivityLocked(g, h.auth.ConflictPolicy)
		g.Version++
		g.UpdatedAt = h.now()
	}
	if err := h.saveRegionsLocked(); err != nil {
		return h.auth, err
	}
	return h.auth, h.saveAuthLocked()
}

func (h *hubStore) startTOTPPending() (string, error) {
	secret, err := GenerateTOTPSecret()
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auth.TOTPPendingSecret = secret
	return secret, h.saveAuthLocked()
}

func (h *hubStore) confirmTOTP(code string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.auth.TOTPPendingSecret == "" {
		return errors.New("请先点击生成绑定二维码。")
	}
	if !VerifyTOTP(h.auth.TOTPPendingSecret, code, h.now()) {
		return errors.New("验证码不正确，请检查手机时间是否准确后重试。")
	}
	h.auth.TOTPSecret = h.auth.TOTPPendingSecret
	h.auth.TOTPPendingSecret = ""
	h.auth.TOTPVerified = true
	h.auth.TOTPEnabled = true
	return h.saveAuthLocked()
}

func (h *hubStore) setTOTPEnabled(enabled bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if enabled && !h.auth.TOTPVerified {
		return errors.New("尚未完成 Google Authenticator 绑定验证。")
	}
	h.auth.TOTPEnabled = enabled
	return h.saveAuthLocked()
}

func (h *hubStore) resetTOTP() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.auth.TOTPEnabled = false
	h.auth.TOTPVerified = false
	h.auth.TOTPSecret = ""
	h.auth.TOTPPendingSecret = ""
	return h.saveAuthLocked()
}

func (h *hubStore) createOneTimeCode(ttlMinutes int) (OneTimeCode, error) {
	if ttlMinutes < 1 {
		ttlMinutes = 10
	}
	if ttlMinutes > 1440 {
		ttlMinutes = 1440
	}
	id, _ := hubproto.RandomHex(6)
	now := h.now()
	otc := OneTimeCode{
		ID:        id,
		Code:      GenerateOneTimeCodeString(),
		CreatedAt: now,
		ExpiresAt: now.Add(time.Duration(ttlMinutes) * time.Minute),
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.pruneExpiredOTPLocked(now)
	h.auth.OneTimeCodes = append([]OneTimeCode{otc}, h.auth.OneTimeCodes...)
	return otc, h.saveAuthLocked()
}

func (h *hubStore) revokeOneTimeCode(id string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]OneTimeCode, 0, len(h.auth.OneTimeCodes))
	for _, c := range h.auth.OneTimeCodes {
		if c.ID == id {
			continue
		}
		out = append(out, c)
	}
	h.auth.OneTimeCodes = out
	return h.saveAuthLocked()
}

func (h *hubStore) isRateLimited(ip string) (bool, time.Time) {
	if ip == "" {
		return false, time.Time{}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e, ok := h.rateLimiter[ip]
	if !ok {
		return false, time.Time{}
	}
	now := h.now()
	if !e.BlockedUntil.IsZero() && now.Before(e.BlockedUntil) {
		return true, e.BlockedUntil
	}
	if !e.BlockedUntil.IsZero() && !now.Before(e.BlockedUntil) {
		delete(h.rateLimiter, ip)
	}
	return false, time.Time{}
}

func (h *hubStore) recordAuthFail(ip string) {
	if ip == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	e := h.rateLimiter[ip]
	if e == nil {
		e = &rateLimitEntry{}
		h.rateLimiter[ip] = e
	}
	e.Fails++
	if e.Fails >= rateLimitMaxFails {
		e.BlockedUntil = h.now().Add(rateLimitBlockDur)
		e.Fails = 0
	}
}

func (h *hubStore) recordAuthSuccess(ip string) {
	if ip == "" {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.rateLimiter, ip)
}

func (h *hubStore) verifyPairHMAC(nodeID, nonce, authHMAC, deviceName string) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	if h.auth.FixedEnabled && strings.TrimSpace(h.auth.FixedPasscode) != "" {
		if hubproto.VerifyAuthHMAC(h.auth.FixedPasscode, nonce, nodeID, authHMAC) {
			return "fixed"
		}
	}
	if h.auth.TOTPEnabled && h.auth.TOTPVerified && h.auth.TOTPSecret != "" {
		for _, code := range ActiveTOTPCodes(h.auth.TOTPSecret, now) {
			if hubproto.VerifyAuthHMAC(code, nonce, nodeID, authHMAC) {
				return "totp"
			}
		}
	}
	for i := range h.auth.OneTimeCodes {
		c := &h.auth.OneTimeCodes[i]
		if c.Used || now.After(c.ExpiresAt) {
			continue
		}
		if hubproto.VerifyAuthHMAC(c.Code, nonce, nodeID, authHMAC) {
			c.Used = true
			if deviceName != "" {
				c.UsedBy = deviceName
			} else {
				c.UsedBy = nodeID
			}
			ts := now
			c.UsedAt = &ts
			_ = h.saveAuthLocked()
			return "onetime"
		}
	}
	return ""
}

func (h *hubStore) registerOrUpdateNode(nodeID, deviceName string, reg region.Region, connMode, remoteIP, version string, subscribed []string) (*NodeRecord, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	reg = reg.Normalize()
	if strings.TrimSpace(deviceName) == "" {
		deviceName = "node-" + nodeID
		if len(nodeID) > 6 {
			deviceName = "node-" + nodeID[:6]
		}
	}
	n := h.nodes[nodeID]
	if n == nil {
		tok, err := hubproto.RandomHex(24)
		if err != nil {
			return nil, err
		}
		n = &NodeRecord{
			NodeID:             nodeID,
			DeviceName:         deviceName,
			Region:             reg,
			Token:              tok,
			ConnMode:           connMode,
			RemoteIP:           remoteIP,
			Version:            version,
			Enabled:            true,
			AllowUpload:        true,
			AllowDownload:      true,
			AllowIPSources:     true,
			SubscribedProfiles: dedupStrings(subscribed),
			CreatedAt:          now,
			LastSeenAt:         now,
		}
		h.nodes[nodeID] = n
	} else {
		oldKey := n.Region.Key()
		if n.Token == "" {
			tok, err := hubproto.RandomHex(24)
			if err != nil {
				return nil, err
			}
			n.Token = tok
		}
		n.DeviceName = deviceName
		n.Region = reg
		n.ConnMode = connMode
		n.RemoteIP = remoteIP
		n.Version = version
		n.SubscribedProfiles = dedupStrings(subscribed)
		n.LastSeenAt = now
		if oldKey != "" && oldKey != reg.Key() {
			h.removeNodeVotesLocked(oldKey, nodeID)
		}
	}
	if err := h.saveNodesLocked(); err != nil {
		return nil, err
	}
	cp := *n
	return &cp, nil
}

func (h *hubStore) getNode(nodeID string) (*NodeRecord, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[nodeID]
	if !ok {
		return nil, false
	}
	cp := *n
	cp.SubscribedProfiles = append([]string(nil), n.SubscribedProfiles...)
	return &cp, true
}

func (h *hubStore) listNodes() []*NodeRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]*NodeRecord, 0, len(h.nodes))
	for _, n := range h.nodes {
		cp := *n
		cp.SubscribedProfiles = append([]string(nil), n.SubscribedProfiles...)
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].LastSeenAt.After(out[j].LastSeenAt)
	})
	return out
}

func (h *hubStore) updateNode(nodeID string, fn func(*NodeRecord)) (*NodeRecord, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[nodeID]
	if !ok {
		return nil, errors.New("节点不存在。")
	}
	oldKey := n.Region.Key()
	fn(n)
	if newKey := n.Region.Key(); oldKey != "" && oldKey != newKey {
		h.removeNodeVotesLocked(oldKey, nodeID)
	}
	if err := h.saveNodesLocked(); err != nil {
		return nil, err
	}
	cp := *n
	cp.SubscribedProfiles = append([]string(nil), n.SubscribedProfiles...)
	return &cp, nil
}

func (h *hubStore) deleteNode(nodeID string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := h.nodes[nodeID]; n != nil && n.Region.IsSet() {
		h.removeNodeVotesLocked(n.Region.Key(), nodeID)
	}
	delete(h.nodes, nodeID)
	return h.saveNodesLocked()
}

func (h *hubStore) removeNodeVotesLocked(regionKey, nodeID string) {
	baseKey, _ := hubproto.SplitRegionProviderKey(regionKey)
	changed := false
	for _, ch := range hubproto.AllProviders {
		rk := hubproto.RegionProviderKey(baseKey, ch)
		g := h.regions[rk]
		if g == nil || len(g.BlacklistVotes) == 0 {
			continue
		}
		for ip, voters := range g.BlacklistVotes {
			filtered := voters[:0]
			for _, v := range voters {
				if v != nodeID {
					filtered = append(filtered, v)
				}
			}
			if len(filtered) != len(voters) {
				changed = true
			}
			if len(filtered) == 0 {
				delete(g.BlacklistVotes, ip)
			} else {
				g.BlacklistVotes[ip] = filtered
			}
		}
	}
	if changed {
		_ = h.saveRegionsLocked()
	}
}

func (h *hubStore) countNodesInRegionLocked(regionKey string) int {
	baseKey, _ := hubproto.SplitRegionProviderKey(regionKey)
	cnt := 0
	for _, n := range h.nodes {
		if n.Enabled && n.AllowUpload && n.Region.IsSet() && n.Region.Key() == baseKey {
			cnt++
		}
	}
	return cnt
}

func (h *hubStore) hasRegionKey(regionKey string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.regions[regionKey]
	return ok
}

func (h *hubStore) touchNodeLastSeen(nodeID, remoteIP, connMode, version string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[nodeID]
	if !ok {
		return
	}
	now := h.now()
	metaChanged := false
	n.LastSeenAt = now
	if remoteIP != "" && n.RemoteIP != remoteIP {
		n.RemoteIP = remoteIP
		metaChanged = true
	}
	if connMode != "" && n.ConnMode != connMode {
		n.ConnMode = connMode
		metaChanged = true
	}
	if version != "" && n.Version != version {
		n.Version = version
		metaChanged = true
	}
	if metaChanged || h.lastNodesSaveAt.IsZero() || now.Sub(h.lastNodesSaveAt) >= 30*time.Second {
		_ = h.saveNodesLocked()
	}
}

func normalizeIPOrCIDR(raw string) string {
	return hubproto.NormalizeIPOrCIDR(raw)
}

func dedupStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func addVoter(voters []string, nodeID string) []string {
	if nodeID == "" || slices.Contains(voters, nodeID) {
		return voters
	}
	return append(voters, nodeID)
}

// enforceCIDRExclusivityLocked removes unlocked lower-priority entries covered by higher-priority CIDRs.
func (h *hubStore) enforceCIDRExclusivityLocked(g *RegionGroup, policy string) bool {
	var bl, ft, ex []string
	for _, e := range g.Entries {
		switch e.ListType {
		case listTypeBlacklist:
			bl = append(bl, e.IP)
		case listTypeForceTest:
			ft = append(ft, e.IP)
		case listTypeExempt:
			ex = append(ex, e.IP)
		}
	}
	keepBL, keepFT, keepEX := hubproto.NormalizeExclusiveThreeLists(bl, ft, ex, policy)
	keepMap := make(map[string]string, len(keepBL)+len(keepFT)+len(keepEX))
	for _, ip := range keepBL {
		keepMap[ip] = listTypeBlacklist
	}
	for _, ip := range keepFT {
		keepMap[ip] = listTypeForceTest
	}
	for _, ip := range keepEX {
		keepMap[ip] = listTypeExempt
	}
	changed := false
	for ip, e := range g.Entries {
		if e.Locked {
			continue
		}
		if keepType, ok := keepMap[ip]; !ok || keepType != e.ListType {
			delete(g.Entries, ip)
			changed = true
		}
	}
	return changed
}

// nodeChannelMeta returns per-channel threshold metadata for n.
// For backward compatibility, legacy scalar fields (n.MinMBps / n.SpeedMode / n.SpeedStreams)
// are ONLY used as a fallback for Cloudflare — NEVER borrowed for CloudFront or Gcore!
func nodeChannelMeta(n *NodeRecord, ch string) (hubproto.ChannelProfileMeta, bool) {
	if n == nil {
		return hubproto.ChannelProfileMeta{}, false
	}
	p := hubproto.NormalizeProvider(ch)
	if n.ChannelMeta != nil {
		if m, ok := n.ChannelMeta[p]; ok {
			return m, true
		}
	}
	if p == hubproto.ProviderCloudflare {
		return hubproto.ChannelProfileMeta{
			Enabled:          true,
			SpeedTestEnabled: n.SpeedMode != "" || n.SpeedStreams > 0,
			PostPoolEnabled:  n.MinMBps > 0,
			MinMBps:          n.MinMBps,
			SpeedMode:        n.SpeedMode,
			SpeedStreams:     n.SpeedStreams,
		}, true
	}
	return hubproto.ChannelProfileMeta{}, false
}

func (h *hubStore) maxRegionMinMBpsLocked(regionKey string) float64 {
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	maxVal := 0.0
	for _, n := range h.nodes {
		if !n.Enabled || !n.AllowUpload || !n.Region.IsSet() || n.Region.Key() != baseKey {
			continue
		}
		meta, ok := nodeChannelMeta(n, ch)
		if ok && meta.Enabled && meta.PostPoolEnabled && meta.MinMBps > maxVal {
			maxVal = meta.MinMBps
		}
	}
	return maxVal
}

// regionMinMBpsMismatches reports human-readable warnings per (region, CDN channel) whose
// enabled+uploading nodes with active speedtests disagree on min_mbps, speed_mode, or speed_streams.
func regionMinMBpsMismatches(nodes []*NodeRecord) []string {
	type info struct {
		label   string
		vals    map[string]float64
		modes   map[string]bool
		streams map[int]bool
	}
	byRegCh := make(map[string]*info)
	for _, n := range nodes {
		if !n.Enabled || !n.AllowUpload || !n.Region.IsSet() {
			continue
		}
		for _, ch := range hubproto.AllProviders {
			meta, ok := nodeChannelMeta(n, ch)
			if !ok || !meta.Enabled {
				continue
			}
			if !meta.PostPoolEnabled && !meta.SpeedTestEnabled {
				continue
			}
			k := hubproto.RegionProviderKey(n.Region.Key(), ch)
			it := byRegCh[k]
			if it == nil {
				it = &info{
					label:   "[" + hubproto.ProviderDisplayName(ch) + "] " + n.Region.DisplayLabel(),
					vals:    make(map[string]float64),
					modes:   make(map[string]bool),
					streams: make(map[int]bool),
				}
				byRegCh[k] = it
			}
			if meta.PostPoolEnabled && meta.MinMBps > 0 {
				it.vals[fmtMBps(meta.MinMBps)] = meta.MinMBps
			}
			if m := strings.ToLower(strings.TrimSpace(meta.SpeedMode)); m != "" {
				it.modes[m] = true
			}
			if meta.SpeedStreams > 0 {
				it.streams[meta.SpeedStreams] = true
			}
		}
	}
	keys := sortedKeys(byRegCh)
	var out []string
	for _, k := range keys {
		it := byRegCh[k]
		var diffs []string
		if len(it.vals) > 1 {
			diffs = append(diffs, "门槛 "+strings.Join(sortedKeys(it.vals), " / "))
		}
		if len(it.modes) > 1 {
			ms := sortedKeys(it.modes)
			for i := range ms {
				ms[i] = strings.ToUpper(ms[i])
			}
			diffs = append(diffs, "模式 "+strings.Join(ms, " / "))
		}
		if len(it.streams) > 1 {
			var ss []string
			for s := range it.streams {
				ss = append(ss, strconv.Itoa(s)+"流")
			}
			sort.Strings(ss)
			diffs = append(diffs, "并发流 "+strings.Join(ss, " / "))
		}
		if len(diffs) > 0 {
			out = append(out, it.label+"："+strings.Join(diffs, "，"))
		}
	}
	return out
}

func fmtMBps(v float64) string {
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(v, 'f', 2, 64), "0"), ".") + " MB/s"
}

// applyNodeListsReport applies a node's 3-list delta/snapshot report into its region group.
// Returns changed=true to broadcast to the whole region, or pushBack=true to re-align the sender
// when an automated recovery was rejected by the speed-threshold gate or cooldown.
func (h *hubStore) applyNodeListsReport(nodeID string, reg region.Region, report hubproto.ListsReportPayload) (string, bool, bool, error) {
	reg = reg.Normalize()
	if !reg.IsSet() {
		return "", false, false, nil
	}
	ch := hubproto.NormalizeProvider(report.Channel)
	key := hubproto.RegionProviderKey(reg.Key(), ch)

	h.mu.Lock()
	defer h.mu.Unlock()

	g := h.regions[key]
	if g == nil {
		g = &RegionGroup{
			Region:    reg,
			UpdatedAt: h.now(),
		}
		h.regions[key] = g
	}
	ensureGroupMaps(g)
	h.pruneRecentDeletesLocked(g)
	policy := hubproto.NormalizeConflictPolicy(h.auth.ConflictPolicy)
	now := h.now()
	recoverCooldown := time.Duration(h.auth.RecoverCooldownMinutes) * time.Minute
	regionNodes := h.countNodesInRegionLocked(key)
	effQuorum := h.auth.BlacklistQuorum
	if effQuorum < 1 {
		effQuorum = 1
	}
	if regionNodes > 0 && effQuorum > regionNodes {
		effQuorum = regionNodes
	}
	reportMinMBps := report.MinMBps
	if reportMinMBps <= 0 {
		if n := h.nodes[nodeID]; n != nil {
			if meta, ok := nodeChannelMeta(n, ch); ok && meta.Enabled && meta.PostPoolEnabled {
				reportMinMBps = meta.MinMBps
			}
		}
	}
	maxRegMBps := h.maxRegionMinMBpsLocked(key)

	changed := false
	pushBack := false
	votesDirty := false
	addedBL, addedFT, addedEX := 0, 0, 0

	// Helper: check if snapshot entry is stale because of a recent delete or region reset.
	skipSnapshotFor := func(ip, listType string) bool {
		if !report.Snapshot {
			return false
		}
		if _, deleted := g.RecentDeletes[ip]; deleted {
			return true
		}
		switch listType {
		case listTypeBlacklist:
			return !g.BlacklistResetAt.IsZero() && g.BlacklistResetAt.Unix() > report.LastBlacklistResetAt
		case listTypeForceTest:
			return !g.ForceTestResetAt.IsZero() && g.ForceTestResetAt.Unix() > report.LastForceTestResetAt
		case listTypeExempt:
			return !g.ExemptResetAt.IsZero() && g.ExemptResetAt.Unix() > report.LastExemptResetAt
		}
		return false
	}

	// 1. Explicit removals (node manual delete, exempt cooling eviction, or force_test removal).
	applyRemove := func(rawList []string, fromType string, recordDelete bool) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" {
				continue
			}
			e, ok := g.Entries[ip]
			if !ok {
				if fromType == listTypeBlacklist {
					if _, hasVote := g.BlacklistVotes[ip]; hasVote {
						delete(g.BlacklistVotes, ip)
						votesDirty = true
					}
				}
				continue
			}
			if e.ListType != fromType || e.Locked {
				continue
			}
			delete(g.Entries, ip)
			delete(g.BlacklistVotes, ip)
			if recordDelete {
				g.RecentDeletes[ip] = now
			}
			changed = true
		}
	}

	// 2. Blacklist timed speed-test recovery -> ALWAYS enters force_test (never exempt!).
	applyMoveToForceTest := func(rawList []string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" {
				continue
			}
			e, ok := g.Entries[ip]
			if !ok || e.ListType != listTypeBlacklist {
				continue
			}
			if e.Locked {
				pushBack = true
				continue
			}
			if !report.Manual && e.LastSource != nodeID {
				// Anti-ping-pong cooldown when another node just blacklisted it.
				if recoverCooldown > 0 && now.Sub(e.UpdatedAt) < recoverCooldown {
					pushBack = true
					continue
				}
				// Speed-threshold recovery gate (Plan 1):
				// A lower-threshold node cannot unblock a higher-threshold node's blacklist
				// unless the measured speed meets effective required_mbps.
				if e.RequiredMBps > 0 {
					effReq := e.RequiredMBps
					if maxRegMBps > 0 && maxRegMBps < effReq {
						effReq = maxRegMBps
					}
					if speed, hasSpeed := report.RecoveredSpeeds[ip]; hasSpeed && speed > 0 && speed < effReq {
						pushBack = true
						continue
					}
				}
			}
			e.ListType = listTypeForceTest
			e.RequiredMBps = 0
			e.UpdatedAt = now
			e.LastSource = nodeID
			delete(g.BlacklistVotes, ip)
			delete(g.RecentDeletes, ip)
			addedFT++
			changed = true
		}
	}

	// 3. Additions / transitions with quorum & conflict rules.
	applyAddBlacklist := func(rawList []string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" || skipSnapshotFor(ip, listTypeBlacklist) {
				continue
			}
			e, ok := g.Entries[ip]
			if ok && e.Locked {
				continue
			}
			if ok && e.ListType == listTypeBlacklist {
				if reportMinMBps > e.RequiredMBps {
					e.RequiredMBps = reportMinMBps
					votesDirty = true
				}
				continue
			}
			if ok && e.ListType == listTypeExempt && policy == hubproto.PolicyExemptFirst && !report.Manual {
				continue
			}
			// Multi-node quorum gate for automated (non-manual, non-snapshot) blacklist reports.
			if !report.Manual && !report.Snapshot && effQuorum > 1 {
				voters := addVoter(g.BlacklistVotes[ip], nodeID)
				if len(voters) < effQuorum {
					g.BlacklistVotes[ip] = voters
					votesDirty = true
					continue
				}
			}
			reqMBps := reportMinMBps
			if ok && e.RequiredMBps > reqMBps && !report.Manual {
				reqMBps = e.RequiredMBps
			}
			g.Entries[ip] = &RegionIPEntry{
				IP:           ip,
				ListType:     listTypeBlacklist,
				UpdatedAt:    now,
				LastSource:   nodeID,
				RequiredMBps: reqMBps,
			}
			delete(g.BlacklistVotes, ip)
			delete(g.RecentDeletes, ip)
			addedBL++
			changed = true
		}
	}

	applyAddForceTest := func(rawList []string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" || skipSnapshotFor(ip, listTypeForceTest) {
				continue
			}
			e, ok := g.Entries[ip]
			if ok && e.Locked {
				continue
			}
			if ok && e.ListType == listTypeForceTest {
				continue
			}
			if ok && e.ListType == listTypeBlacklist && policy == hubproto.PolicyBlacklistFirst && !report.Manual {
				continue
			}
			g.Entries[ip] = &RegionIPEntry{
				IP:         ip,
				ListType:   listTypeForceTest,
				UpdatedAt:  now,
				LastSource: nodeID,
			}
			delete(g.BlacklistVotes, ip)
			delete(g.RecentDeletes, ip)
			addedFT++
			changed = true
		}
	}

	applyAddExempt := func(rawList []string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" || skipSnapshotFor(ip, listTypeExempt) {
				continue
			}
			e, ok := g.Entries[ip]
			if ok && e.Locked {
				continue
			}
			if ok && e.ListType == listTypeExempt {
				continue
			}
			// Crucial original cfnat-linux invariant: under blacklist_first (default),
			// automated exempt reports NEVER override blacklist OR force_test!
			if ok && !report.Manual && policy == hubproto.PolicyBlacklistFirst {
				if e.ListType == listTypeBlacklist || e.ListType == listTypeForceTest {
					continue
				}
			}
			g.Entries[ip] = &RegionIPEntry{
				IP:         ip,
				ListType:   listTypeExempt,
				UpdatedAt:  now,
				LastSource: nodeID,
			}
			delete(g.BlacklistVotes, ip)
			delete(g.RecentDeletes, ip)
			addedEX++
			changed = true
		}
	}

	applyRemove(report.RemoveBlacklist, listTypeBlacklist, report.Manual)
	applyRemove(report.RemoveForceTest, listTypeForceTest, report.Manual)
	applyRemove(report.RemoveExempt, listTypeExempt, report.Manual)
	applyRemove(report.EvictExempt, listTypeExempt, true)
	applyMoveToForceTest(report.MoveToForceTest)
	applyAddBlacklist(report.AddBlacklist)
	applyAddForceTest(report.AddForceTest)
	applyAddExempt(report.AddExempt)

	if changed && h.enforceCIDRExclusivityLocked(g, policy) {
		changed = true
	}

	if addedBL > 0 || addedFT > 0 || addedEX > 0 {
		if n := h.nodes[nodeID]; n != nil {
			n.ContributedBlacklist += addedBL
			n.ContributedForceTest += addedFT
			n.ContributedExempt += addedEX
			_ = h.saveNodesLocked()
		}
	}
	if changed {
		g.Version++
		g.UpdatedAt = now
		if err := h.saveRegionsLocked(); err != nil {
			return key, false, pushBack, err
		}
		return key, true, false, nil
	}
	if votesDirty {
		_ = h.saveRegionsLocked()
	}
	return key, false, pushBack, nil
}

// manualAddIPs adds/moves IPs from admin panel (unlocked by default so future lifecycle updates work).
func (h *hubStore) manualAddIPs(regionKey, listType string, rawIPs []string) (int, error) {
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	reg := region.ParseKey(baseKey)
	if !reg.IsSet() {
		return 0, errors.New("无效的地区分组。")
	}
	if listType != listTypeBlacklist && listType != listTypeForceTest && listType != listTypeExempt {
		return 0, errors.New("无效的名单类型。")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := hubproto.RegionProviderKey(reg.Key(), ch)
	g := h.regions[key]
	if g == nil {
		g = &RegionGroup{Region: reg}
		h.regions[key] = g
	}
	ensureGroupMaps(g)
	now := h.now()
	count := 0
	for _, raw := range rawIPs {
		ip := normalizeIPOrCIDR(raw)
		if ip == "" {
			continue
		}
		locked := false
		if old := g.Entries[ip]; old != nil {
			locked = old.Locked
		}
		g.Entries[ip] = &RegionIPEntry{
			IP:         ip,
			ListType:   listType,
			UpdatedAt:  now,
			LastSource: "manual",
			Locked:     locked,
		}
		delete(g.RecentDeletes, ip)
		delete(g.BlacklistVotes, ip)
		count++
	}
	if count > 0 {
		h.enforceCIDRExclusivityLocked(g, h.auth.ConflictPolicy)
		g.Version++
		g.UpdatedAt = now
		if err := h.saveRegionsLocked(); err != nil {
			return count, err
		}
	}
	return count, nil
}

func (h *hubStore) manualToggleLock(regionKey, rawIP string) (bool, error) {
	ip := normalizeIPOrCIDR(rawIP)
	if ip == "" {
		return false, errors.New("无效的 IP/CIDR。")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil || g.Entries[ip] == nil {
		return false, errors.New("记录不存在。")
	}
	g.Entries[ip].Locked = !g.Entries[ip].Locked
	g.Entries[ip].UpdatedAt = h.now()
	g.UpdatedAt = h.now()
	if err := h.saveRegionsLocked(); err != nil {
		return false, err
	}
	return g.Entries[ip].Locked, nil
}

// manualDeleteIP removes an IP and records a short-lived delete event (NOT a permanent tombstone).
func (h *hubStore) manualDeleteIP(regionKey, rawIP string) error {
	ip := normalizeIPOrCIDR(rawIP)
	if ip == "" {
		return errors.New("无效的 IP/CIDR。")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil {
		return nil
	}
	ensureGroupMaps(g)
	now := h.now()
	delete(g.Entries, ip)
	delete(g.BlacklistVotes, ip)
	g.RecentDeletes[ip] = now
	h.pruneRecentDeletesLocked(g)
	g.Version++
	g.UpdatedAt = now
	return h.saveRegionsLocked()
}

// manualClearGroup clears entries of listType (or all lists if "") and bumps reset_at watermark.
// When includeLocked is false, manually locked entries are preserved.
// Does NOT write permanent tombstones so nodes can immediately collect fresh data again.
func (h *hubStore) manualClearGroup(regionKey, listType string, includeLocked bool) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil {
		return 0, nil
	}
	cleared := h.clearGroupLocked(g, listType, includeLocked, h.now())
	if err := h.saveRegionsLocked(); err != nil {
		return cleared, err
	}
	return cleared, nil
}

// manualClearAllRegions clears entries across every existing region group while keeping
// each RegionGroup skeleton, bumping Version, and updating all 3 ResetAt watermarks so
// offline nodes do not resurrect cleared entries when they reconnect.
func (h *hubStore) manualClearAllRegions(includeLocked bool) ([]string, int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	keys := sortedKeys(h.regions)
	totalCleared := 0
	clearedRegions := make([]string, 0, len(keys))
	for _, k := range keys {
		g := h.regions[k]
		if g == nil {
			continue
		}
		totalCleared += h.clearGroupLocked(g, "", includeLocked, now)
		clearedRegions = append(clearedRegions, k)
	}
	if len(clearedRegions) > 0 {
		if err := h.saveRegionsLocked(); err != nil {
			return clearedRegions, totalCleared, err
		}
	}
	return clearedRegions, totalCleared, nil
}

func (h *hubStore) clearGroupLocked(g *RegionGroup, listType string, includeLocked bool, now time.Time) int {
	ensureGroupMaps(g)
	cleared := 0
	switch listType {
	case listTypeBlacklist:
		for ip, e := range g.Entries {
			if e.ListType == listTypeBlacklist && (includeLocked || !e.Locked) {
				delete(g.Entries, ip)
				cleared++
			}
		}
		g.BlacklistVotes = make(map[string][]string)
		g.BlacklistResetAt = now
	case listTypeForceTest:
		for ip, e := range g.Entries {
			if e.ListType == listTypeForceTest && (includeLocked || !e.Locked) {
				delete(g.Entries, ip)
				cleared++
			}
		}
		g.ForceTestResetAt = now
	case listTypeExempt:
		for ip, e := range g.Entries {
			if e.ListType == listTypeExempt && (includeLocked || !e.Locked) {
				delete(g.Entries, ip)
				cleared++
			}
		}
		g.ExemptResetAt = now
	default:
		for ip, e := range g.Entries {
			if includeLocked || !e.Locked {
				delete(g.Entries, ip)
				cleared++
			}
		}
		g.BlacklistVotes = make(map[string][]string)
		g.RecentDeletes = make(map[string]time.Time)
		g.BlacklistResetAt = now
		g.ForceTestResetAt = now
		g.ExemptResetAt = now
	}
	g.Version++
	g.UpdatedAt = now
	return cleared
}

func validateRegionNodePolicy(ch string, p *hubproto.RegionNodePolicy) error {
	if p.MaxLatencyMS != nil && (*p.MaxLatencyMS < 20 || *p.MaxLatencyMS > 10000) {
		return errors.New("最大延迟必须在 20–10000 ms 之间。")
	}
	if p.CheckURL != nil && strings.TrimSpace(*p.CheckURL) != "" {
		u, err := url.Parse(strings.TrimSpace(*p.CheckURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return errors.New("可用性检测 URL 必须是有效的 http/https 地址。")
		}
		v := strings.TrimSpace(*p.CheckURL)
		p.CheckURL = &v
	}
	if p.ProbeMode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.ProbeMode))
		if m != "tcp" && m != "http" && m != "icmp" {
			return errors.New("探测模式仅支持 tcp、http 或 icmp。")
		}
		p.ProbeMode = &m
	}
	if p.SpeedMode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.SpeedMode))
		if m != "http" && m != "ws" {
			return errors.New("测速模式仅支持 http 或 ws。")
		}
		p.SpeedMode = &m
	}
	if p.SpeedURL != nil && strings.TrimSpace(*p.SpeedURL) != "" {
		u, err := url.Parse(strings.TrimSpace(*p.SpeedURL))
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && u.Scheme != "ws" && u.Scheme != "wss") || u.Host == "" {
			return errors.New("测速地址 URL 必须是有效的 http/https/ws/wss 地址。")
		}
		v := strings.TrimSpace(*p.SpeedURL)
		p.SpeedURL = &v
	}
	if p.SpeedStreams != nil && (*p.SpeedStreams < 1 || *p.SpeedStreams > 4) {
		return errors.New("并发流数必须在 1–4 之间。")
	}
	if p.SpeedWarmupMS != nil && (*p.SpeedWarmupMS < 0 || *p.SpeedWarmupMS > 10000) {
		return errors.New("跳过慢启动预热必须在 0–10000 ms 之间。")
	}
	if p.SpeedMinMBps != nil && (*p.SpeedMinMBps < 0 || *p.SpeedMinMBps > 10000) {
		return errors.New("初筛测速门槛必须在 0–10000 MB/s 之间。")
	}
	if p.PostPoolMinMBps != nil && (*p.PostPoolMinMBps < 0 || *p.PostPoolMinMBps > 10000) {
		return errors.New("入池后测速门槛必须在 0–10000 MB/s 之间。")
	}
	if p.BlacklistFailThreshold != nil && (*p.BlacklistFailThreshold < 1 || *p.BlacklistFailThreshold > 5) {
		return errors.New("防误杀连续次数必须在 1–5 之间。")
	}
	if p.BlacklistFailWindowHours != nil && (*p.BlacklistFailWindowHours < 0 || *p.BlacklistFailWindowHours > 720) {
		return errors.New("防误杀统计窗口必须在 0–720 小时之间。")
	}
	if p.ExemptMaxLatencyMS != nil && (*p.ExemptMaxLatencyMS < 20 || *p.ExemptMaxLatencyMS > 10000) {
		return errors.New("免测延迟门槛必须在 20–10000 ms 之间。")
	}
	if p.BlacklistRetestIntervalHours != nil && (*p.BlacklistRetestIntervalHours < 1 || *p.BlacklistRetestIntervalHours > 720) {
		return errors.New("黑名单重测间隔必须在 1–720 小时之间。")
	}
	if p.HealthLatencyMultiplier != nil && (*p.HealthLatencyMultiplier < 1.0 || *p.HealthLatencyMultiplier > 3.0) {
		return errors.New("健康延迟宽出倍率必须在 1.0–3.0 之间。")
	}
	if p.ProxyHedgeDelayMS != nil && *p.ProxyHedgeDelayMS != 0 && (*p.ProxyHedgeDelayMS < 50 || *p.ProxyHedgeDelayMS > 1000) {
		return errors.New("抢跑触发延迟必须为 0（自适应）或在 50–1000 ms 之间。")
	}
	if p.ProxyHedgeWidth != nil && (*p.ProxyHedgeWidth < 2 || *p.ProxyHedgeWidth > 4) {
		return errors.New("最大抢跑并发路数必须在 2–4 之间。")
	}
	if p.SpeedMaxBytes != nil && (*p.SpeedMaxBytes < 0 || *p.SpeedMaxBytes > 512<<20) {
		return errors.New("单次测速流量上限必须在 0–512MB 之间。")
	}
	if p.ProxyJitterPenaltyWeight != nil && (*p.ProxyJitterPenaltyWeight < 0 || *p.ProxyJitterPenaltyWeight > 3.0) {
		return errors.New("抖动评分惩罚权重必须在 0.0–3.0 之间。")
	}
	if p.IPSampleMode != nil {
		m := strings.ToLower(strings.TrimSpace(*p.IPSampleMode))
		if m != "per_subnet" && m != "all" && m != "prefix_balanced" {
			return errors.New("网段采样模式仅支持 per_subnet、all 或 prefix_balanced。")
		}
		p.IPSampleMode = &m
	}
	if p.SampleSubnetBits != nil {
		if hubproto.IsIPv6Provider(ch) {
			if *p.SampleSubnetBits < 32 || *p.SampleSubnetBits > 64 {
				return errors.New("IPv6 子网拆分粒度必须在 32–64 之间。")
			}
		} else {
			if *p.SampleSubnetBits < 16 || *p.SampleSubnetBits > 32 {
				return errors.New("子网拆分粒度必须在 16–32 之间。")
			}
		}
	}
	if p.SubnetSampleCount != nil && (*p.SubnetSampleCount < 1 || *p.SubnetSampleCount > 16) {
		return errors.New("每子网抽样 IP 数必须在 1–16 之间。")
	}
	if p.ScanTCPTimeoutMS != nil && *p.ScanTCPTimeoutMS != 0 && (*p.ScanTCPTimeoutMS < 200 || *p.ScanTCPTimeoutMS > 10000) {
		return errors.New("TCP 初筛超时必须为 0（跟随拨号）或在 200–10000 ms 之间。")
	}
	if p.MaxIPsPerSubnet != nil && (*p.MaxIPsPerSubnet < 0 || *p.MaxIPsPerSubnet > 16) {
		return errors.New("单 /24 最多入池数必须在 0–16 之间。")
	}
	if p.ExemptMaxPoolSize != nil && (*p.ExemptMaxPoolSize < 0 || *p.ExemptMaxPoolSize > 1000) {
		return errors.New("免测在池上限必须在 0–1000 之间。")
	}
	if p.ExemptStandbyRefreshInterval != nil {
		raw := strings.TrimSpace(*p.ExemptStandbyRefreshInterval)
		if raw == "" || raw == "0" || raw == "0s" {
			z := "0s"
			p.ExemptStandbyRefreshInterval = &z
		} else {
			dur, err := time.ParseDuration(raw)
			if err != nil {
				return errors.New("免测热备轮巡间隔格式无效，请使用如 15m 或 0s。")
			}
			if dur < 0 || (dur > 0 && (dur < time.Minute || dur > 24*time.Hour)) {
				return errors.New("免测热备轮巡间隔必须为 0s（关闭）或在 1m–24h 之间。")
			}
			norm := dur.String()
			p.ExemptStandbyRefreshInterval = &norm
		}
	}

	// Latency, PoP & availability (+6)
	validateColoList := func(fieldName string, ptr *[]string) error {
		if ptr == nil {
			return nil
		}
		seen := make(map[string]struct{}, len(*ptr))
		out := make([]string, 0, len(*ptr))
		for _, raw := range *ptr {
			code := strings.ToUpper(strings.TrimSpace(raw))
			if code == "" {
				continue
			}
			if !config.IsValidColoForProvider(ch, code) {
				return errors.New(fieldName + " 包含无效机房码: " + code)
			}
			if _, ok := seen[code]; !ok {
				seen[code] = struct{}{}
				out = append(out, code)
			}
		}
		*ptr = out
		return nil
	}
	if err := validateColoList("允许 PoP", p.Colos); err != nil {
		return err
	}
	if err := validateColoList("排除 PoP", p.ExcludeColos); err != nil {
		return err
	}
	if p.Colos != nil && p.ExcludeColos != nil && len(*p.Colos) > 0 && len(*p.ExcludeColos) > 0 {
		exSet := make(map[string]struct{}, len(*p.ExcludeColos))
		for _, c := range *p.ExcludeColos {
			exSet[c] = struct{}{}
		}
		for _, c := range *p.Colos {
			if _, dup := exSet[c]; dup {
				return errors.New("允许 PoP 与排除 PoP 存在冲突机房码: " + c)
			}
		}
	}
	validatePhaseProbe := func(name string, ptr **string) error {
		if *ptr == nil {
			return nil
		}
		m := strings.ToLower(strings.TrimSpace(**ptr))
		if m != "tcp" && m != "http" && m != "icmp" {
			return errors.New(name + " 仅支持 tcp、http 或 icmp。")
		}
		*ptr = &m
		return nil
	}
	if err := validatePhaseProbe("扫描复筛检测方式", &p.ScanProbeMode); err != nil {
		return err
	}
	if err := validatePhaseProbe("健康监控检测方式", &p.HealthProbeMode); err != nil {
		return err
	}
	if err := validatePhaseProbe("冷却恢复检测方式", &p.RecoveryProbeMode); err != nil {
		return err
	}
	if err := validatePhaseProbe("免测延迟检测方式", &p.ExemptProbeMode); err != nil {
		return err
	}
	if p.ExpectedStatus != nil && (*p.ExpectedStatus < 100 || *p.ExpectedStatus > 599) {
		return errors.New("预期 HTTP 状态码必须在 100–599 之间。")
	}

	// Pool sizing, fault-tolerance & scan scheduling (+12)
	if p.PoolSize != nil && (*p.PoolSize < 1 || *p.PoolSize > 1000) {
		return errors.New("池目标数量必须在 1–1000 之间。")
	}
	if p.ValidIPCount != nil && (*p.ValidIPCount < 1 || *p.ValidIPCount > 1000) {
		return errors.New("有效 IP 目标数必须在 1–1000 之间。")
	}
	if p.MinHealthyCount != nil && (*p.MinHealthyCount < 1 || *p.MinHealthyCount > 1000) {
		return errors.New("最小健康 IP 数必须在 1–1000 之间。")
	}
	if p.PoolSize != nil && p.MinHealthyCount != nil && *p.MinHealthyCount > *p.PoolSize {
		return errors.New("最小健康 IP 数不能大于池目标数量。")
	}
	if p.DialTimeoutMS != nil && (*p.DialTimeoutMS < 200 || *p.DialTimeoutMS > 30000) {
		return errors.New("拨号超时必须在 200–30000 ms 之间。")
	}
	if p.MaxCandidates != nil && (*p.MaxCandidates < 1 || *p.MaxCandidates > 200000) {
		return errors.New("TCP 初筛最大值必须在 1–200000 之间。")
	}
	if p.LatencyMonitorIntervalSec != nil && (*p.LatencyMonitorIntervalSec < 1 || *p.LatencyMonitorIntervalSec > 300) {
		return errors.New("延迟监控间隔必须在 1–300 秒之间。")
	}
	validateDurRange := func(name string, ptr **string, minD, maxD time.Duration) error {
		if *ptr == nil {
			return nil
		}
		raw := strings.TrimSpace(**ptr)
		dur, err := time.ParseDuration(raw)
		if err != nil {
			return errors.New(name + " 格式无效，请使用 Go 时长格式（如 60s、5m、6h）。")
		}
		if dur < minD || dur > maxD {
			return errors.New(name + " 必须在 " + minD.String() + "–" + maxD.String() + " 之间。")
		}
		norm := dur.String()
		*ptr = &norm
		return nil
	}
	if err := validateDurRange("定期扫描间隔", &p.ScanInterval, time.Minute, 168*time.Hour); err != nil {
		return err
	}
	if err := validateDurRange("健康检查间隔", &p.HealthInterval, 5*time.Second, time.Hour); err != nil {
		return err
	}
	if p.HealthFailures != nil && (*p.HealthFailures < 1 || *p.HealthFailures > 20) {
		return errors.New("连续失败进冷却次数必须在 1–20 之间。")
	}
	if err := validateDurRange("冷却时长", &p.RecoveryCooldown, 10*time.Second, 24*time.Hour); err != nil {
		return err
	}
	if p.RecoverySuccesses != nil && (*p.RecoverySuccesses < 1 || *p.RecoverySuccesses > 10) {
		return errors.New("恢复连续成功次数必须在 1–10 之间。")
	}

	// Concurrency controls (+9)
	if p.Concurrency != nil && (*p.Concurrency < 1 || *p.Concurrency > 1000) {
		return errors.New("TCP 总并发数必须在 1–1000 之间。")
	}
	if p.ScanProbeConcurrency != nil && (*p.ScanProbeConcurrency < 1 || *p.ScanProbeConcurrency > 200) {
		return errors.New("扫描复筛并发必须在 1–200 之间。")
	}
	if p.HealthConcurrency != nil && (*p.HealthConcurrency < 1 || *p.HealthConcurrency > 200) {
		return errors.New("健康检查并发必须在 1–200 之间。")
	}
	if p.RecoveryConcurrency != nil && (*p.RecoveryConcurrency < 1 || *p.RecoveryConcurrency > 200) {
		return errors.New("冷却恢复并发必须在 1–200 之间。")
	}
	if p.ExemptLatencyConcurrency != nil && (*p.ExemptLatencyConcurrency < 1 || *p.ExemptLatencyConcurrency > 200) {
		return errors.New("免测延迟筛选并发必须在 1–200 之间。")
	}
	if p.SpeedTestConcurrency != nil && (*p.SpeedTestConcurrency < 1 || *p.SpeedTestConcurrency > 16) {
		return errors.New("初筛下载测速并发必须在 1–16 之间。")
	}
	if p.BlacklistRetestConcurrency != nil && (*p.BlacklistRetestConcurrency < 1 || *p.BlacklistRetestConcurrency > 16) {
		return errors.New("黑名单重测并发必须在 1–16 之间。")
	}

	// Speed test durations & batch caps (+4)
	if p.SpeedTestTimeoutSec != nil && (*p.SpeedTestTimeoutSec < 1 || *p.SpeedTestTimeoutSec > 60) {
		return errors.New("初筛单 IP 测速时长必须在 1–60 秒之间。")
	}
	if p.SpeedTestMaxCandidates != nil && (*p.SpeedTestMaxCandidates < 1 || *p.SpeedTestMaxCandidates > 1000) {
		return errors.New("初筛每批最大候选数必须在 1–1000 之间。")
	}
	if p.PostPoolTimeoutSec != nil && (*p.PostPoolTimeoutSec < 1 || *p.PostPoolTimeoutSec > 60) {
		return errors.New("入池后单 IP 测速时长必须在 1–60 秒之间。")
	}
	if p.BlacklistRetestTimeoutSec != nil && (*p.BlacklistRetestTimeoutSec < 1 || *p.BlacklistRetestTimeoutSec > 60) {
		return errors.New("黑名单重测单 IP 测速时长必须在 1–60 秒之间。")
	}

	// Exempt advanced & cooling eviction (+7)
	if p.ExemptRecoveryWindowHours != nil && (*p.ExemptRecoveryWindowHours < 1 || *p.ExemptRecoveryWindowHours > 720) {
		return errors.New("免测冷却统计窗口必须在 1–720 小时之间。")
	}
	if p.ExemptRecoveryMaxRatio != nil && (*p.ExemptRecoveryMaxRatio < 0 || *p.ExemptRecoveryMaxRatio > 1.0) {
		return errors.New("免测冷却占比门槛必须在 0.0–1.0 之间。")
	}
	if p.ExemptRecoveryMinSamples != nil && (*p.ExemptRecoveryMinSamples < 1 || *p.ExemptRecoveryMinSamples > 10000) {
		return errors.New("免测冷却最小观察样本必须在 1–10000 之间。")
	}
	return nil
}

func (h *hubStore) setRegionPolicy(regionKey string, incoming hubproto.RegionNodePolicy, clearSpeedToken bool) (hubproto.RegionConfigSyncPayload, error) {
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	reg := region.ParseKey(baseKey)
	if !reg.IsSet() {
		return hubproto.RegionConfigSyncPayload{}, errors.New("无效的地区分组。")
	}
	if err := validateRegionNodePolicy(ch, &incoming); err != nil {
		return hubproto.RegionConfigSyncPayload{}, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := hubproto.RegionProviderKey(reg.Key(), ch)
	g := h.regions[key]
	if g == nil {
		g = &RegionGroup{Region: reg}
		h.regions[key] = g
	}
	ensureGroupMaps(g)
	var prevVer int64
	var prevToken *string
	if g.Policy != nil {
		prevVer = g.Policy.Version
		prevToken = g.Policy.SpeedToken
	}
	if clearSpeedToken {
		empty := ""
		incoming.SpeedToken = &empty
	} else if incoming.SpeedToken != nil && strings.TrimSpace(*incoming.SpeedToken) == "" {
		// Preserve previous token when admin leaves the password field blank while keeping token managed.
		if prevToken != nil {
			v := *prevToken
			incoming.SpeedToken = &v
		} else {
			incoming.SpeedToken = nil
		}
	}
	incoming.SpeedTokenSet = incoming.SpeedToken != nil && *incoming.SpeedToken != ""
	incoming.Version = prevVer + 1
	incoming.UpdatedAt = h.now().UTC()
	cp := incoming
	g.Policy = &cp
	if err := h.saveRegionsLocked(); err != nil {
		return hubproto.RegionConfigSyncPayload{}, err
	}
	out := cp
	syncCh := ""
	if ch != hubproto.ProviderCloudflare {
		syncCh = ch
	}
	return hubproto.RegionConfigSyncPayload{
		Channel:   syncCh,
		RegionKey: reg.Key(),
		Policy:    &out,
	}, nil
}

func (h *hubStore) exportRegionConfig(regionKey string) *hubproto.RegionConfigSyncPayload {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil || g.Policy == nil {
		return nil
	}
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	syncCh := ""
	if ch != hubproto.ProviderCloudflare {
		syncCh = ch
	}
	cp := *g.Policy
	cp.SpeedTokenSet = cp.SpeedToken != nil && *cp.SpeedToken != ""
	return &hubproto.RegionConfigSyncPayload{
		Channel:   syncCh,
		RegionKey: baseKey,
		Policy:    &cp,
	}
}

func (h *hubStore) regionManagedFields(regionKey string) []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil || g.Policy == nil {
		return nil
	}
	return g.Policy.ManagedFieldNames()
}

func (h *hubStore) exportRegionLists(regionKey string) hubproto.RegionListsSyncPayload {
	h.mu.Lock()
	defer h.mu.Unlock()
	clampAuthConfig(&h.auth)
	baseKey, ch := hubproto.SplitRegionProviderKey(regionKey)
	syncCh := ""
	if ch != hubproto.ProviderCloudflare {
		syncCh = ch
	}
	payload := hubproto.RegionListsSyncPayload{
		Channel:         syncCh,
		RegionKey:       baseKey,
		ConflictPolicy:  h.auth.ConflictPolicy,
		BlacklistQuorum: h.auth.BlacklistQuorum,
		Blacklist:       []string{},
		ForceTest:       []string{},
		Exempt:          []string{},
	}
	g := h.regions[regionKey]
	if g == nil {
		return payload
	}
	ensureGroupMaps(g)
	h.pruneRecentDeletesLocked(g)
	payload.Version = g.Version
	if !g.BlacklistResetAt.IsZero() {
		payload.BlacklistResetAt = g.BlacklistResetAt.Unix()
	}
	if !g.ForceTestResetAt.IsZero() {
		payload.ForceTestResetAt = g.ForceTestResetAt.Unix()
	}
	if !g.ExemptResetAt.IsZero() {
		payload.ExemptResetAt = g.ExemptResetAt.Unix()
	}
	for _, e := range g.Entries {
		switch e.ListType {
		case listTypeBlacklist:
			payload.Blacklist = append(payload.Blacklist, e.IP)
		case listTypeForceTest:
			payload.ForceTest = append(payload.ForceTest, e.IP)
		case listTypeExempt:
			payload.Exempt = append(payload.Exempt, e.IP)
		}
	}
	for ip := range g.RecentDeletes {
		payload.Deleted = append(payload.Deleted, ip)
	}
	sort.Strings(payload.Blacklist)
	sort.Strings(payload.ForceTest)
	sort.Strings(payload.Exempt)
	sort.Strings(payload.Deleted)
	return payload
}

type PendingVoteView struct {
	IP     string
	Voters int
	Needed int
}

type RegionViewGroup struct {
	Key           string
	BaseRegionKey string
	Channel       string
	Region        region.Region
	Version       int64
	UpdatedAt     time.Time
	Virtual       bool
	Blacklist     []*RegionIPEntry
	ForceTest     []*RegionIPEntry
	Exempt        []*RegionIPEntry
	PendingVotes  []PendingVoteView
	Policy        *hubproto.RegionNodePolicy
}

func providerSortOrder(ch string) int {
	switch hubproto.NormalizeProvider(ch) {
	case hubproto.ProviderCloudFront:
		return 1
	case hubproto.ProviderCloudFrontV6:
		return 2
	case hubproto.ProviderGcore:
		return 3
	default:
		return 0
	}
}

func (h *hubStore) listRegionViews(search string) []RegionViewGroup {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := strings.ToLower(strings.TrimSpace(search))

	// Collect all base regions from persisted groups + enabled nodes with a region.
	// Synthesize empty virtual views for missing peer channels ONLY when the region has
	// a multi_cdn-capable node OR already has persisted non-Cloudflare data (never writes to disk).
	baseRegs := make(map[string]region.Region)
	multiCDNBase := make(map[string]bool)
	cfV6Base := make(map[string]bool)
	for k, g := range h.regions {
		if g == nil {
			continue
		}
		baseKey, ch := hubproto.SplitRegionProviderKey(k)
		if baseKey == "" {
			continue
		}
		if _, ok := baseRegs[baseKey]; !ok {
			if g.Region.IsSet() {
				baseRegs[baseKey] = g.Region
			} else {
				baseRegs[baseKey] = region.ParseKey(baseKey)
			}
		}
		if ch == hubproto.ProviderCloudFrontV6 {
			cfV6Base[baseKey] = true
		} else if ch != hubproto.ProviderCloudflare {
			multiCDNBase[baseKey] = true
		}
	}
	for _, n := range h.nodes {
		if !n.Enabled || !n.Region.IsSet() {
			continue
		}
		baseKey := n.Region.Key()
		if _, ok := baseRegs[baseKey]; !ok {
			baseRegs[baseKey] = n.Region
		}
		if n.HasCapability(hubproto.CapMultiCDN) {
			multiCDNBase[baseKey] = true
		}
		if n.HasCapability(hubproto.CapCloudFrontV6) {
			cfV6Base[baseKey] = true
		}
	}

	candidateKeys := make(map[string]struct{}, len(h.regions)+len(baseRegs)*3)
	for k := range h.regions {
		if h.regions[k] != nil {
			candidateKeys[k] = struct{}{}
		}
	}
	for baseKey := range baseRegs {
		candidateKeys[hubproto.RegionProviderKey(baseKey, hubproto.ProviderCloudflare)] = struct{}{}
		if multiCDNBase[baseKey] {
			candidateKeys[hubproto.RegionProviderKey(baseKey, hubproto.ProviderCloudFront)] = struct{}{}
			candidateKeys[hubproto.RegionProviderKey(baseKey, hubproto.ProviderGcore)] = struct{}{}
		}
		if cfV6Base[baseKey] {
			candidateKeys[hubproto.RegionProviderKey(baseKey, hubproto.ProviderCloudFrontV6)] = struct{}{}
		}
	}

	keys := make([]string, 0, len(candidateKeys))
	for k := range candidateKeys {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		bi, ci := hubproto.SplitRegionProviderKey(keys[i])
		bj, cj := hubproto.SplitRegionProviderKey(keys[j])
		if bi != bj {
			return bi < bj
		}
		return providerSortOrder(ci) < providerSortOrder(cj)
	})

	out := make([]RegionViewGroup, 0, len(keys))
	for _, k := range keys {
		baseKey, ch := hubproto.SplitRegionProviderKey(k)
		g := h.regions[k]
		if g == nil {
			reg := baseRegs[baseKey]
			if !reg.IsSet() {
				continue
			}
			vg := RegionViewGroup{
				Key:           k,
				BaseRegionKey: baseKey,
				Channel:       ch,
				Region:        reg,
				Virtual:       true,
			}
			regionMatch := q != "" && strings.Contains(strings.ToLower(reg.DisplayLabel()+" "+k), q)
			if q != "" && !regionMatch {
				continue
			}
			out = append(out, vg)
			continue
		}
		ensureGroupMaps(g)
		vg := RegionViewGroup{
			Key:           k,
			BaseRegionKey: baseKey,
			Channel:       ch,
			Region:        g.Region,
			Version:       g.Version,
			UpdatedAt:     g.UpdatedAt,
			Policy:        g.Policy.SanitizedCopy(),
		}
		regionMatch := q != "" && strings.Contains(strings.ToLower(g.Region.DisplayLabel()+" "+k), q)
		for _, e := range g.Entries {
			if q != "" && !regionMatch && !strings.Contains(strings.ToLower(e.IP), q) {
				continue
			}
			cp := *e
			switch e.ListType {
			case listTypeBlacklist:
				vg.Blacklist = append(vg.Blacklist, &cp)
			case listTypeForceTest:
				vg.ForceTest = append(vg.ForceTest, &cp)
			case listTypeExempt:
				vg.Exempt = append(vg.Exempt, &cp)
			}
		}
		effQuorum := h.auth.BlacklistQuorum
		if cnt := h.countNodesInRegionLocked(k); cnt > 0 && effQuorum > cnt {
			effQuorum = cnt
		}
		for ip, voters := range g.BlacklistVotes {
			if q != "" && !regionMatch && !strings.Contains(strings.ToLower(ip), q) {
				continue
			}
			vg.PendingVotes = append(vg.PendingVotes, PendingVoteView{IP: ip, Voters: len(voters), Needed: effQuorum})
		}
		sort.Slice(vg.Blacklist, func(i, j int) bool { return vg.Blacklist[i].IP < vg.Blacklist[j].IP })
		sort.Slice(vg.ForceTest, func(i, j int) bool { return vg.ForceTest[i].IP < vg.ForceTest[j].IP })
		sort.Slice(vg.Exempt, func(i, j int) bool { return vg.Exempt[i].IP < vg.Exempt[j].IP })
		sort.Slice(vg.PendingVotes, func(i, j int) bool { return vg.PendingVotes[i].IP < vg.PendingVotes[j].IP })
		if q != "" && !regionMatch && len(vg.Blacklist) == 0 && len(vg.ForceTest) == 0 && len(vg.Exempt) == 0 && len(vg.PendingVotes) == 0 {
			continue
		}
		out = append(out, vg)
	}
	return out
}

func (h *hubStore) regionStats() (groupCount, blTotal, ftTotal, exTotal int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, g := range h.regions {
		if g == nil {
			continue
		}
		hasAny := false
		for _, e := range g.Entries {
			switch e.ListType {
			case listTypeBlacklist:
				blTotal++
				hasAny = true
			case listTypeForceTest:
				ftTotal++
				hasAny = true
			case listTypeExempt:
				exTotal++
				hasAny = true
			}
		}
		if hasAny {
			groupCount++
		}
	}
	return groupCount, blTotal, ftTotal, exTotal
}
