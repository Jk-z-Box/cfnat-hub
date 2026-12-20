package server

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/Jk-z-Box/cfnat-hub/internal/region"
)

const (
	listTypeBlacklist = "blacklist"
	listTypeExempt    = "exempt"
	listTypeDeleted   = "deleted"

	rateLimitMaxFails = 5
	rateLimitBlockDur = 15 * time.Minute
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
	FixedEnabled      bool          `json:"fixed_enabled"`
	FixedPasscode     string        `json:"fixed_passcode"`
	TOTPEnabled       bool          `json:"totp_enabled"`
	TOTPSecret        string        `json:"totp_secret"`
	TOTPVerified      bool          `json:"totp_verified"`
	TOTPPendingSecret string        `json:"totp_pending_secret,omitempty"`
	OneTimeCodes      []OneTimeCode `json:"one_time_codes"`
	ConflictPolicy    string        `json:"conflict_policy"`
}

type NodeRecord struct {
	NodeID               string        `json:"node_id"`
	DeviceName           string        `json:"device_name"`
	Region               region.Region `json:"region"`
	Token                string        `json:"token"`
	ConnMode             string        `json:"conn_mode"`
	RemoteIP             string        `json:"remote_ip"`
	Version              string        `json:"version"`
	Enabled              bool          `json:"enabled"`
	AllowUpload          bool          `json:"allow_upload"`
	AllowDownload        bool          `json:"allow_download"`
	AllowIPSources       bool          `json:"allow_ip_sources"`
	SubscribedProfiles   []string      `json:"subscribed_profiles,omitempty"`
	Note                 string        `json:"note,omitempty"`
	CreatedAt            time.Time     `json:"created_at"`
	LastSeenAt           time.Time     `json:"last_seen_at"`
	ContributedBlacklist int           `json:"contributed_blacklist"`
	ContributedExempt    int           `json:"contributed_exempt"`
}

type RegionIPEntry struct {
	IP        string    `json:"ip"`
	ListType  string    `json:"list_type"` // "blacklist" | "exempt" | "deleted"
	UpdatedAt time.Time `json:"updated_at"`
	Sources   []string  `json:"sources,omitempty"`
	Manual    bool      `json:"manual,omitempty"`
}

type RegionGroup struct {
	Region    region.Region             `json:"region"`
	Version   int64                     `json:"version"`
	UpdatedAt time.Time                 `json:"updated_at"`
	Entries   map[string]*RegionIPEntry `json:"entries"`
}

type rateLimitEntry struct {
	Fails        int
	BlockedUntil time.Time
}

type hubStore struct {
	mu          sync.Mutex
	dataDir     string
	auth        HubAuthConfig
	nodes       map[string]*NodeRecord
	regions     map[string]*RegionGroup
	rateLimiter map[string]*rateLimitEntry
	nowFn       func() time.Time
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
		ConflictPolicy: hubproto.PolicyBlacklistFirst,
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

func (h *hubStore) reload() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if data, err := os.ReadFile(h.authPath()); err == nil {
		var a HubAuthConfig
		if json.Unmarshal(data, &a) == nil {
			a.ConflictPolicy = hubproto.NormalizeConflictPolicy(a.ConflictPolicy)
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
				if g.Entries == nil {
					g.Entries = make(map[string]*RegionIPEntry)
				}
				r[k] = g
			}
			h.regions = r
		}
	}
	return nil
}

func (h *hubStore) saveAuthLocked() error {
	return writeJSONAtomic(h.authPath(), h.auth)
}

func (h *hubStore) saveNodesLocked() error {
	return writeJSONAtomic(h.nodesPath(), h.nodes)
}

func (h *hubStore) saveRegionsLocked() error {
	return writeJSONAtomic(h.regionsPath(), h.regions)
}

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
	cp.OneTimeCodes = append([]OneTimeCode(nil), h.auth.OneTimeCodes...)
	return cp
}

func (h *hubStore) pruneExpiredOTPLocked(now time.Time) {
	kept := make([]OneTimeCode, 0, len(h.auth.OneTimeCodes))
	for _, c := range h.auth.OneTimeCodes {
		// Keep recently used or unexpired codes for visibility; prune expired unused older than 1h.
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
	norm := hubproto.NormalizeConflictPolicy(policy)
	h.auth.ConflictPolicy = norm
	for _, g := range h.regions {
		g.Version++
		g.UpdatedAt = h.now()
	}
	if err := h.saveRegionsLocked(); err != nil {
		return norm, err
	}
	return norm, h.saveAuthLocked()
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

// verifyPairHMAC checks the node's HMAC against enabled fixed passcode, verified TOTP, or unused one-time codes.
// Returns matched source ("fixed" | "totp" | "onetime") or empty string.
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
	fn(n)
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
	delete(h.nodes, nodeID)
	return h.saveNodesLocked()
}

func (h *hubStore) touchNodeLastSeen(nodeID, remoteIP, connMode, version string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	n, ok := h.nodes[nodeID]
	if !ok {
		return
	}
	n.LastSeenAt = h.now()
	if remoteIP != "" {
		n.RemoteIP = remoteIP
	}
	if connMode != "" {
		n.ConnMode = connMode
	}
	if version != "" {
		n.Version = version
	}
	_ = h.saveNodesLocked()
}

func normalizeIPOrCIDR(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked().String()
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return a.Unmap().String()
	}
	return ""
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

func addSource(sources []string, src string) []string {
	if src == "" || slices.Contains(sources, src) {
		return sources
	}
	return append(sources, src)
}

func removeSource(sources []string, src string) []string {
	out := sources[:0]
	for _, s := range sources {
		if s != src {
			out = append(out, s)
		}
	}
	return out
}

// applyNodeListsReport merges a node's blacklist/exempt report into its region group.
// Returns changed=true if the exported region lists changed and should be broadcast.
func (h *hubStore) applyNodeListsReport(nodeID string, reg region.Region, report hubproto.ListsReportPayload) (string, bool, error) {
	reg = reg.Normalize()
	if !reg.IsSet() {
		return "", false, nil
	}
	key := reg.Key()

	h.mu.Lock()
	defer h.mu.Unlock()

	g := h.regions[key]
	if g == nil {
		g = &RegionGroup{
			Region:    reg,
			Version:   0,
			UpdatedAt: h.now(),
			Entries:   make(map[string]*RegionIPEntry),
		}
		h.regions[key] = g
	}
	policy := hubproto.NormalizeConflictPolicy(h.auth.ConflictPolicy)
	now := h.now()
	changed := false
	addedBL, addedEX := 0, 0

	applyRemove := func(rawList []string, fromType string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" {
				continue
			}
			e, ok := g.Entries[ip]
			if !ok || e.ListType != fromType {
				continue
			}
			if e.Manual {
				// Admin manual entry cannot be removed automatically by a node.
				continue
			}
			e.Sources = removeSource(e.Sources, nodeID)
			if len(e.Sources) == 0 {
				delete(g.Entries, ip)
				changed = true
			}
		}
	}

	applyAdd := func(rawList []string, toType string) {
		for _, raw := range rawList {
			ip := normalizeIPOrCIDR(raw)
			if ip == "" {
				continue
			}
			e, ok := g.Entries[ip]
			if !ok {
				g.Entries[ip] = &RegionIPEntry{
					IP:        ip,
					ListType:  toType,
					UpdatedAt: now,
					Sources:   []string{nodeID},
				}
				if toType == listTypeBlacklist {
					addedBL++
				} else {
					addedEX++
				}
				changed = true
				continue
			}
			// Respect manual deletion tombstone so offline nodes don't resurrect removed IPs.
			if e.ListType == listTypeDeleted && e.Manual {
				continue
			}
			if e.ListType == toType {
				e.Sources = addSource(e.Sources, nodeID)
				continue
			}
			// Manual admin classification wins over automated node reports.
			if e.Manual {
				continue
			}
			// Conflict between blacklist and exempt.
			switch policy {
			case hubproto.PolicyBlacklistFirst:
				if toType == listTypeBlacklist {
					e.ListType = listTypeBlacklist
					e.UpdatedAt = now
					e.Sources = []string{nodeID}
					addedBL++
					changed = true
				}
				// Ignore exempt report when already blacklisted.
			case hubproto.PolicyExemptFirst:
				if toType == listTypeExempt {
					e.ListType = listTypeExempt
					e.UpdatedAt = now
					e.Sources = []string{nodeID}
					addedEX++
					changed = true
				}
			case hubproto.PolicyLatestWins:
				e.ListType = toType
				e.UpdatedAt = now
				e.Sources = []string{nodeID}
				if toType == listTypeBlacklist {
					addedBL++
				} else {
					addedEX++
				}
				changed = true
			}
		}
	}

	applyRemove(report.RemoveBlacklist, listTypeBlacklist)
	applyRemove(report.RemoveExempt, listTypeExempt)
	applyAdd(report.AddBlacklist, listTypeBlacklist)
	applyAdd(report.AddExempt, listTypeExempt)

	if addedBL > 0 || addedEX > 0 {
		if n := h.nodes[nodeID]; n != nil {
			n.ContributedBlacklist += addedBL
			n.ContributedExempt += addedEX
			_ = h.saveNodesLocked()
		}
	}
	if changed {
		g.Version++
		g.UpdatedAt = now
		if err := h.saveRegionsLocked(); err != nil {
			return key, false, err
		}
	}
	return key, changed, nil
}

// manualAddIPs adds IPs manually from the admin panel (highest priority, clears tombstones).
func (h *hubStore) manualAddIPs(regionKey, listType string, rawIPs []string) (int, error) {
	reg := region.ParseKey(regionKey)
	if !reg.IsSet() {
		return 0, errors.New("无效的地区分组。")
	}
	if listType != listTypeBlacklist && listType != listTypeExempt {
		return 0, errors.New("无效的名单类型。")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	key := reg.Key()
	g := h.regions[key]
	if g == nil {
		g = &RegionGroup{
			Region:  reg,
			Entries: make(map[string]*RegionIPEntry),
		}
		h.regions[key] = g
	}
	now := h.now()
	count := 0
	for _, raw := range rawIPs {
		ip := normalizeIPOrCIDR(raw)
		if ip == "" {
			continue
		}
		g.Entries[ip] = &RegionIPEntry{
			IP:        ip,
			ListType:  listType,
			UpdatedAt: now,
			Sources:   []string{"manual"},
			Manual:    true,
		}
		count++
	}
	if count > 0 {
		g.Version++
		g.UpdatedAt = now
		if err := h.saveRegionsLocked(); err != nil {
			return count, err
		}
	}
	return count, nil
}

// manualDeleteIP marks an IP as manually deleted (tombstone prevents auto-resurrection).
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
	now := h.now()
	g.Entries[ip] = &RegionIPEntry{
		IP:        ip,
		ListType:  listTypeDeleted,
		UpdatedAt: now,
		Sources:   []string{"manual"},
		Manual:    true,
	}
	g.Version++
	g.UpdatedAt = now
	return h.saveRegionsLocked()
}

// manualClearGroup removes all entries of the specified listType (or all if listType == "").
func (h *hubStore) manualClearGroup(regionKey, listType string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	g := h.regions[regionKey]
	if g == nil {
		return nil
	}
	now := h.now()
	if listType == "" {
		g.Entries = make(map[string]*RegionIPEntry)
	} else {
		for ip, e := range g.Entries {
			if e.ListType == listType {
				g.Entries[ip] = &RegionIPEntry{
					IP:        ip,
					ListType:  listTypeDeleted,
					UpdatedAt: now,
					Sources:   []string{"manual"},
					Manual:    true,
				}
			}
		}
	}
	g.Version++
	g.UpdatedAt = now
	return h.saveRegionsLocked()
}

// exportRegionLists returns the sorted blacklist and exempt lists for a region key.
func (h *hubStore) exportRegionLists(regionKey string) hubproto.RegionListsSyncPayload {
	h.mu.Lock()
	defer h.mu.Unlock()
	payload := hubproto.RegionListsSyncPayload{
		RegionKey:      regionKey,
		ConflictPolicy: hubproto.NormalizeConflictPolicy(h.auth.ConflictPolicy),
		Blacklist:      []string{},
		Exempt:         []string{},
	}
	g := h.regions[regionKey]
	if g == nil {
		return payload
	}
	payload.Version = g.Version
	for _, e := range g.Entries {
		switch e.ListType {
		case listTypeBlacklist:
			payload.Blacklist = append(payload.Blacklist, e.IP)
		case listTypeExempt:
			payload.Exempt = append(payload.Exempt, e.IP)
		}
	}
	sort.Strings(payload.Blacklist)
	sort.Strings(payload.Exempt)
	return payload
}

type RegionViewGroup struct {
	Key       string
	Region    region.Region
	Version   int64
	UpdatedAt time.Time
	Blacklist []*RegionIPEntry
	Exempt    []*RegionIPEntry
}

func (h *hubStore) listRegionViews(search string) []RegionViewGroup {
	h.mu.Lock()
	defer h.mu.Unlock()
	q := strings.ToLower(strings.TrimSpace(search))
	keys := sortedKeys(h.regions)
	out := make([]RegionViewGroup, 0, len(keys))
	for _, k := range keys {
		g := h.regions[k]
		if g == nil {
			continue
		}
		vg := RegionViewGroup{
			Key:       k,
			Region:    g.Region,
			Version:   g.Version,
			UpdatedAt: g.UpdatedAt,
		}
		regionMatch := q != "" && strings.Contains(strings.ToLower(g.Region.DisplayLabel()+" "+k), q)
		for _, e := range g.Entries {
			if e.ListType == listTypeDeleted {
				continue
			}
			if q != "" && !regionMatch && !strings.Contains(strings.ToLower(e.IP), q) {
				continue
			}
			cp := *e
			cp.Sources = append([]string(nil), e.Sources...)
			if e.ListType == listTypeBlacklist {
				vg.Blacklist = append(vg.Blacklist, &cp)
			} else if e.ListType == listTypeExempt {
				vg.Exempt = append(vg.Exempt, &cp)
			}
		}
		sort.Slice(vg.Blacklist, func(i, j int) bool { return vg.Blacklist[i].IP < vg.Blacklist[j].IP })
		sort.Slice(vg.Exempt, func(i, j int) bool { return vg.Exempt[i].IP < vg.Exempt[j].IP })
		if q != "" && !regionMatch && len(vg.Blacklist) == 0 && len(vg.Exempt) == 0 {
			continue
		}
		out = append(out, vg)
	}
	return out
}

func (h *hubStore) regionStats() (groupCount, blTotal, exTotal int) {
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
			case listTypeExempt:
				exTotal++
				hasAny = true
			}
		}
		if hasAny {
			groupCount++
		}
	}
	return groupCount, blTotal, exTotal
}
