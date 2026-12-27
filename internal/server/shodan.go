package server

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

var (
	splitRe     = regexp.MustCompile("[\n,]+")
	plainTermRe = regexp.MustCompile(`^[A-Za-z0-9_.:/@+-]+$`)
	digitsRe    = regexp.MustCompile(`[^0-9]`)
)

func nowISO() string {
	return time.Now().Format(time.RFC3339)
}

func splitValues(s string) []string {
	var out []string
	for _, p := range splitRe.Split(s, -1) {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func quoteTerm(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if plainTermRe.MatchString(v) {
		return v
	}
	return `"` + strings.ReplaceAll(v, `"`, `\"`) + `"`
}

func normalizeASN(v string) string {
	v = strings.ToUpper(strings.TrimSpace(v))
	if v != "" && !strings.HasPrefix(v, "AS") {
		v = "AS" + v
	}
	return v
}

func orGroup(field string, values []string) string {
	var cleaned []string
	for _, v := range values {
		if field == "asn" {
			v = normalizeASN(v)
		}
		if field == "port" {
			v = digitsRe.ReplaceAllString(v, "")
		}
		if v == "" {
			continue
		}
		cleaned = append(cleaned, quoteTerm(v))
	}
	if len(cleaned) == 0 {
		return ""
	}
	return field + ":" + strings.Join(cleaned, ",")
}

// BuildQuery builds a Shodan search query identical to deploy_shodan_panel 2.sh.
func BuildQuery(p *Profile) string {
	if p == nil {
		return ""
	}
	if raw := strings.TrimSpace(p.RawQuery); raw != "" {
		return raw
	}
	var parts []string
	if g := orGroup("port", splitValues(p.Ports)); g != "" {
		parts = append(parts, g)
	}
	countries := splitValues(p.Countries)
	for i := range countries {
		countries[i] = strings.ToUpper(countries[i])
	}
	if g := orGroup("country", countries); g != "" {
		parts = append(parts, g)
	}
	if g := orGroup("asn", splitValues(p.ASNs)); g != "" {
		parts = append(parts, g)
	}
	for _, kw := range splitValues(p.Keywords) {
		if q := quoteTerm(kw); q != "" {
			parts = append(parts, q)
		}
	}
	if extra := strings.TrimSpace(p.ExtraFilters); extra != "" {
		parts = append(parts, extra)
	}
	return strings.Join(parts, " ")
}

func slugPiece(label, value string, maxLen int) string {
	vals := splitValues(value)
	if len(vals) == 0 {
		return ""
	}
	joined := strings.Trim(nonSlugRe.ReplaceAllString(strings.Join(vals, "-"), "-"), "-")
	if len(joined) > maxLen {
		joined = strings.TrimRight(joined[:maxLen], "-")
	}
	return label + "-" + joined
}

func filenameFor(p *Profile, query string, count int) string {
	var pieces []string
	if strings.TrimSpace(p.RawQuery) != "" {
		raw := strings.Trim(nonSlugRe.ReplaceAllString(query, "-"), "-")
		if len(raw) > 120 {
			raw = raw[:120]
		}
		pieces = []string{"query-" + raw}
	} else {
		for _, pc := range []string{
			slugPiece("port", p.Ports, 80),
			slugPiece("country", p.Countries, 80),
			slugPiece("asn", p.ASNs, 80),
			slugPiece("kw", p.Keywords, 60),
		} {
			if pc != "" {
				pieces = append(pieces, pc)
			}
		}
	}
	base := strings.Join(pieces, "_")
	if base == "" {
		base = "shodan"
	}
	return fmt.Sprintf("%s_N%d.txt", base, count)
}

func parseScheduleTime(v string) (int, int) {
	parts := strings.SplitN(strings.TrimSpace(v), ":", 2)
	if len(parts) == 2 {
		h, err1 := strconv.Atoi(parts[0])
		m, err2 := strconv.Atoi(parts[1])
		if err1 == nil && err2 == nil && h >= 0 && h <= 23 && m >= 0 && m <= 59 {
			return h, m
		}
	}
	return 3, 0
}

func daysInMonth(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

func nextScheduleAfter(p *Profile, after time.Time) time.Time {
	loc := after.Location()
	hour, minute := parseScheduleTime(p.ScheduleTime)
	switch p.ScheduleFrequency {
	case "weekly":
		wanted, err := strconv.Atoi(p.ScheduleWeekday)
		if err != nil || wanted < 1 || wanted > 7 {
			wanted = 1
		}
		// Convert 1=Mon..7=Sun to time.Weekday (Sun=0..Sat=6).
		targetWD := time.Weekday(wanted % 7)
		days := (int(targetWD) - int(after.Weekday()) + 7) % 7
		base := after.AddDate(0, 0, days)
		cand := time.Date(base.Year(), base.Month(), base.Day(), hour, minute, 0, 0, loc)
		if !cand.After(after) {
			cand = cand.AddDate(0, 0, 7)
		}
		return cand
	case "monthly":
		wantedDay, err := strconv.Atoi(p.ScheduleMonthday)
		if err != nil || wantedDay < 1 || wantedDay > 31 {
			wantedDay = 1
		}
		year, month := after.Year(), after.Month()
		for {
			dim := daysInMonth(year, month)
			day := wantedDay
			if day > dim {
				day = dim
			}
			cand := time.Date(year, month, day, hour, minute, 0, 0, loc)
			if cand.After(after) {
				return cand
			}
			month++
			if month > 12 {
				month = 1
				year++
			}
		}
	default:
		cand := time.Date(after.Year(), after.Month(), after.Day(), hour, minute, 0, 0, loc)
		if !cand.After(after) {
			cand = cand.AddDate(0, 0, 1)
		}
		return cand
	}
}

func scheduleSummary(p *Profile) string {
	if !p.ScheduleEnabled {
		return "未开启"
	}
	freqMap := map[string]string{"daily": "每日", "weekly": "每周", "monthly": "每月"}
	freq := freqMap[p.ScheduleFrequency]
	if freq == "" {
		freq = "每日"
	}
	detail := p.ScheduleTime
	switch p.ScheduleFrequency {
	case "weekly":
		dayMap := map[string]string{"1": "周一", "2": "周二", "3": "周三", "4": "周四", "5": "周五", "6": "周六", "7": "周日"}
		d := dayMap[p.ScheduleWeekday]
		if d == "" {
			d = "周一"
		}
		detail = d + " " + p.ScheduleTime
	case "monthly":
		detail = p.ScheduleMonthday + " 日 " + p.ScheduleTime
	}
	next := p.NextRunAt
	if next == "" {
		next = "-"
	}
	return fmt.Sprintf("%s %s；下次：%s", freq, detail, next)
}

func (s *Server) shodanSearch(apiKey, query string, fetchCount int) (*int, []string, []string, error) {
	var rawIPs []string
	var total *int
	pages := (fetchCount + 99) / 100
	client := &http.Client{Timeout: 60 * time.Second}
	for page := 1; page <= pages; page++ {
		params := url.Values{}
		params.Set("key", apiKey)
		params.Set("query", query)
		params.Set("page", strconv.Itoa(page))
		endpoint := s.shodanBaseURL + "/shodan/host/search?" + params.Encode()
		req, err := http.NewRequest(http.MethodGet, endpoint, nil)
		if err != nil {
			return nil, nil, nil, err
		}
		req.Header.Set("User-Agent", "cfnat-hub-server/1.0")
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, nil, err
		}
		body, readErr := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if readErr != nil {
			return nil, nil, nil, readErr
		}
		if resp.StatusCode >= 400 {
			if len(body) > 500 {
				body = body[:500]
			}
			return nil, nil, nil, fmt.Errorf("Shodan API HTTP %d on page %d: %s", resp.StatusCode, page, string(body))
		}
		var payload struct {
			Total   *int `json:"total"`
			Matches []struct {
				IPStr string `json:"ip_str"`
			} `json:"matches"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			return nil, nil, nil, err
		}
		if total == nil {
			total = payload.Total
		}
		for _, m := range payload.Matches {
			if m.IPStr != "" {
				rawIPs = append(rawIPs, m.IPStr)
			}
		}
		if len(rawIPs) >= fetchCount {
			break
		}
	}
	seen := make(map[string]struct{}, len(rawIPs))
	var unique []string
	for _, ip := range rawIPs {
		if _, ok := seen[ip]; ok {
			continue
		}
		seen[ip] = struct{}{}
		unique = append(unique, ip)
		if len(unique) >= fetchCount {
			break
		}
	}
	return total, rawIPs, unique, nil
}

func (s *Server) getStatus() Status {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	st := Status{State: "idle"}
	if data, err := os.ReadFile(s.statusPath()); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	if st.State == "" {
		st.State = "idle"
	}
	return st
}

func (s *Server) setStatus(fn func(*Status)) {
	s.statusMu.Lock()
	defer s.statusMu.Unlock()
	st := Status{State: "idle"}
	if data, err := os.ReadFile(s.statusPath()); err == nil {
		_ = json.Unmarshal(data, &st)
	}
	fn(&st)
	_ = writeJSONAtomic(s.statusPath(), st)
}

func fetchOfficialCDNIPs(provider string) (string, []string, error) {
	p := hubproto.NormalizeProvider(provider)
	client := &http.Client{Timeout: 20 * time.Second}
	var endpoint string
	switch p {
	case hubproto.ProviderCloudFront:
		endpoint = "https://d7uri8nf7uskq.cloudfront.net/tools/list-cloudfront-ips"
	case hubproto.ProviderGcore:
		endpoint = "https://api.gcore.com/cdn/public-ip-list"
	default:
		endpoint = "https://www.cloudflare.com/ips-v4"
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return "", nil, err
	}
	req.Header.Set("User-Agent", "cfnat-hub-server/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("官方 CDN IP 源返回 HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return "", nil, err
	}

	var items []string
	switch p {
	case hubproto.ProviderCloudFront:
		var parsed struct {
			Global []string `json:"CLOUDFRONT_GLOBAL_IP_LIST"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", nil, fmt.Errorf("解析 CloudFront JSON 失败: %w", err)
		}
		items = parsed.Global
	case hubproto.ProviderGcore:
		var parsed struct {
			Addresses []string `json:"addresses"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", nil, fmt.Errorf("解析 Gcore JSON 失败: %w", err)
		}
		for _, raw := range parsed.Addresses {
			raw = strings.TrimSpace(raw)
			if strings.HasSuffix(raw, "/32") {
				raw = strings.TrimSuffix(raw, "/32")
			}
			if raw != "" {
				items = append(items, raw)
			}
		}
	default:
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if line != "" && !strings.HasPrefix(line, "#") {
				items = append(items, line)
			}
		}
	}
	if len(items) == 0 {
		return "", nil, fmt.Errorf("官方 %s IP 源返回空列表", hubproto.ProviderDisplayName(p))
	}
	seen := map[string]struct{}{}
	unique := make([]string, 0, len(items))
	for _, it := range items {
		if _, ok := seen[it]; ok {
			continue
		}
		seen[it] = struct{}{}
		unique = append(unique, it)
	}
	return "official_cdn:" + p, unique, nil
}

func (s *Server) runFetch(profileName string, scheduled bool) {
	if !s.fetchMu.TryLock() {
		s.setStatus(func(st *Status) { st.LastError = "A fetch task is already running." })
		return
	}
	defer s.fetchMu.Unlock()

	cfg := s.cfgStore.get()
	if profileName == "" {
		profileName = cfg.ActiveProfile
	}
	prof := cfg.Profiles[profileName]
	if prof == nil {
		s.setStatus(func(st *Status) {
			st.State = "error"
			st.LastError = "Profile not found: " + profileName
		})
		return
	}
	isOfficialCDN := strings.EqualFold(prof.SourceType, "official_cdn")
	query := BuildQuery(prof)
	apiKey := strings.TrimSpace(prof.APIKey)
	count := prof.FetchCount
	if count <= 0 {
		count = 200
	}
	if isOfficialCDN {
		query = "official_cdn:" + hubproto.NormalizeProvider(prof.Provider)
	} else {
		if apiKey == "" {
			s.setStatus(func(st *Status) {
				st.State = "error"
				st.LastError = "Shodan API key is empty for profile: " + profileName
			})
			return
		}
		if query == "" {
			s.setStatus(func(st *Status) {
				st.State = "error"
				st.LastError = "Query is empty. Fill in at least one filter or raw query."
			})
			return
		}
	}

	s.setStatus(func(st *Status) {
		st.State = "running"
		st.LastRunAt = nowISO()
		st.ActiveProfile = profileName
		st.Scheduled = scheduled
		st.LastQuery = query
		st.LastError = ""
		st.RawMatchesFetched = 0
		st.UniqueIPsWritten = 0
	})
	s.notifyAdminState()

	var (
		total     *int
		rawIPs    []string
		uniqueIPs []string
		err       error
	)
	if isOfficialCDN {
		query, uniqueIPs, err = fetchOfficialCDNIPs(prof.Provider)
		if err == nil {
			n := len(uniqueIPs)
			total = &n
			rawIPs = uniqueIPs
		}
	} else {
		total, rawIPs, uniqueIPs, err = s.shodanSearch(apiKey, query, count)
	}
	if err != nil {
		s.setStatus(func(st *Status) {
			st.State = "error"
			st.LastError = err.Error()
		})
		s.emitAdminAlert("error", fmt.Sprintf("配置 %s 获取 IP 数据失败：%s", profileName, err.Error()))
		s.notifyAdminState()
		return
	}

	_ = os.MkdirAll(s.resultsDir(), 0o700)
	filename := filenameFor(prof, query, count)
	outputPath := filepath.Join(s.resultsDir(), filename)
	text := ""
	if len(uniqueIPs) > 0 {
		text = strings.Join(uniqueIPs, "\n") + "\n"
	}
	if err := os.WriteFile(outputPath, []byte(text), 0o600); err != nil {
		s.setStatus(func(st *Status) {
			st.State = "error"
			st.LastError = err.Error()
		})
		return
	}
	rawCopy := s.profileRawPath(profileName)
	if err := os.WriteFile(rawCopy, []byte(text), 0o600); err != nil {
		s.setStatus(func(st *Status) {
			st.State = "error"
			st.LastError = err.Error()
		})
		return
	}
	profileCopy := s.profileDownloadPath(profileName)
	verifyEnabled := prof.VerifyEnabled
	if !verifyEnabled {
		if err := os.WriteFile(profileCopy, []byte(text), 0o600); err != nil {
			s.setStatus(func(st *Status) {
				st.State = "error"
				st.LastError = err.Error()
			})
			return
		}
	}
	ts := nowISO()
	meta := map[string]any{
		"profile":             profileName,
		"query":               query,
		"reported_total":      total,
		"requested_count":     count,
		"raw_matches_fetched": len(rawIPs),
		"unique_ips_written":  len(uniqueIPs),
		"generated_at":        ts,
		"file":                outputPath,
		"raw_copy":            rawCopy,
		"profile_copy":        profileCopy,
		"verify_enabled":      verifyEnabled,
	}
	_ = writeJSONAtomic(strings.TrimSuffix(outputPath, ".txt")+".json", meta)

	var downloadEnabled bool
	var shared bool
	var writtenCount int
	_, _ = s.cfgStore.update(func(c *Config) error {
		p := c.Profiles[profileName]
		if p == nil {
			return nil
		}
		p.LastSuccessAt = ts
		p.ReportedTotal = total
		p.RawIPsCount = len(uniqueIPs)
		if !verifyEnabled {
			p.UniqueIPsWritten = len(uniqueIPs)
		}
		writtenCount = p.UniqueIPsWritten
		p.LastFile = outputPath
		p.LastQuery = query
		if scheduled {
			p.LastScheduleRunAt = ts
		}
		downloadEnabled = p.DownloadEnabled
		shared = p.NodeShareEnabled
		c.Profiles[profileName] = normalizeProfile(profileName, p)
		return nil
	})

	s.setStatus(func(st *Status) {
		st.State = "idle"
		st.LastSuccessAt = ts
		st.ActiveProfile = profileName
		st.ReportedTotal = total
		st.RawMatchesFetched = len(rawIPs)
		st.UniqueIPsWritten = writtenCount
		st.LastFile = outputPath
		st.DownloadEnabled = downloadEnabled
	})
	s.notifyAdminState()
	if verifyEnabled && s.verifier != nil {
		// Release fetchMu before enqueuing background verification (independent verify queue).
		s.verifier.Enqueue(profileName, scheduled)
		return
	}
	s.emitAdminAlert("ok", fmt.Sprintf("配置 %s 获取完成：写入 %d 个去重 IP", profileName, writtenCount))
	if s.hub != nil && shared {
		s.hub.BroadcastProfilesCatalog()
		s.hub.PushProfileIPsToSubscribers(profileName)
	}
}

func (s *Server) schedulerLoop(stop <-chan struct{}) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			s.runDueSchedules()
		}
	}
}

func (s *Server) runDueSchedules() {
	now := time.Now()
	var due []string
	var verifyDue []string
	_, _ = s.cfgStore.update(func(c *Config) error {
		for name, p := range c.Profiles {
			if p.ScheduleEnabled {
				nextRun, err := time.Parse(time.RFC3339, p.NextRunAt)
				if err != nil || p.NextRunAt == "" {
					p.NextRunAt = nextScheduleAfter(p, now).Format(time.RFC3339)
				} else if !nextRun.After(now) {
					p.NextRunAt = nextScheduleAfter(p, now.Add(30*time.Second)).Format(time.RFC3339)
					due = append(due, name)
				}
			}
			if p.VerifyEnabled && p.VerifyScheduleEnabled {
				hours := p.VerifyScheduleIntervalHours
				if hours <= 0 {
					hours = 24
				}
				nextV, err := time.Parse(time.RFC3339, p.NextVerifyRunAt)
				if err != nil || p.NextVerifyRunAt == "" {
					p.NextVerifyRunAt = now.Add(time.Duration(hours) * time.Hour).Format(time.RFC3339)
				} else if !nextV.After(now) {
					p.NextVerifyRunAt = now.Add(time.Duration(hours) * time.Hour).Format(time.RFC3339)
					verifyDue = append(verifyDue, name)
				}
			}
		}
		return nil
	})
	for _, name := range due {
		s.runFetch(name, true)
	}
	if s.verifier != nil {
		for _, name := range verifyDue {
			s.verifier.Enqueue(name, true)
		}
	}
}
