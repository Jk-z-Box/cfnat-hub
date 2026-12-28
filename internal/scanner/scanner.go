package scanner

import (
	"bufio"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/config"
	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
	"github.com/gorilla/websocket"
)

type Result struct {
	IP          netip.Addr `json:"ip"`
	LatencyMS   int64      `json:"latency_ms"`
	HandshakeMS int64      `json:"handshake_ms,omitempty"`
	Reused      bool       `json:"-"`
	SpeedMBps   float64    `json:"speed_mbps,omitempty"`
	Colo        string     `json:"colo,omitempty"`
	CheckedAt   time.Time  `json:"checked_at"`
}

type rankedIP struct {
	IP      netip.Addr
	Latency time.Duration
}

const (
	healthKeepAliveMaxUses      = 5
	healthKeepAliveMaxAge       = 60 * time.Second
	healthKeepAliveMaxBodyBytes = 64 << 10
)

type healthConn struct {
	conn      net.Conn
	reader    *bufio.Reader
	createdAt time.Time
	uses      int
}

type Scanner struct {
	cfg          config.Config
	logger       *slog.Logger
	client       *http.Client
	healthMu     sync.Mutex
	healthConns  map[netip.Addr]*healthConn
	healthClosed bool
}

type ProgressFunc func([]Result)

type ProbeError struct {
	Kind string
	Err  error
}

func (e *ProbeError) Error() string           { return e.Err.Error() }
func (e *ProbeError) Unwrap() error           { return e.Err }
func probeError(kind string, err error) error { return &ProbeError{Kind: kind, Err: err} }

func New(cfg config.Config, logger *slog.Logger) *Scanner {
	return &Scanner{
		cfg:         cfg,
		logger:      logger,
		client:      &http.Client{Timeout: 20 * time.Second},
		healthConns: make(map[netip.Addr]*healthConn),
	}
}

// CloseHealthPool closes all idle keep-alive health-probe connections and prevents new ones from being pooled.
func (s *Scanner) CloseHealthPool() {
	s.healthMu.Lock()
	s.healthClosed = true
	conns := s.healthConns
	s.healthConns = nil
	s.healthMu.Unlock()
	for _, hc := range conns {
		if hc != nil && hc.conn != nil {
			_ = hc.conn.Close()
		}
	}
}

// PruneHealthPool closes idle keep-alive health-probe connections not in keep or older than healthKeepAliveMaxAge.
func (s *Scanner) PruneHealthPool(keep map[netip.Addr]struct{}) {
	now := time.Now()
	var toClose []*healthConn
	s.healthMu.Lock()
	for ip, hc := range s.healthConns {
		_, ok := keep[ip]
		if !ok || hc == nil || now.Sub(hc.createdAt) >= healthKeepAliveMaxAge || hc.uses >= healthKeepAliveMaxUses {
			toClose = append(toClose, hc)
			delete(s.healthConns, ip)
		}
	}
	s.healthMu.Unlock()
	for _, hc := range toClose {
		if hc != nil && hc.conn != nil {
			_ = hc.conn.Close()
		}
	}
}

func (s *Scanner) checkoutHealthConn(ip netip.Addr, maxUses int) *healthConn {
	if maxUses <= 0 {
		maxUses = healthKeepAliveMaxUses
	}
	s.healthMu.Lock()
	hc, ok := s.healthConns[ip]
	if ok {
		delete(s.healthConns, ip)
	}
	closed := s.healthClosed
	s.healthMu.Unlock()
	if !ok || hc == nil {
		return nil
	}
	if closed || time.Since(hc.createdAt) >= healthKeepAliveMaxAge || hc.uses >= maxUses {
		_ = hc.conn.Close()
		return nil
	}
	return hc
}

func (s *Scanner) returnHealthConn(ip netip.Addr, hc *healthConn, maxUses int) {
	if hc == nil || hc.conn == nil {
		return
	}
	if maxUses <= 0 {
		maxUses = healthKeepAliveMaxUses
	}
	if time.Since(hc.createdAt) >= healthKeepAliveMaxAge || hc.uses >= maxUses {
		_ = hc.conn.Close()
		return
	}
	var replaced *healthConn
	s.healthMu.Lock()
	if s.healthClosed {
		s.healthMu.Unlock()
		_ = hc.conn.Close()
		return
	}
	if s.healthConns == nil {
		s.healthConns = make(map[netip.Addr]*healthConn)
	}
	if old, ok := s.healthConns[ip]; ok {
		replaced = old
	}
	s.healthConns[ip] = hc
	s.healthMu.Unlock()
	if replaced != nil && replaced.conn != nil {
		_ = replaced.conn.Close()
	}
}

func (s *Scanner) Scan(ctx context.Context) ([]Result, error) {
	return s.ScanProgress(ctx, nil)
}

func (s *Scanner) ScanProgress(ctx context.Context, onProgress ProgressFunc) ([]Result, error) {
	prefixes, err := s.readPrefixes(ctx)
	if err != nil {
		return nil, err
	}
	candidates, err := generateCandidatesWithOptions(prefixes, s.cfg, s.logger)
	if err != nil {
		return nil, err
	}
	beforeBlacklist := len(candidates)
	candidates = filterBlacklist(candidates, s.cfg.IPBlacklist)
	blacklisted := beforeBlacklist - len(candidates)
	if len(candidates) == 0 {
		return nil, errors.New("候选 IP 均被 ip_blacklist 排除")
	}
	sampleMode := config.NormalizeSampleMode(s.cfg.IPSampleMode, s.cfg.Provider)
	s.logger.Info("开始扫描",
		"prefixes", len(prefixes),
		"candidates", len(candidates),
		"blacklisted", blacklisted,
		"tcp_concurrency", s.cfg.Concurrency,
		"sample_mode", sampleMode,
		"unlimited", s.cfg.ScanUnlimitedCandidates,
		"full_probe", s.cfg.ScanFullProbe,
		"max_per_subnet", s.cfg.MaxIPsPerSubnet,
	)
	ranked, tcpFailures := s.rankTCP(ctx, candidates)
	if len(ranked) == 0 {
		if tcpFailures["tcp_latency"] > 0 {
			return nil, fmt.Errorf("TCP 连通但均超过最大延迟门槛 %s（失败统计: %s）", s.cfg.MaxLatency.Value(), formatCounts(tcpFailures))
		}
		return nil, fmt.Errorf("没有可建立 TCP 连接的候选 IP（失败统计: %s）", formatCounts(tcpFailures))
	}
	batchSize := s.scanBatchSize(len(ranked))
	probeConcurrency := min(s.cfg.ScanProbeConcurrency, len(ranked))
	s.logger.Info("TCP 初筛完成", "reachable", len(ranked), "batch_size", batchSize, "scan_probe_concurrency", probeConcurrency, "failures", tcpFailures)

	allValid := make([]Result, 0, s.cfg.ValidIPCount)
	seenValid := make(map[netip.Addr]struct{}, s.cfg.ValidIPCount)
	valid := make([]Result, 0, s.cfg.ValidIPCount)
	probeFailures := map[string]int{}
	speedFailuresTotal := map[string]int{}
	totalSpeedTested := 0
	batch := 0
	for start := 0; start < len(ranked); start += batchSize {
		if !s.cfg.ScanFullProbe {
			strict := selectDiversifiedValid(allValid, s.cfg.MaxIPsPerSubnet, s.cfg.ValidIPCount, 0)
			if len(strict) >= s.cfg.ValidIPCount {
				break
			}
		}
		if s.cfg.SpeedTest.Enabled && s.cfg.SpeedTest.MaxCandidates > 0 && totalSpeedTested >= s.cfg.SpeedTest.MaxCandidates {
			s.logger.Warn("已达到预筛下载测速总上限，停止继续测速以避免过量耗流", "tested", totalSpeedTested, "limit", s.cfg.SpeedTest.MaxCandidates)
			break
		}
		end := min(start+batchSize, len(ranked))
		batch++
		batchCandidates := make([]netip.Addr, 0, end-start)
		for _, item := range ranked[start:end] {
			batchCandidates = append(batchCandidates, item.IP)
		}
		s.logger.Info("开始分批复筛", "batch", batch, "offset", start, "candidates", len(batchCandidates))
		speeds := map[netip.Addr]float64{}
		if s.cfg.SpeedTest.Enabled {
			remain := len(batchCandidates)
			if s.cfg.SpeedTest.MaxCandidates > 0 {
				remain = min(remain, s.cfg.SpeedTest.MaxCandidates-totalSpeedTested)
			}
			testedNow := min(len(batchCandidates), remain)
			totalSpeedTested += testedNow
			var speedFailures map[string]int
			batchCandidates, speeds, speedFailures = s.filterByDownloadSpeed(ctx, batchCandidates[:testedNow])
			mergeCounts(speedFailuresTotal, speedFailures)
			if len(batchCandidates) == 0 {
				s.logger.Warn("本批下载测速筛选无通过 IP", "batch", batch, "tested", testedNow, "min_mbps", s.cfg.SpeedTest.MinMBps, "failures", speedFailures)
				continue
			}
			s.logger.Info("本批下载测速筛选完成", "batch", batch, "passed", len(batchCandidates), "min_mbps", s.cfg.SpeedTest.MinMBps, "failures", speedFailures)
		}
		batchValid, batchFailures := s.probeCandidates(ctx, batchCandidates, speeds)
		mergeCounts(probeFailures, batchFailures)
		newValid := 0
		for _, result := range batchValid {
			if _, ok := seenValid[result.IP]; ok {
				continue
			}
			seenValid[result.IP] = struct{}{}
			allValid = append(allValid, result)
			newValid++
		}
		valid = selectDiversifiedValid(allValid, s.cfg.MaxIPsPerSubnet, s.cfg.ValidIPCount, s.cfg.MinHealthyCount)
		if newValid > 0 {
			s.logger.Info("本批复筛通过", "batch", batch, "new_valid", newValid, "total_valid", len(valid), "best_ip", valid[0].IP.String(), "best_latency_ms", valid[0].LatencyMS, "failures", batchFailures)
			if onProgress != nil {
				onProgress(append([]Result(nil), valid...))
			}
		} else {
			s.logger.Warn("本批复筛无通过 IP", "batch", batch, "failures", batchFailures)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	valid = selectDiversifiedValid(allValid, s.cfg.MaxIPsPerSubnet, s.cfg.ValidIPCount, s.cfg.MinHealthyCount)
	if len(valid) == 0 {
		s.logger.Warn("扫描失败统计", "speed_failures", speedFailuresTotal, "probe_failures", probeFailures)
		if len(speedFailuresTotal) > 0 && len(probeFailures) == 0 {
			return nil, fmt.Errorf("没有找到满足测速条件的 IP（失败统计: %s）", formatCounts(speedFailuresTotal))
		}
		return nil, fmt.Errorf("没有找到符合条件的 IP（测速失败统计: %s，复筛失败统计: %s）", formatCounts(speedFailuresTotal), formatCounts(probeFailures))
	}
	s.logger.Info("扫描完成", "valid", len(valid), "best_ip", valid[0].IP.String(), "best_latency_ms", valid[0].LatencyMS, "best_speed_mbps", valid[0].SpeedMBps, "speed_failures", speedFailuresTotal, "probe_failures", probeFailures)
	return valid, nil
}

func subnetBucketPrefix(ip netip.Addr) netip.Prefix {
	if ip.Is4() {
		return netip.PrefixFrom(ip, 24).Masked()
	}
	return netip.PrefixFrom(ip, 48).Masked()
}

// selectDiversifiedValid sorts results by latency ascending, optionally caps entries per /24 (or /48 for IPv6),
// and pads from overflow results only if fewer than minHealthy distinct-subnet entries are available.
func selectDiversifiedValid(allValid []Result, maxPerSubnet, limit, minHealthy int) []Result {
	if len(allValid) == 0 || limit <= 0 {
		return nil
	}
	sorted := append([]Result(nil), allValid...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].LatencyMS < sorted[j].LatencyMS })
	if maxPerSubnet <= 0 {
		if len(sorted) > limit {
			sorted = sorted[:limit]
		}
		return sorted
	}
	picked := make([]Result, 0, min(limit, len(sorted)))
	overflow := make([]Result, 0)
	bucketCnt := make(map[netip.Prefix]int)
	for _, r := range sorted {
		b := subnetBucketPrefix(r.IP)
		if bucketCnt[b] < maxPerSubnet {
			bucketCnt[b]++
			if len(picked) < limit {
				picked = append(picked, r)
			}
		} else {
			overflow = append(overflow, r)
		}
	}
	if minHealthy > 0 && len(picked) < minHealthy && len(overflow) > 0 {
		target := min(limit, minHealthy)
		for _, r := range overflow {
			if len(picked) >= target {
				break
			}
			picked = append(picked, r)
		}
		sort.Slice(picked, func(i, j int) bool { return picked[i].LatencyMS < picked[j].LatencyMS })
	}
	return picked
}

func (s *Scanner) scanBatchSize(reachable int) int {
	batchSize := max(s.cfg.ValidIPCount*10, 100)
	if s.cfg.SpeedTest.Enabled {
		batchSize = max(batchSize, s.cfg.SpeedTest.MaxCandidates)
	}
	return min(batchSize, reachable)
}

func (s *Scanner) probeCandidates(ctx context.Context, candidates []netip.Addr, speeds map[netip.Addr]float64) ([]Result, map[string]int) {
	if len(candidates) == 0 {
		return nil, map[string]int{}
	}

	scanCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan netip.Addr)
	results := make(chan Result, max(s.cfg.Concurrency, s.cfg.ValidIPCount))
	failures := make(chan string, len(candidates))
	var wg sync.WaitGroup
	workers := min(s.cfg.ScanProbeConcurrency, len(candidates))
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range jobs {
				result, err := s.ProbeWithMode(scanCtx, ip, s.cfg.ScanProbeMode)
				if err == nil {
					results <- result
				} else {
					kind := "other"
					var pe *ProbeError
					if errors.As(err, &pe) {
						kind = pe.Kind
					}
					failures <- kind
					s.logger.Debug("IP 不可用", "ip", ip.String(), "error", err)
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range candidates {
			select {
			case jobs <- ip:
			case <-scanCtx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results); close(failures) }()

	valid := make([]Result, 0, min(len(candidates), s.cfg.ValidIPCount))
	counts := map[string]int{}
	for results != nil || failures != nil {
		select {
		case result, ok := <-results:
			if !ok {
				results = nil
				continue
			}
			if speed, ok := speeds[result.IP]; ok {
				result.SpeedMBps = speed
			}
			valid = append(valid, result)
			if len(valid) >= s.cfg.ValidIPCount {
				cancel()
			}
		case kind, ok := <-failures:
			if !ok {
				failures = nil
				continue
			}
			if kind != "canceled" {
				counts[kind]++
			}
		}
	}
	sort.Slice(valid, func(i, j int) bool { return valid[i].LatencyMS < valid[j].LatencyMS })
	if len(valid) > s.cfg.ValidIPCount {
		valid = valid[:s.cfg.ValidIPCount]
	}
	return valid, counts
}

func (s *Scanner) filterByDownloadSpeed(ctx context.Context, candidates []netip.Addr) ([]netip.Addr, map[netip.Addr]float64, map[string]int) {
	limit := min(len(candidates), s.cfg.SpeedTest.MaxCandidates)
	type speedJob struct {
		index int
		ip    netip.Addr
	}
	type speedResult struct {
		index int
		ip    netip.Addr
		speed float64
		err   error
	}
	testCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	jobs := make(chan speedJob)
	results := make(chan speedResult, limit)
	workers := min(s.cfg.SpeedTest.Concurrency, limit)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				speed, err := s.DownloadSpeedWithThreshold(testCtx, job.ip, s.cfg.SpeedTest.Timeout.Value(), s.cfg.SpeedTest.MinMBps)
				select {
				case results <- speedResult{index: job.index, ip: job.ip, speed: speed, err: err}:
				case <-testCtx.Done():
					return
				}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for i, ip := range candidates[:limit] {
			select {
			case jobs <- speedJob{index: i, ip: ip}:
			case <-testCtx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	passed := make([]speedResult, 0, s.cfg.ValidIPCount)
	speeds := make(map[netip.Addr]float64)
	failures := map[string]int{}
	for result := range results {
		if result.err != nil {
			if errors.Is(result.err, context.Canceled) {
				continue
			}
			failures[classifySpeedError(result.err)]++
			s.logger.Debug("下载测速失败", "ip", result.ip.String(), "error", result.err)
			continue
		}
		if result.speed <= 0 {
			failures["speed_zero"]++
			continue
		}
		if result.speed < s.cfg.SpeedTest.MinMBps {
			failures["speed_low"]++
			s.logger.Debug("下载速度未达标", "ip", result.ip.String(), "speed_mbps", result.speed, "min_mbps", s.cfg.SpeedTest.MinMBps)
			continue
		}
		passed = append(passed, result)
		speeds[result.ip] = result.speed
		if len(passed) >= s.cfg.ValidIPCount {
			cancel()
		}
	}
	sort.Slice(passed, func(i, j int) bool { return passed[i].index < passed[j].index })
	ips := make([]netip.Addr, 0, len(passed))
	for _, result := range passed {
		ips = append(ips, result.ip)
	}
	return ips, speeds, failures
}

func classifySpeedError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return "speed_timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "speed_timeout"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		text := strings.ToLower(urlErr.Err.Error())
		switch {
		case strings.Contains(text, "tls") || strings.Contains(text, "certificate") || strings.Contains(text, "handshake"):
			return "speed_tls"
		case strings.Contains(text, "connect") || strings.Contains(text, "connection refused") || strings.Contains(text, "no route"):
			return "speed_connect"
		case strings.Contains(text, "reset"):
			return "speed_reset"
		}
	}
	text := strings.ToLower(err.Error())
	switch {
	case strings.Contains(text, "http "):
		fields := strings.Fields(text)
		for _, field := range fields {
			code := strings.Trim(field, ":,;")
			if len(code) == 3 && code[0] >= '1' && code[0] <= '5' && code[1] >= '0' && code[1] <= '9' && code[2] >= '0' && code[2] <= '9' {
				return "speed_status_" + code
			}
		}
		return "speed_status"
	case strings.Contains(text, "no data"):
		return "speed_no_data"
	case strings.Contains(text, "tls") || strings.Contains(text, "certificate") || strings.Contains(text, "handshake"):
		return "speed_tls"
	case strings.Contains(text, "connect") || strings.Contains(text, "connection refused") || strings.Contains(text, "no route"):
		return "speed_connect"
	case strings.Contains(text, "reset"):
		return "speed_reset"
	default:
		return "speed_error"
	}
}

const browserSpeedUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

func (s *Scanner) DownloadSpeed(ctx context.Context, ip netip.Addr, timeout time.Duration) (float64, error) {
	return s.DownloadSpeedWithThreshold(ctx, ip, timeout, 0)
}

func (s *Scanner) DownloadSpeedWithThreshold(ctx context.Context, ip netip.Addr, timeout time.Duration, minMBps float64) (float64, error) {
	u, err := url.Parse(strings.TrimSpace(s.cfg.SpeedTest.URL))
	if err != nil || u.Host == "" {
		if err == nil {
			err = errors.New("speed_test.url 不能为空")
		}
		return 0, err
	}
	isWS := strings.EqualFold(s.cfg.SpeedTest.Mode, "ws") || u.Scheme == "ws" || u.Scheme == "wss"
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" || u.Scheme == "wss" {
			port = "443"
		} else {
			port = "80"
		}
	}
	target := net.JoinHostPort(ip.String(), port)

	streams := s.cfg.SpeedTest.Streams
	if streams < 1 {
		streams = 1
	} else if streams > 4 {
		streams = 4
	}
	handshakeTimeout := s.cfg.DialTimeout.Value()
	if handshakeTimeout < 3*time.Second {
		handshakeTimeout = 3 * time.Second
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	warmup := s.cfg.SpeedTest.Warmup.Value()
	if warmup < 0 {
		warmup = 0
	}
	maxWarmup := timeout / 3
	if warmup > maxWarmup {
		warmup = maxWarmup
	}

	streamCtx, cancelStreams := context.WithCancel(ctx)
	defer cancelStreams()

	var totalBytes atomic.Int64
	var startedNano atomic.Int64
	startedCh := make(chan struct{}, 1)
	markStarted := func() {
		now := time.Now().UnixNano()
		if startedNano.CompareAndSwap(0, now) {
			select {
			case startedCh <- struct{}{}:
			default:
			}
		}
	}

	errCh := make(chan error, streams)
	var wg sync.WaitGroup
	for i := 0; i < streams; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var sErr error
			if isWS {
				sErr = s.runWSSpeedStream(streamCtx, u, target, handshakeTimeout, &totalBytes, markStarted)
			} else {
				sErr = s.runHTTPSpeedStream(streamCtx, u, target, handshakeTimeout, &totalBytes, markStarted)
			}
			errCh <- sErr
		}()
	}

	doneCh := make(chan struct{})
	go func() {
		wg.Wait()
		close(doneCh)
	}()

	// Wait until first stream connects (or all fail / handshake timeout expires).
	hsTimer := time.NewTimer(handshakeTimeout)
	defer hsTimer.Stop()
	select {
	case <-startedCh:
	case <-doneCh:
		cancelStreams()
		close(errCh)
		var firstErr error
		for e := range errCh {
			if e != nil {
				firstErr = e
				break
			}
		}
		if totalBytes.Load() == 0 {
			if firstErr != nil {
				return 0, firstErr
			}
			return 0, errors.New("speed test returned no data")
		}
	case <-hsTimer.C:
		cancelStreams()
		<-doneCh
		if totalBytes.Load() == 0 {
			return 0, context.DeadlineExceeded
		}
	case <-ctx.Done():
		cancelStreams()
		<-doneCh
		return 0, ctx.Err()
	}

	// Measurement phase starts AFTER first stream connects (TCP/TLS/TTFB excluded!).
	measureStart := time.Unix(0, startedNano.Load())
	if measureStart.IsZero() {
		measureStart = time.Now()
	}
	measureTimer := time.NewTimer(timeout)
	defer measureTimer.Stop()
	sampleTicker := time.NewTicker(250 * time.Millisecond)
	defer sampleTicker.Stop()

	var warmupCaptured bool
	var warmupAt time.Time
	var warmupBytes int64
	var passStreak, failStreak int
	var lastEvalAt time.Time

sampleLoop:
	for {
		select {
		case <-doneCh:
			break sampleLoop
		case <-measureTimer.C:
			cancelStreams()
			<-doneCh
			break sampleLoop
		case <-ctx.Done():
			cancelStreams()
			<-doneCh
			break sampleLoop
		case <-sampleTicker.C:
			now := time.Now()
			elapsed := now.Sub(measureStart)
			cur := totalBytes.Load()
			if !warmupCaptured && elapsed >= warmup {
				warmupCaptured = true
				warmupAt = now
				warmupBytes = cur
				lastEvalAt = now
				continue
			}
			if !warmupCaptured || !s.cfg.SpeedTest.EarlyStop || minMBps <= 0 {
				continue
			}
			// Evaluate every ~500ms after warmup.
			if now.Sub(lastEvalAt) < 450*time.Millisecond {
				continue
			}
			lastEvalAt = now
			postElapsed := now.Sub(warmupAt).Seconds()
			if postElapsed <= 0 {
				continue
			}
			steadyMBps := float64(cur-warmupBytes) / 1000 / 1000 / postElapsed
			if postElapsed >= 2.0 && steadyMBps >= minMBps*1.2 {
				passStreak++
				failStreak = 0
				if passStreak >= 2 {
					cancelStreams()
					<-doneCh
					break sampleLoop
				}
			} else if postElapsed >= 1.5 && steadyMBps < minMBps*0.25 {
				failStreak++
				passStreak = 0
				if failStreak >= 2 {
					cancelStreams()
					<-doneCh
					break sampleLoop
				}
			} else {
				passStreak = 0
				failStreak = 0
			}
		}
	}

	endAt := time.Now()
	totalElapsed := endAt.Sub(measureStart).Seconds()
	bytesRead := totalBytes.Load()
	close(errCh)
	var firstErr error
	for e := range errCh {
		if e != nil && !errors.Is(e, context.Canceled) {
			if firstErr == nil {
				firstErr = e
			}
		}
	}
	if bytesRead == 0 || totalElapsed <= 0 {
		if firstErr != nil {
			return 0, firstErr
		}
		return 0, errors.New("speed test returned no data")
	}

	if warmupCaptured {
		postElapsed := endAt.Sub(warmupAt).Seconds()
		postBytes := bytesRead - warmupBytes
		if postElapsed >= 0.4 && postBytes > 0 {
			return float64(postBytes) / 1000 / 1000 / postElapsed, nil
		}
	}
	return float64(bytesRead) / 1000 / 1000 / totalElapsed, nil
}

func (s *Scanner) runHTTPSpeedStream(ctx context.Context, targetURL *url.URL, targetAddr string, handshakeTimeout time.Duration, totalBytes *atomic.Int64, markStarted func()) error {
	dialer := &net.Dialer{Timeout: handshakeTimeout}
	transport := &http.Transport{
		DialContext: func(dctx context.Context, network, address string) (net.Conn, error) {
			return dialer.DialContext(dctx, network, targetAddr)
		},
		TLSHandshakeTimeout: handshakeTimeout,
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
	}
	defer transport.CloseIdleConnections()

	httpURL := *targetURL
	if httpURL.Scheme == "ws" {
		httpURL.Scheme = "http"
	} else if httpURL.Scheme == "wss" {
		httpURL.Scheme = "https"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, httpURL.String(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", browserSpeedUserAgent)
	if tok := strings.TrimSpace(s.cfg.SpeedTest.Token); tok != "" {
		req.Header.Set("X-Speed-Token", tok)
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !strings.EqualFold(req.URL.Hostname(), httpURL.Hostname()) {
				return fmt.Errorf("speed test cross-host redirect blocked: %s", req.URL.Hostname())
			}
			if len(via) >= 3 {
				return errors.New("speed test too many redirects")
			}
			return nil
		},
	}
	maxBytes := s.cfg.SpeedTest.MaxBytes
	if maxBytes > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("speed test HTTP %d", resp.StatusCode)
	}
	markStarted()
	buf := make([]byte, 64*1024)
	var streamBytes int64
	for {
		n, rErr := resp.Body.Read(buf)
		if n > 0 {
			streamBytes += int64(n)
			totalBytes.Add(int64(n))
			if maxBytes > 0 && streamBytes >= maxBytes {
				return nil
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) || errors.Is(rErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				return nil
			}
			return rErr
		}
		if ctx.Err() != nil {
			return nil
		}
	}
}

func (s *Scanner) runWSSpeedStream(ctx context.Context, targetURL *url.URL, targetAddr string, handshakeTimeout time.Duration, totalBytes *atomic.Int64, markStarted func()) error {
	wsURL := *targetURL
	switch wsURL.Scheme {
	case "https":
		wsURL.Scheme = "wss"
	case "http":
		wsURL.Scheme = "ws"
	}
	dialer := websocket.Dialer{
		HandshakeTimeout:  handshakeTimeout,
		EnableCompression: false,
		NetDialContext: func(dctx context.Context, network, addr string) (net.Conn, error) {
			d := net.Dialer{Timeout: handshakeTimeout}
			return d.DialContext(dctx, network, targetAddr)
		},
	}
	hdr := http.Header{}
	hdr.Set("User-Agent", browserSpeedUserAgent)
	hdr.Set("X-Speed-Flow", "credit")
	if tok := strings.TrimSpace(s.cfg.SpeedTest.Token); tok != "" {
		hdr.Set("X-Speed-Token", tok)
	}
	conn, resp, err := dialer.DialContext(ctx, wsURL.String(), hdr)
	if err != nil {
		if resp != nil {
			return fmt.Errorf("speed test WS HTTP %d", resp.StatusCode)
		}
		return err
	}
	defer conn.Close()
	markStarted()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	const wsAckStep = int64(512 * 1024)
	maxBytes := s.cfg.SpeedTest.MaxBytes
	var readBytes, ackedBytes int64
	for {
		_, data, rErr := conn.ReadMessage()
		if len(data) > 0 {
			n := int64(len(data))
			if maxBytes > 0 && readBytes+n >= maxBytes {
				take := maxBytes - readBytes
				if take > 0 {
					totalBytes.Add(take)
					readBytes += take
				}
				return nil
			}
			totalBytes.Add(n)
			readBytes += n
			if ctx.Err() == nil && readBytes-ackedBytes >= wsAckStep {
				ackedBytes += wsAckStep
				_ = conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_ = conn.WriteMessage(websocket.TextMessage, []byte("a"))
			}
		}
		if rErr != nil {
			if ctx.Err() != nil || websocket.IsCloseError(rErr, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				return nil
			}
			return rErr
		}
	}
}

func (s *Scanner) rankTCP(ctx context.Context, candidates []netip.Addr) ([]rankedIP, map[string]int) {
	jobs := make(chan netip.Addr)
	results := make(chan rankedIP, len(candidates))
	failures := make(chan string, len(candidates))
	workers := min(s.cfg.Concurrency, len(candidates))
	tcpTimeout := s.cfg.DialTimeout.Value()
	if s.cfg.ScanTCPTimeoutMS >= 200 {
		tcpTimeout = time.Duration(s.cfg.ScanTCPTimeoutMS) * time.Millisecond
	}
	pruneByLatency := strings.ToLower(strings.TrimSpace(s.cfg.ScanProbeMode)) != "icmp" && s.cfg.MaxLatency.Value() > 0
	maxLat := s.cfg.MaxLatency.Value()
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dialer := net.Dialer{Timeout: tcpTimeout}
			for ip := range jobs {
				started := time.Now()
				conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(s.cfg.TargetPort)))
				if err != nil {
					kind := "tcp_connect"
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						kind = "tcp_timeout"
					}
					failures <- kind
					continue
				}
				lat := time.Since(started)
				_ = conn.Close()
				if pruneByLatency && lat > maxLat {
					failures <- "tcp_latency"
					continue
				}
				results <- rankedIP{IP: ip, Latency: lat}
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, ip := range candidates {
			select {
			case jobs <- ip:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results); close(failures) }()
	ranked := make([]rankedIP, 0, len(candidates))
	counts := map[string]int{}
	for results != nil || failures != nil {
		select {
		case item, ok := <-results:
			if !ok {
				results = nil
			} else {
				ranked = append(ranked, item)
			}
		case kind, ok := <-failures:
			if !ok {
				failures = nil
			} else {
				counts[kind]++
			}
		}
	}
	sort.Slice(ranked, func(i, j int) bool { return ranked[i].Latency < ranked[j].Latency })
	return ranked, counts
}

func (s *Scanner) Probe(ctx context.Context, ip netip.Addr) (Result, error) {
	return s.ProbeWithMode(ctx, ip, s.cfg.ProbeMode)
}

func (s *Scanner) ProbeWithMode(ctx context.Context, ip netip.Addr, mode string) (Result, error) {
	return s.ProbeWithModeAndMaxLatency(ctx, ip, mode, s.cfg.MaxLatency.Value())
}

// ProbeWithModeAndMaxLatency probes an IP using the specified mode and an explicit
// latency limit (e.g. a wider hysteresis limit for in-pool health checks).
func (s *Scanner) ProbeWithModeAndMaxLatency(ctx context.Context, ip netip.Addr, mode string, maxLatency time.Duration) (Result, error) {
	if maxLatency <= 0 {
		maxLatency = s.cfg.MaxLatency.Value()
	}
	var result Result
	var err error
	switch mode {
	case "tcp":
		result, err = s.probeTCP(ctx, ip, maxLatency)
	case "icmp":
		result, err = s.probeICMP(ctx, ip, maxLatency)
	default:
		return s.probeHTTP(ctx, ip, maxLatency)
	}
	if err != nil {
		return Result{}, err
	}
	if s.cfg.AvailabilityCheckEnabled {
		colo, err := s.probeAvailability(ctx, ip)
		if err != nil {
			kind := "availability"
			var pe *ProbeError
			if errors.As(err, &pe) {
				kind += "_" + pe.Kind
			}
			return Result{}, probeError(kind, fmt.Errorf("可用性验证失败: %w", err))
		}
		if colo != "" {
			result.Colo = colo
		}
	}
	return result, nil
}

// probeAvailability validates the configured business URL, TLS/SNI certificate,
// expected HTTP status, CDN identity, and PoP filters without mixing the HTTP
// round-trip into TCP/ICMP latency limits.
func (s *Scanner) probeAvailability(ctx context.Context, ip netip.Addr) (string, error) {
	u, _ := url.Parse(s.cfg.CheckURL)
	provider := hubproto.NormalizeProvider(s.cfg.Provider)
	needBody := provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) && u.Path == "/cdn-cgi/trace"
	status, body, hdrs, _, _, err := s.requestDetailed(ctx, ip, u.RequestURI(), needBody)
	if err != nil {
		return "", err
	}
	if status != s.cfg.ExpectedStatus {
		return "", probeError("status", fmt.Errorf("状态码 %d，期望 %d", status, s.cfg.ExpectedStatus))
	}
	if err := verifyCDNIdentity(provider, hdrs); err != nil {
		return "", err
	}
	colo := extractPopFromResponse(provider, hdrs, body)
	if colo == "" && provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) {
		_, traceBody, err := s.request(ctx, ip, "/cdn-cgi/trace", true)
		if err != nil {
			return "", probeError("trace", fmt.Errorf("读取 colo: %w", err))
		}
		colo = strings.ToUpper(strings.TrimSpace(traceValue(traceBody, "colo")))
	}
	if err := s.checkColoFilters(colo); err != nil {
		return "", err
	}
	return colo, nil
}

// ProbeHealthWithModeAndMaxLatency probes an in-pool IP for periodic health monitoring.
// For HTTP mode, it uses a bounded keep-alive connection pool (max 5 uses / 60s age)
// with transparent single retry on stale-connection failures. TCP/ICMP delegate directly.
func (s *Scanner) ProbeHealthWithModeAndMaxLatency(ctx context.Context, ip netip.Addr, mode string, maxLatency time.Duration) (Result, error) {
	return s.ProbeHealthWithModeAndMaxLatencyAndMaxUses(ctx, ip, mode, maxLatency, healthKeepAliveMaxUses)
}

// ProbeHealthWithModeAndMaxLatencyAndMaxUses is like ProbeHealthWithModeAndMaxLatency
// with a caller-specified keep-alive reuse limit (e.g. 2 for Top-5 pool IPs).
func (s *Scanner) ProbeHealthWithModeAndMaxLatencyAndMaxUses(ctx context.Context, ip netip.Addr, mode string, maxLatency time.Duration, maxUses int) (Result, error) {
	if maxLatency <= 0 {
		maxLatency = s.cfg.MaxLatency.Value()
	}
	if maxUses <= 0 {
		maxUses = healthKeepAliveMaxUses
	}
	switch mode {
	case "tcp", "icmp":
		return s.ProbeWithModeAndMaxLatency(ctx, ip, mode, maxLatency)
	default:
		return s.probeHTTPKeepAlive(ctx, ip, maxLatency, maxUses)
	}
}

func (s *Scanner) httpHandshakeLimit(maxLatency time.Duration) time.Duration {
	handshakeLimit := max(maxLatency*8, 2500*time.Millisecond)
	if dt := s.cfg.DialTimeout.Value(); dt > 0 && handshakeLimit > dt {
		handshakeLimit = dt
	}
	return handshakeLimit
}

func (s *Scanner) probeHTTP(ctx context.Context, ip netip.Addr, maxLatency time.Duration) (Result, error) {
	u, _ := url.Parse(s.cfg.CheckURL)
	provider := hubproto.NormalizeProvider(s.cfg.Provider)
	method := preferredProbeMethod(provider, u)
	needBody := method != http.MethodHead && provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) && u.Path == "/cdn-cgi/trace"
	status, body, hdrs, handshakeDur, ttfb, err := s.requestDetailed(ctx, ip, u.RequestURI(), needBody)
	if err != nil {
		return Result{}, err
	}
	if s.cfg.AvailabilityCheckEnabled {
		if status != s.cfg.ExpectedStatus {
			return Result{}, probeError("availability_status", fmt.Errorf("状态码 %d，期望 %d", status, s.cfg.ExpectedStatus))
		}
		if err := verifyCDNIdentity(provider, hdrs); err != nil {
			return Result{}, err
		}
	}
	handshakeLimit := s.httpHandshakeLimit(maxLatency)
	if handshakeDur > handshakeLimit {
		return Result{}, probeError("handshake_latency", fmt.Errorf("握手耗时 %s 超过上限 %s", handshakeDur, handshakeLimit))
	}
	if ttfb > maxLatency {
		return Result{}, probeError("latency", fmt.Errorf("延迟 %s 超过限制 %s", ttfb, maxLatency))
	}
	colo := extractPopFromResponse(provider, hdrs, body)
	if colo == "" && provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) {
		_, traceBody, err := s.request(ctx, ip, "/cdn-cgi/trace", true)
		if err != nil {
			return Result{}, probeError("trace", fmt.Errorf("读取 colo: %w", err))
		}
		colo = strings.ToUpper(strings.TrimSpace(traceValue(traceBody, "colo")))
	}
	if err := s.checkColoFilters(colo); err != nil {
		return Result{}, err
	}
	return Result{IP: ip, LatencyMS: ttfb.Milliseconds(), HandshakeMS: handshakeDur.Milliseconds(), Reused: false, Colo: colo, CheckedAt: time.Now().UTC()}, nil
}

func (s *Scanner) dialHealthConn(ctx context.Context, ip netip.Addr) (*healthConn, time.Duration, error) {
	u, _ := url.Parse(s.cfg.CheckURL)
	host := u.Hostname()
	serverName := s.cfg.TLSServerName
	if serverName == "" {
		serverName = host
	}
	dialer := &net.Dialer{Timeout: s.cfg.DialTimeout.Value()}
	address := net.JoinHostPort(ip.String(), fmt.Sprint(s.cfg.TargetPort))
	hsStart := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		kind := "connect"
		if errors.Is(err, context.Canceled) {
			kind = "canceled"
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			kind = "timeout"
		}
		return nil, 0, probeError(kind, err)
	}
	if dt := s.cfg.DialTimeout.Value(); dt > 0 {
		_ = conn.SetDeadline(time.Now().Add(dt))
	}
	if s.cfg.TLS {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: s.cfg.InsecureSkipVerify}) // #nosec G402: explicit opt-in configuration
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, time.Since(hsStart), probeError("tls", err)
		}
		conn = tlsConn
	}
	return &healthConn{
		conn:      conn,
		reader:    bufio.NewReader(conn),
		createdAt: time.Now(),
	}, time.Since(hsStart), nil
}

func (s *Scanner) probeHTTPKeepAlive(ctx context.Context, ip netip.Addr, maxLatency time.Duration, maxUses int) (Result, error) {
	if maxUses <= 0 {
		maxUses = healthKeepAliveMaxUses
	}
	u, _ := url.Parse(s.cfg.CheckURL)
	provider := hubproto.NormalizeProvider(s.cfg.Provider)
	method := preferredProbeMethod(provider, u)
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	needBody := method != http.MethodHead && provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) && u.Path == "/cdn-cgi/trace"
	reqBytes := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfnat-linux/1\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n", method, path, u.Host)

	var (
		hc           *healthConn
		reused       bool
		handshakeDur time.Duration
		status       int
		body         string
		hdrs         http.Header
		ttfb         time.Duration
		reusable     bool
	)

	for attempt := 0; attempt < 2; attempt++ {
		if attempt == 0 {
			hc = s.checkoutHealthConn(ip, maxUses)
			reused = hc != nil
		} else {
			hc = nil
			reused = false
		}
		if hc == nil {
			var err error
			hc, handshakeDur, err = s.dialHealthConn(ctx, ip)
			if err != nil {
				return Result{}, err
			}
		} else if dt := s.cfg.DialTimeout.Value(); dt > 0 {
			_ = hc.conn.SetDeadline(time.Now().Add(dt))
		}

		hc.uses++
		reqStart := time.Now()
		if _, err := io.WriteString(hc.conn, reqBytes); err != nil {
			_ = hc.conn.Close()
			if reused && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return Result{}, probeError("http", err)
		}
		resp, err := http.ReadResponse(hc.reader, &http.Request{Method: method})
		ttfb = time.Since(reqStart)
		if err != nil {
			_ = hc.conn.Close()
			if reused && ctx.Err() == nil && attempt == 0 {
				continue
			}
			return Result{}, probeError("http", err)
		}

		// Always drain response body (bounded to 64KiB) before considering connection reuse.
		drainedFully := true
		if method != http.MethodHead {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, healthKeepAliveMaxBodyBytes+1))
			closeErr := resp.Body.Close()
			drainedFully = readErr == nil && closeErr == nil && len(data) <= healthKeepAliveMaxBodyBytes
			if needBody {
				if len(data) > 32<<10 {
					body = string(data[:32<<10])
				} else {
					body = string(data)
				}
			}
		} else {
			_ = resp.Body.Close()
		}
		hdrs = resp.Header
		status = resp.StatusCode
		reusable = !resp.Close && resp.ProtoAtLeast(1, 1) && drainedFully && ctx.Err() == nil
		break
	}

	if reusable {
		_ = hc.conn.SetDeadline(time.Time{})
	}
	dropConn := func() {
		if hc != nil && hc.conn != nil {
			_ = hc.conn.Close()
			hc = nil
		}
	}

	if s.cfg.AvailabilityCheckEnabled {
		if status != s.cfg.ExpectedStatus {
			dropConn()
			return Result{}, probeError("availability_status", fmt.Errorf("状态码 %d，期望 %d", status, s.cfg.ExpectedStatus))
		}
		if err := verifyCDNIdentity(provider, hdrs); err != nil {
			dropConn()
			return Result{}, err
		}
	}
	if !reused {
		handshakeLimit := s.httpHandshakeLimit(maxLatency)
		if handshakeDur > handshakeLimit {
			dropConn()
			return Result{}, probeError("handshake_latency", fmt.Errorf("握手耗时 %s 超过上限 %s", handshakeDur, handshakeLimit))
		}
	}
	if ttfb > maxLatency {
		dropConn()
		return Result{}, probeError("latency", fmt.Errorf("延迟 %s 超过限制 %s", ttfb, maxLatency))
	}
	colo := extractPopFromResponse(provider, hdrs, body)
	if colo == "" && provider == hubproto.ProviderCloudflare && (len(s.cfg.Colos) > 0 || len(s.cfg.ExcludeColos) > 0) {
		_, traceBody, err := s.request(ctx, ip, "/cdn-cgi/trace", true)
		if err != nil {
			dropConn()
			return Result{}, probeError("trace", fmt.Errorf("读取 colo: %w", err))
		}
		colo = strings.ToUpper(strings.TrimSpace(traceValue(traceBody, "colo")))
	}
	if err := s.checkColoFilters(colo); err != nil {
		dropConn()
		return Result{}, err
	}
	if reusable && hc != nil {
		s.returnHealthConn(ip, hc, maxUses)
	} else {
		dropConn()
	}
	hsMS := int64(0)
	if !reused {
		hsMS = handshakeDur.Milliseconds()
	}
	return Result{IP: ip, LatencyMS: ttfb.Milliseconds(), HandshakeMS: hsMS, Reused: reused, Colo: colo, CheckedAt: time.Now().UTC()}, nil
}

func (s *Scanner) probeTCP(ctx context.Context, ip netip.Addr, maxLatency time.Duration) (Result, error) {
	dialer := net.Dialer{Timeout: s.cfg.DialTimeout.Value()}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), fmt.Sprint(s.cfg.TargetPort)))
	latency := time.Since(start)
	if err != nil {
		kind := "tcp_connect"
		if errors.Is(err, context.Canceled) {
			kind = "canceled"
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			kind = "tcp_timeout"
		}
		return Result{}, probeError(kind, err)
	}
	_ = conn.Close()
	if latency > maxLatency {
		return Result{}, probeError("latency", fmt.Errorf("延迟 %s 超过限制 %s", latency, maxLatency))
	}
	return Result{IP: ip, LatencyMS: latency.Milliseconds(), CheckedAt: time.Now().UTC()}, nil
}

func (s *Scanner) probeICMP(ctx context.Context, ip netip.Addr, maxLatency time.Duration) (Result, error) {
	timeout := max(1, int(s.cfg.DialTimeout.Value().Round(time.Second)/time.Second))
	args := []string{"-c", "1", "-W", fmt.Sprint(timeout), ip.String()}
	if ip.Is6() {
		args = append([]string{"-6"}, args...)
	}
	start := time.Now()
	out, err := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	latency := time.Since(start)
	if err != nil {
		kind := "icmp"
		if errors.Is(ctx.Err(), context.Canceled) {
			kind = "canceled"
		}
		return Result{}, probeError(kind, fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out))))
	}
	if parsed, ok := parsePingLatency(string(out)); ok {
		latency = parsed
	}
	if latency > maxLatency {
		return Result{}, probeError("latency", fmt.Errorf("延迟 %s 超过限制 %s", latency, maxLatency))
	}
	return Result{IP: ip, LatencyMS: latency.Milliseconds(), CheckedAt: time.Now().UTC()}, nil
}

func parsePingLatency(output string) (time.Duration, bool) {
	for _, field := range strings.Fields(output) {
		if strings.HasPrefix(field, "time=") || strings.HasPrefix(field, "time<") {
			value := strings.TrimPrefix(strings.TrimPrefix(field, "time="), "time<")
			value = strings.TrimSuffix(value, "ms")
			ms, err := strconv.ParseFloat(value, 64)
			if err != nil {
				return 0, false
			}
			return time.Duration(ms * float64(time.Millisecond)), true
		}
	}
	return 0, false
}

func (s *Scanner) request(ctx context.Context, ip netip.Addr, path string, readBody bool) (int, string, error) {
	status, body, _, _, _, err := s.requestDetailed(ctx, ip, path, readBody)
	return status, body, err
}

func (s *Scanner) requestDetailed(ctx context.Context, ip netip.Addr, path string, readBody bool) (int, string, http.Header, time.Duration, time.Duration, error) {
	u, _ := url.Parse(s.cfg.CheckURL)
	provider := hubproto.NormalizeProvider(s.cfg.Provider)
	method := http.MethodGet
	if path == u.RequestURI() {
		method = preferredProbeMethod(provider, u)
	}
	host := u.Hostname()
	serverName := s.cfg.TLSServerName
	if serverName == "" {
		serverName = host
	}
	dialer := &net.Dialer{Timeout: s.cfg.DialTimeout.Value()}
	address := net.JoinHostPort(ip.String(), fmt.Sprint(s.cfg.TargetPort))
	hsStart := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		kind := "connect"
		if errors.Is(err, context.Canceled) {
			kind = "canceled"
		} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
			kind = "timeout"
		}
		return 0, "", nil, 0, 0, probeError(kind, err)
	}
	defer conn.Close()
	deadline := time.Now().Add(s.cfg.DialTimeout.Value())
	_ = conn.SetDeadline(deadline)
	if s.cfg.TLS {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: s.cfg.InsecureSkipVerify}) // #nosec G402: explicit opt-in configuration
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return 0, "", nil, time.Since(hsStart), 0, probeError("tls", err)
		}
		conn = tlsConn
	}
	handshakeDur := time.Since(hsStart)
	if path == "" {
		path = "/"
	}
	reqStart := time.Now()
	req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: cfnat-linux/1\r\nAccept: */*\r\nConnection: close\r\n\r\n", method, path, u.Host)
	if _, err := io.WriteString(conn, req); err != nil {
		return 0, "", nil, handshakeDur, 0, probeError("http", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: method})
	ttfb := time.Since(reqStart)
	if err != nil {
		return 0, "", nil, handshakeDur, ttfb, probeError("http", err)
	}
	defer resp.Body.Close()
	body := ""
	if readBody && method != http.MethodHead {
		data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
		if err != nil {
			return 0, "", resp.Header, handshakeDur, ttfb, probeError("http", err)
		}
		body = string(data)
	}
	return resp.StatusCode, body, resp.Header, handshakeDur, ttfb, nil
}

var nonHubSlugRe = regexp.MustCompile(`[^A-Za-z0-9_.-]+`)

func hubProfileSlug(name string) string {
	s := strings.Trim(nonHubSlugRe.ReplaceAllString(strings.TrimSpace(name), "-"), "-")
	if len(s) > 80 {
		s = s[:80]
	}
	if s == "" {
		return "default"
	}
	return s
}

func (s *Scanner) effectiveIPSources() []string {
	sources := make([]string, 0, len(s.cfg.IPSources)+len(s.cfg.NodeHub.SelectedProfiles))
	sources = append(sources, s.cfg.IPSources...)
	if s.cfg.NodeHub.Enabled && len(s.cfg.NodeHub.SelectedProfiles) > 0 {
		dir := config.HubSourcesDir(s.cfg)
		seen := make(map[string]struct{}, len(s.cfg.NodeHub.SelectedProfiles))
		for _, name := range s.cfg.NodeHub.SelectedProfiles {
			slug := hubProfileSlug(name)
			if _, ok := seen[slug]; ok {
				continue
			}
			seen[slug] = struct{}{}
			p := filepath.Join(dir, slug+".txt")
			if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
				sources = append(sources, p)
			}
		}
	}
	return sources
}

func (s *Scanner) readPrefixes(ctx context.Context) ([]netip.Prefix, error) {
	sources := s.effectiveIPSources()
	if len(sources) == 0 {
		return nil, errors.New("未配置任何本地或管理端 IP 源")
	}
	var prefixes []netip.Prefix
	seen := make(map[netip.Prefix]struct{})
	for _, source := range sources {
		data, err := s.readSource(ctx, source)
		if err != nil {
			s.logger.Warn("IP 来源读取失败", "source", source, "error", err)
			continue
		}
		parsedPrefixes, ignored := parsePrefixesFromSource(data, s.cfg.Provider, s.cfg.IPVersion)
		parsed := 0
		for _, prefix := range parsedPrefixes {
			if _, ok := seen[prefix]; !ok {
				seen[prefix] = struct{}{}
				prefixes = append(prefixes, prefix)
				parsed++
			}
		}
		s.logger.Info("IP 来源已载入", "source", source, "provider", hubproto.NormalizeProvider(s.cfg.Provider), "parsed", parsed, "ignored", ignored)
	}
	if len(prefixes) == 0 {
		return nil, errors.New("所有 IP 来源均不可用或没有匹配的 CIDR")
	}
	return prefixes, nil
}

func (s *Scanner) readSource(ctx context.Context, source string) ([]byte, error) {
	if strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://") {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
		if err != nil {
			return nil, err
		}
		resp, err := s.client.Do(req)
		if err != nil {
			if cached, cacheErr := s.readCache(source); cacheErr == nil {
				s.logger.Warn("远程 IP 来源不可用，使用本地缓存", "source", source, "error", err)
				return cached, nil
			}
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			if cached, cacheErr := s.readCache(source); cacheErr == nil {
				s.logger.Warn("远程 IP 来源返回异常，使用本地缓存", "source", source, "status", resp.StatusCode)
				return cached, nil
			}
			return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
		if err == nil {
			s.writeCache(source, data)
		}
		return data, err
	}
	trimmed := strings.TrimSpace(source)
	if _, err := netip.ParsePrefix(trimmed); err == nil {
		return []byte(trimmed), nil
	}
	if _, err := netip.ParseAddr(trimmed); err == nil {
		return []byte(trimmed), nil
	}
	return os.ReadFile(source)
}

func (s *Scanner) cachePath(source string) string {
	if s.cfg.SourceCacheDir == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(source))
	return fmt.Sprintf("%s/%x.txt", strings.TrimRight(s.cfg.SourceCacheDir, "/"), sum[:8])
}

func (s *Scanner) readCache(source string) ([]byte, error) {
	path := s.cachePath(source)
	if path == "" {
		return nil, os.ErrNotExist
	}
	return os.ReadFile(path)
}

func (s *Scanner) writeCache(source string, data []byte) {
	path := s.cachePath(source)
	if path == "" {
		return
	}
	if err := os.MkdirAll(s.cfg.SourceCacheDir, 0750); err != nil {
		return
	}
	if err := os.WriteFile(path, data, 0640); err != nil {
		s.logger.Debug("IP 来源缓存写入失败", "error", err)
	}
}

func formatCounts(counts map[string]int) string {
	if len(counts) == 0 {
		return "无响应或扫描被中断"
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%d", key, counts[key]))
	}
	return strings.Join(parts, ", ")
}

func mergeCounts(dst, src map[string]int) {
	for key, value := range src {
		dst[key] += value
	}
}

func filterBlacklist(candidates []netip.Addr, blacklist []string) []netip.Addr {
	if len(candidates) == 0 || len(blacklist) == 0 {
		return candidates
	}
	blockedIPs := make(map[netip.Addr]struct{})
	blockedPrefixes := []netip.Prefix{}
	for _, item := range blacklist {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if strings.Contains(item, "/") {
			prefix, err := netip.ParsePrefix(item)
			if err == nil {
				blockedPrefixes = append(blockedPrefixes, prefix.Masked())
			}
			continue
		}
		ip, err := netip.ParseAddr(item)
		if err == nil {
			blockedIPs[ip] = struct{}{}
		}
	}
	filtered := candidates[:0]
	for _, ip := range candidates {
		if _, ok := blockedIPs[ip]; ok {
			continue
		}
		blocked := false
		for _, prefix := range blockedPrefixes {
			if prefix.Contains(ip) {
				blocked = true
				break
			}
		}
		if !blocked {
			filtered = append(filtered, ip)
		}
	}
	return filtered
}

func generateCandidates(prefixes []netip.Prefix, random bool, limit int) ([]netip.Addr, error) {
	if len(prefixes) == 0 || limit < 1 {
		return nil, errors.New("无候选网段")
	}
	result := make([]netip.Addr, 0, limit)
	seen := make(map[netip.Addr]struct{}, limit)
	if random {
		attempts := 0
		for len(result) < limit && attempts < limit*20 {
			prefix := prefixes[attempts%len(prefixes)]
			ip, err := randomAddr(prefix)
			if err != nil {
				return nil, err
			}
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				result = append(result, ip)
			}
			attempts++
		}
		return result, nil
	}
	for _, prefix := range prefixes {
		for ip := prefix.Addr(); prefix.Contains(ip) && len(result) < limit; ip = ip.Next() {
			if _, ok := seen[ip]; !ok {
				seen[ip] = struct{}{}
				result = append(result, ip)
			}
		}
		if len(result) == limit {
			break
		}
	}
	return result, nil
}

func randomAddr(prefix netip.Prefix) (netip.Addr, error) {
	bits := 128
	base := prefix.Addr().As16()
	if prefix.Addr().Is4() {
		bits = 32
	}
	hostBits := bits - prefix.Bits()
	var random [16]byte
	if _, err := cryptorand.Read(random[:]); err != nil {
		return netip.Addr{}, err
	}
	if bits == 32 {
		base4 := prefix.Addr().As4()
		baseNum := binary.BigEndian.Uint32(base4[:])
		randomNum := binary.BigEndian.Uint32(random[:4])
		var mask uint32
		if hostBits == 32 {
			mask = ^uint32(0)
		} else if hostBits > 0 {
			mask = (uint32(1) << hostBits) - 1
		}
		var out [4]byte
		binary.BigEndian.PutUint32(out[:], baseNum|(randomNum&mask))
		return netip.AddrFrom4(out), nil
	}
	for bit := prefix.Bits(); bit < 128; bit++ {
		byteIndex, bitIndex := bit/8, uint(7-bit%8)
		if random[byteIndex]&(1<<bitIndex) != 0 {
			base[byteIndex] |= 1 << bitIndex
		}
	}
	return netip.AddrFrom16(base), nil
}

func traceValue(body, key string) string {
	for _, line := range strings.Split(body, "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(parts) == 2 && parts[0] == key {
			return parts[1]
		}
	}
	return ""
}

func contains(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}
