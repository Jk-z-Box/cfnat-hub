package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/scanner"
)

const (
	breakerFailThreshold = 2
	breakerSkipDuration  = 15 * time.Second
	maxSerialFallback    = 5
	maxSerialNoHedge     = 8
	tcpKeepAlivePeriod   = 30 * time.Second
)

type Options struct {
	Timeout      time.Duration
	HedgeEnabled bool
	HedgeDelayMS int // 0 = adaptive clamp(rtt*2.2, 120ms, 350ms)
	HedgeWidth   int // 2..4
}

type DialEvent struct {
	IP         netip.Addr
	Kind       string // "hedge_lost" | "dial_failed"
	DurationMS int64
}

type StatsSnapshot struct {
	TotalDials   uint64 `json:"total_dials"`
	HedgeStarted uint64 `json:"hedge_started"`
	HedgeWins    uint64 `json:"hedge_wins"`
	DialFailures uint64 `json:"dial_failures"`
}

type Server struct {
	listen     string
	targetPort int
	logger     *slog.Logger
	pool       atomic.Value
	opts       atomic.Value
	enabled    atomic.Bool

	observerMu sync.RWMutex
	observer   func(DialEvent)

	breakerMu  sync.Mutex
	failStreak map[netip.Addr]int
	skipUntil  map[netip.Addr]time.Time

	totalDials   atomic.Uint64
	hedgeStarted atomic.Uint64
	hedgeWins    atomic.Uint64
	dialFailures atomic.Uint64

	dialFunc func(ctx context.Context, target string, timeout time.Duration) (net.Conn, error)
}

func New(listen string, targetPort int, timeout time.Duration, logger *slog.Logger) *Server {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	s := &Server{
		listen:     listen,
		targetPort: targetPort,
		logger:     logger,
		failStreak: make(map[netip.Addr]int),
		skipUntil:  make(map[netip.Addr]time.Time),
	}
	s.pool.Store([]scanner.Result{})
	s.opts.Store(Options{
		Timeout:      timeout,
		HedgeEnabled: true,
		HedgeDelayMS: 0,
		HedgeWidth:   3,
	})
	s.enabled.Store(true)
	return s
}

func (s *Server) UpdateOptions(opts Options) {
	if opts.Timeout <= 0 {
		opts.Timeout = 3 * time.Second
	}
	if opts.HedgeWidth < 2 || opts.HedgeWidth > 4 {
		opts.HedgeWidth = 3
	}
	if opts.HedgeDelayMS < 0 {
		opts.HedgeDelayMS = 0
	}
	s.opts.Store(opts)
}

func (s *Server) loadOptions() Options {
	if v := s.opts.Load(); v != nil {
		return v.(Options)
	}
	return Options{Timeout: 3 * time.Second, HedgeEnabled: true, HedgeWidth: 3}
}

func (s *Server) SetDialObserver(fn func(DialEvent)) {
	s.observerMu.Lock()
	s.observer = fn
	s.observerMu.Unlock()
}

func (s *Server) emitDialEvent(ev DialEvent) {
	s.observerMu.RLock()
	fn := s.observer
	s.observerMu.RUnlock()
	if fn != nil {
		fn(ev)
	}
}

func (s *Server) Stats() StatsSnapshot {
	return StatsSnapshot{
		TotalDials:   s.totalDials.Load(),
		HedgeStarted: s.hedgeStarted.Load(),
		HedgeWins:    s.hedgeWins.Load(),
		DialFailures: s.dialFailures.Load(),
	}
}

func (s *Server) Update(results []scanner.Result) {
	copyOf := append([]scanner.Result(nil), results...)
	s.pool.Store(copyOf)
	s.logger.Debug("转发池已更新", "targets", len(copyOf))
}

func (s *Server) Enabled() bool {
	return s.enabled.Load()
}

func (s *Server) SetEnabled(enabled bool) {
	s.enabled.Store(enabled)
	if enabled {
		s.logger.Info("TCP 转发已恢复")
	} else {
		s.logger.Info("TCP 转发已暂停")
	}
}

func (s *Server) Toggle() bool {
	next := !s.enabled.Load()
	s.SetEnabled(next)
	return next
}

func (s *Server) Serve(ctx context.Context, ready chan<- error) error {
	lc := net.ListenConfig{}
	listener, err := lc.Listen(ctx, "tcp", s.listen)
	if err != nil {
		if ready != nil {
			ready <- err
		}
		return err
	}
	defer listener.Close()
	go func() { <-ctx.Done(); _ = listener.Close() }()
	s.logger.Info("TCP 转发服务已启动", "listen", s.listen, "target_port", s.targetPort)
	if ready != nil {
		ready <- nil
	}
	var connections sync.WaitGroup
	defer connections.Wait()
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.logger.Warn("接受连接失败", "error", err)
			continue
		}
		connections.Add(1)
		go func() { defer connections.Done(); s.handle(ctx, conn) }()
	}
}

func tuneTCPConn(c net.Conn) {
	if tcp, ok := c.(*net.TCPConn); ok {
		_ = tcp.SetNoDelay(true)
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(tcpKeepAlivePeriod)
	}
}

func (s *Server) dialTCP(ctx context.Context, target string, timeout time.Duration) (net.Conn, error) {
	if s.dialFunc != nil {
		return s.dialFunc(ctx, target, timeout)
	}
	dialer := net.Dialer{Timeout: timeout, KeepAlive: tcpKeepAlivePeriod}
	return dialer.DialContext(ctx, "tcp", target)
}

func (s *Server) partitionByBreaker(pool []scanner.Result) []scanner.Result {
	if len(pool) <= 1 {
		return pool
	}
	now := time.Now()
	s.breakerMu.Lock()
	var ready, skipped []scanner.Result
	for _, r := range pool {
		if until, ok := s.skipUntil[r.IP]; ok {
			if now.Before(until) {
				skipped = append(skipped, r)
				continue
			}
			delete(s.skipUntil, r.IP)
		}
		ready = append(ready, r)
	}
	s.breakerMu.Unlock()
	if len(skipped) == 0 {
		return pool
	}
	out := make([]scanner.Result, 0, len(pool))
	out = append(out, ready...)
	out = append(out, skipped...)
	return out
}

func (s *Server) recordDialSuccess(ip netip.Addr) {
	s.breakerMu.Lock()
	delete(s.failStreak, ip)
	delete(s.skipUntil, ip)
	s.breakerMu.Unlock()
}

func (s *Server) recordDialFailure(ip netip.Addr, dur time.Duration) {
	s.breakerMu.Lock()
	s.failStreak[ip]++
	if s.failStreak[ip] >= breakerFailThreshold {
		s.skipUntil[ip] = time.Now().Add(breakerSkipDuration)
		s.failStreak[ip] = 0
	}
	s.breakerMu.Unlock()
	s.emitDialEvent(DialEvent{IP: ip, Kind: "dial_failed", DurationMS: dur.Milliseconds()})
}

func adaptiveHedgeDelay(candidates []scanner.Result, opts Options) time.Duration {
	if opts.HedgeDelayMS > 0 {
		return time.Duration(opts.HedgeDelayMS) * time.Millisecond
	}
	if len(candidates) > 0 && candidates[0].LatencyMS > 0 {
		d := time.Duration(float64(candidates[0].LatencyMS)*2.2) * time.Millisecond
		if d < 120*time.Millisecond {
			return 120 * time.Millisecond
		}
		if d > 350*time.Millisecond {
			return 350 * time.Millisecond
		}
		return d
	}
	return 180 * time.Millisecond
}

type dialWinner struct {
	idx  int
	ip   netip.Addr
	conn net.Conn
	dur  time.Duration
}

type dialFail struct {
	idx     int
	ip      netip.Addr
	genuine bool
	dur     time.Duration
	err     error
}

func (s *Server) dialSerial(ctx context.Context, candidates []scanner.Result, opts Options) (net.Conn, netip.Addr, error) {
	var lastErr error
	for _, selected := range candidates {
		if ctx.Err() != nil {
			return nil, netip.Addr{}, ctx.Err()
		}
		target := net.JoinHostPort(selected.IP.String(), fmt.Sprint(s.targetPort))
		started := time.Now()
		conn, err := s.dialTCP(ctx, target, opts.Timeout)
		dur := time.Since(started)
		if err == nil {
			s.recordDialSuccess(selected.IP)
			return conn, selected.IP, nil
		}
		lastErr = err
		if ctx.Err() == nil {
			s.recordDialFailure(selected.IP, dur)
		}
	}
	if lastErr == nil {
		lastErr = errors.New("no candidates available")
	}
	return nil, netip.Addr{}, lastErr
}

func (s *Server) dialTarget(ctx context.Context, candidates []scanner.Result, opts Options) (net.Conn, netip.Addr, error) {
	s.totalDials.Add(1)
	if len(candidates) == 0 {
		s.dialFailures.Add(1)
		return nil, netip.Addr{}, errors.New("empty forwarding pool")
	}
	if !opts.HedgeEnabled || len(candidates) <= 1 {
		limit := min(len(candidates), maxSerialNoHedge)
		conn, ip, err := s.dialSerial(ctx, candidates[:limit], opts)
		if err != nil {
			s.dialFailures.Add(1)
		}
		return conn, ip, err
	}

	width := opts.HedgeWidth
	if width < 2 {
		width = 2
	}
	if width > 4 {
		width = 4
	}
	width = min(width, len(candidates))

	hedgeDelay := adaptiveHedgeDelay(candidates, opts)
	dialCtx, dialCancel := context.WithCancel(ctx)
	defer dialCancel()

	var won atomic.Bool
	winCh := make(chan dialWinner, 1)
	errCh := make(chan dialFail, width)

	launch := func(idx int) {
		selected := candidates[idx]
		target := net.JoinHostPort(selected.IP.String(), fmt.Sprint(s.targetPort))
		go func() {
			started := time.Now()
			conn, err := s.dialTCP(dialCtx, target, opts.Timeout)
			dur := time.Since(started)
			if err == nil {
				if won.CompareAndSwap(false, true) {
					winCh <- dialWinner{idx: idx, ip: selected.IP, conn: conn, dur: dur}
					dialCancel()
					return
				}
				_ = conn.Close()
				return
			}
			genuine := !won.Load() && ctx.Err() == nil && dialCtx.Err() == nil
			errCh <- dialFail{idx: idx, ip: selected.IP, genuine: genuine, dur: dur, err: err}
		}()
	}

	launched := 1
	inFlight := 1
	failedCount := 0
	var primaryFailed bool
	var lastErr error
	launch(0)

	timer := time.NewTimer(hedgeDelay)
	defer timer.Stop()
	timerC := timer.C

	for failedCount < width {
		select {
		case winner := <-winCh:
			s.recordDialSuccess(winner.ip)
			if winner.idx > 0 {
				s.hedgeWins.Add(1)
				if !primaryFailed {
					s.emitDialEvent(DialEvent{
						IP:         candidates[0].IP,
						Kind:       "hedge_lost",
						DurationMS: winner.dur.Milliseconds(),
					})
				}
			}
			return winner.conn, winner.ip, nil
		case fail := <-errCh:
			failedCount++
			inFlight--
			if fail.err != nil {
				lastErr = fail.err
			}
			if fail.genuine {
				s.recordDialFailure(fail.ip, fail.dur)
				if fail.idx == 0 {
					primaryFailed = true
				}
			}
			if launched < width {
				if inFlight > 0 {
					s.hedgeStarted.Add(1)
				}
				launch(launched)
				launched++
				inFlight++
				if !timer.Stop() {
					select {
					case <-timer.C:
					default:
					}
				}
				if launched < width {
					timer.Reset(hedgeDelay)
					timerC = timer.C
				} else {
					timerC = nil
				}
			}
		case <-timerC:
			if launched < width {
				if inFlight > 0 {
					s.hedgeStarted.Add(1)
				}
				launch(launched)
				launched++
				inFlight++
			}
			if launched < width {
				timer.Reset(hedgeDelay)
			} else {
				timerC = nil
			}
		case <-ctx.Done():
			dialCancel()
			s.dialFailures.Add(1)
			return nil, netip.Addr{}, ctx.Err()
		}
	}

	// All hedged top candidates failed; try up to maxSerialFallback remaining candidates serially.
	if len(candidates) > width && ctx.Err() == nil {
		end := min(len(candidates), width+maxSerialFallback)
		conn, ip, err := s.dialSerial(ctx, candidates[width:end], opts)
		if err == nil {
			return conn, ip, nil
		}
		lastErr = err
	}
	s.dialFailures.Add(1)
	if lastErr == nil {
		lastErr = errors.New("all upstream candidates failed")
	}
	return nil, netip.Addr{}, lastErr
}

func (s *Server) handle(ctx context.Context, client net.Conn) {
	defer client.Close()
	if !s.enabled.Load() {
		return
	}
	pool := s.pool.Load().([]scanner.Result)
	if len(pool) == 0 {
		return
	}
	tuneTCPConn(client)
	opts := s.loadOptions()
	candidates := s.partitionByBreaker(pool)
	upstream, ip, err := s.dialTarget(ctx, candidates, opts)
	if err != nil {
		s.logger.Warn("所有上游连接失败", "remote", client.RemoteAddr(), "error", err)
		return
	}
	defer upstream.Close()
	tuneTCPConn(upstream)
	target := net.JoinHostPort(ip.String(), fmt.Sprint(s.targetPort))
	s.logger.Debug("连接已转发", "remote", client.RemoteAddr(), "target", target)
	pipe(client, upstream)
}

func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyOne := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if tcp, ok := dst.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}
	go copyOne(a, b)
	go copyOne(b, a)
	wg.Wait()
}
