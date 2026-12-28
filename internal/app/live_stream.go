package app

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const (
	liveRuntimeMinInterval = 50 * time.Millisecond
	liveLogCoalesceWindow  = 30 * time.Millisecond
	liveLogMaxBatchLines   = 64
	defaultWatchLeaseTTL   = 90 * time.Second
)

type nodeLiveWatch struct {
	mu              sync.Mutex
	runtimeChannels map[string]bool
	logCancels      map[string]context.CancelFunc
	runtimeCancel   context.CancelFunc
	leaseTimer      *time.Timer
	leaseGen        uint64
}

func newNodeLiveWatch() *nodeLiveWatch {
	return &nodeLiveWatch{
		runtimeChannels: make(map[string]bool),
		logCancels:      make(map[string]context.CancelFunc),
	}
}

func (w *nodeLiveWatch) stopAllLocked() {
	w.leaseGen++
	if w.leaseTimer != nil {
		w.leaseTimer.Stop()
		w.leaseTimer = nil
	}
	if w.runtimeCancel != nil {
		w.runtimeCancel()
		w.runtimeCancel = nil
	}
	w.runtimeChannels = make(map[string]bool)
	for ch, cancel := range w.logCancels {
		cancel()
		delete(w.logCancels, ch)
	}
}

func (a *App) handleHubWatchControl(ctrl hubproto.NodeWatchControlPayload) {
	if a.liveWatch == nil || a.hubClient == nil {
		return
	}
	w := a.liveWatch
	w.mu.Lock()

	if !ctrl.Runtime && !ctrl.Logs {
		w.stopAllLocked()
		w.mu.Unlock()
		return
	}

	ttl := time.Duration(ctrl.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = defaultWatchLeaseTTL
	}
	if w.leaseTimer != nil {
		w.leaseTimer.Stop()
	}
	w.leaseGen++
	myGen := w.leaseGen
	w.leaseTimer = time.AfterFunc(ttl, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		if w.leaseGen != myGen {
			return
		}
		w.stopAllLocked()
	})

	root := a.rootApp()
	root.mu.Lock()
	baseCtx := root.processCtx
	root.mu.Unlock()
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	// Build desired runtime channels set.
	desiredRT := make(map[string]bool)
	if ctrl.Runtime {
		if len(ctrl.Channels) > 0 {
			for _, ch := range ctrl.Channels {
				desiredRT[hubproto.NormalizeProvider(ch)] = true
			}
		} else {
			desiredRT[hubproto.NormalizeProvider(ctrl.Channel)] = true
		}
	}

	var newlyAddedRT []string
	if ctrl.Runtime {
		for ch := range desiredRT {
			if !w.runtimeChannels[ch] {
				newlyAddedRT = append(newlyAddedRT, ch)
			}
		}
		w.runtimeChannels = desiredRT
		if w.runtimeCancel == nil {
			rctx, cancel := context.WithCancel(baseCtx)
			w.runtimeCancel = cancel
			go a.runLiveRuntimeStream(rctx)
		}
	} else {
		w.runtimeChannels = make(map[string]bool)
		if w.runtimeCancel != nil {
			w.runtimeCancel()
			w.runtimeCancel = nil
		}
	}

	// Build desired log channels set.
	desiredLogs := make(map[string]bool)
	if ctrl.Logs {
		if len(ctrl.LogChannels) > 0 {
			for _, ch := range ctrl.LogChannels {
				desiredLogs[hubproto.NormalizeLogChannel(ch)] = true
			}
		} else if strings.TrimSpace(ctrl.LogChannel) != "" {
			desiredLogs[hubproto.NormalizeLogChannel(ctrl.LogChannel)] = true
		} else {
			desiredLogs[hubproto.NormalizeLogChannel(ctrl.Channel)] = true
		}
	}

	// Stop removed log channel streams.
	for ch, cancel := range w.logCancels {
		if !desiredLogs[ch] {
			cancel()
			delete(w.logCancels, ch)
		}
	}
	// Start newly added log channel streams.
	for ch := range desiredLogs {
		if _, exists := w.logCancels[ch]; exists {
			continue
		}
		lctx, cancel := context.WithCancel(baseCtx)
		w.logCancels[ch] = cancel
		go a.runLiveChannelLogStream(lctx, ch)
	}
	w.mu.Unlock()

	// Immediately push snapshots for newly subscribed runtime channels so tab switch is instant.
	for _, ch := range newlyAddedRT {
		go a.pushLiveRuntimeChannelNow(baseCtx, ch)
	}
}

func (a *App) pushLiveRuntimeChannelNow(ctx context.Context, ch string) bool {
	if a.hubClient == nil {
		return false
	}
	p := hubproto.NormalizeProvider(ch)
	target := a.channel(p)
	snap := target.buildRuntimeSnapshot(ctx, false)
	raw, err := json.Marshal(snap)
	if err != nil {
		return false
	}
	return a.hubClient.SendLiveRuntimeMulti(p, raw, a.channelsSummaryJSONMap())
}

func (a *App) pushAllWatchedRuntimes(ctx context.Context) {
	if a.liveWatch == nil || a.hubClient == nil {
		return
	}
	a.liveWatch.mu.Lock()
	channels := make([]string, 0, len(a.liveWatch.runtimeChannels))
	for ch := range a.liveWatch.runtimeChannels {
		channels = append(channels, ch)
	}
	a.liveWatch.mu.Unlock()
	if len(channels) == 0 {
		return
	}
	summaries := a.channelsSummaryJSONMap()
	for _, ch := range channels {
		target := a.channel(ch)
		snap := target.buildRuntimeSnapshot(ctx, false)
		raw, err := json.Marshal(snap)
		if err != nil {
			continue
		}
		a.hubClient.SendLiveRuntimeMulti(ch, raw, summaries)
	}
}

func (a *App) runLiveRuntimeStream(ctx context.Context) {
	seq := a.stateSequence()
	a.pushAllWatchedRuntimes(ctx)
	lastPush := time.Now()

	for ctx.Err() == nil {
		seq = a.waitStateChange(ctx, seq)
		if ctx.Err() != nil {
			return
		}
		elapsed := time.Since(lastPush)
		if elapsed < liveRuntimeMinInterval {
			timer := time.NewTimer(liveRuntimeMinInterval - elapsed)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			seq = a.stateSequence()
		}
		a.pushAllWatchedRuntimes(ctx)
		lastPush = time.Now()
	}
}

func (a *App) runLiveChannelLogStream(ctx context.Context, ch string) {
	if a.hubClient == nil {
		return
	}
	norm := hubproto.NormalizeLogChannel(ch)
	if a.logHub == nil {
		// Fallback only if constructed without logHub (e.g. legacy tests).
		if _, err := exec.LookPath("journalctl"); err != nil {
			a.hubClient.SendLiveLogsChannel(norm, []string{"日志中心未初始化"}, true)
		} else {
			a.hubClient.SendLiveLogsChannel(norm, []string{"通道实时日志缓冲未启用"}, true)
		}
		<-ctx.Done()
		return
	}

	snap, updates, unsub := a.logHub.Subscribe(norm)
	defer unsub()
	a.hubClient.SendLiveLogsChannel(norm, snap, true)

	batch := make([]string, 0, liveLogMaxBatchLines)
	var flushTimer *time.Timer
	var flushC <-chan time.Time
	lastPush := time.Now()

	stopTimer := func() {
		if flushTimer != nil {
			flushTimer.Stop()
			flushTimer = nil
			flushC = nil
		}
	}
	flush := func() {
		stopTimer()
		if len(batch) == 0 {
			return
		}
		out := make([]string, len(batch))
		copy(out, batch)
		a.hubClient.SendLiveLogsChannel(norm, out, false)
		batch = batch[:0]
		lastPush = time.Now()
	}

	for {
		select {
		case <-ctx.Done():
			stopTimer()
			return
		case line, ok := <-updates:
			if !ok {
				flush()
				return
			}
			if len(batch) == 0 && time.Since(lastPush) >= liveLogCoalesceWindow {
				a.hubClient.SendLiveLogsChannel(norm, []string{line}, false)
				lastPush = time.Now()
				continue
			}
			batch = append(batch, line)
			if len(batch) >= liveLogMaxBatchLines {
				flush()
			} else if flushTimer == nil {
				wait := liveLogCoalesceWindow - time.Since(lastPush)
				if wait <= 0 {
					wait = liveLogCoalesceWindow
				}
				flushTimer = time.NewTimer(wait)
				flushC = flushTimer.C
			}
		case <-flushC:
			flush()
		}
	}
}
