package app

import (
	"bufio"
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
	mu            sync.Mutex
	watchChannel  string
	runtimeCancel context.CancelFunc
	logsCancel    context.CancelFunc
	leaseTimer    *time.Timer
}

func newNodeLiveWatch() *nodeLiveWatch {
	return &nodeLiveWatch{}
}

func (w *nodeLiveWatch) stopAllLocked() {
	if w.leaseTimer != nil {
		w.leaseTimer.Stop()
		w.leaseTimer = nil
	}
	if w.runtimeCancel != nil {
		w.runtimeCancel()
		w.runtimeCancel = nil
	}
	if w.logsCancel != nil {
		w.logsCancel()
		w.logsCancel = nil
	}
}

func (a *App) handleHubWatchControl(ctrl hubproto.NodeWatchControlPayload) {
	if a.liveWatch == nil || a.hubClient == nil {
		return
	}
	w := a.liveWatch
	w.mu.Lock()
	defer w.mu.Unlock()

	if !ctrl.Runtime && !ctrl.Logs {
		w.stopAllLocked()
		return
	}

	ttl := time.Duration(ctrl.TTLSec) * time.Second
	if ttl <= 0 {
		ttl = defaultWatchLeaseTTL
	}
	if w.leaseTimer != nil {
		w.leaseTimer.Stop()
	}
	w.leaseTimer = time.AfterFunc(ttl, func() {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.stopAllLocked()
	})

	baseCtx := a.runCtx
	if baseCtx == nil {
		baseCtx = context.Background()
	}

	if ctrl.Channel != "" {
		w.watchChannel = hubproto.NormalizeProvider(ctrl.Channel)
	} else if w.watchChannel == "" {
		w.watchChannel = hubproto.ProviderCloudflare
	}

	if ctrl.Runtime {
		if w.runtimeCancel == nil {
			rctx, cancel := context.WithCancel(baseCtx)
			w.runtimeCancel = cancel
			go a.runLiveRuntimeStream(rctx)
		}
	} else if w.runtimeCancel != nil {
		w.runtimeCancel()
		w.runtimeCancel = nil
	}

	if ctrl.Logs {
		if w.logsCancel == nil {
			lctx, cancel := context.WithCancel(baseCtx)
			w.logsCancel = cancel
			go a.runLiveLogStream(lctx)
		}
	} else if w.logsCancel != nil {
		w.logsCancel()
		w.logsCancel = nil
	}
}

func (a *App) pushLiveRuntimeNow(ctx context.Context) bool {
	if a.hubClient == nil {
		return false
	}
	ch := hubproto.ProviderCloudflare
	if a.liveWatch != nil {
		a.liveWatch.mu.Lock()
		if a.liveWatch.watchChannel != "" {
			ch = a.liveWatch.watchChannel
		}
		a.liveWatch.mu.Unlock()
	}
	target := a.channel(ch)
	snap := target.buildRuntimeSnapshot(ctx, false)
	raw, err := json.Marshal(snap)
	if err != nil {
		return false
	}
	return a.hubClient.SendLiveRuntimeMulti(ch, raw, a.channelsSummaryJSONMap())
}

func (a *App) runLiveRuntimeStream(ctx context.Context) {
	seq := a.stateSequence()
	a.pushLiveRuntimeNow(ctx)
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
		a.pushLiveRuntimeNow(ctx)
		lastPush = time.Now()
	}
}

func (a *App) runLiveLogStream(ctx context.Context) {
	if a.hubClient == nil {
		return
	}
	var cmd *exec.Cmd
	filterOpenWrt := false
	if _, err := exec.LookPath("journalctl"); err == nil {
		cmd = exec.CommandContext(ctx, "journalctl", "-u", "cfnat", "-n", "100", "-f", "-o", "short-iso", "--no-pager")
	} else if _, err := exec.LookPath("logread"); err == nil {
		filterOpenWrt = true
		if out, err := exec.CommandContext(ctx, "logread").Output(); err == nil {
			lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
			matched := make([]string, 0, 100)
			for _, line := range lines {
				if isCFNatOpenWrtLogLine(line) {
					matched = append(matched, line)
					if len(matched) > 100 {
						matched = matched[1:]
					}
				}
			}
			a.hubClient.SendLiveLogs(matched, true)
		}
		cmd = exec.CommandContext(ctx, "logread", "-f")
	} else {
		a.hubClient.SendLiveLogs([]string{"未找到 journalctl 或 logread，无法实时读取日志"}, true)
		<-ctx.Done()
		return
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		a.hubClient.SendLiveLogs([]string{"读取实时日志失败: " + err.Error()}, true)
		return
	}
	if err := cmd.Start(); err != nil {
		a.hubClient.SendLiveLogs([]string{"启动实时日志失败: " + err.Error()}, true)
		return
	}
	defer func() {
		_ = cmd.Wait()
	}()

	lineCh := make(chan string, 256)
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		sc := bufio.NewScanner(stdout)
		sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if filterOpenWrt && !isCFNatOpenWrtLogLine(line) {
				continue
			}
			select {
			case lineCh <- line:
			case <-ctx.Done():
				return
			}
		}
	}()

	isReset := !filterOpenWrt
	batch := make([]string, 0, liveLogMaxBatchLines)
	var flushTimer *time.Timer
	var flushC <-chan time.Time
	lastPush := time.Time{}

	stopTimer := func() {
		if flushTimer != nil {
			flushTimer.Stop()
			flushTimer = nil
			flushC = nil
		}
	}
	flush := func() {
		stopTimer()
		if len(batch) == 0 && !isReset {
			return
		}
		out := make([]string, len(batch))
		copy(out, batch)
		a.hubClient.SendLiveLogs(out, isReset)
		isReset = false
		batch = batch[:0]
		lastPush = time.Now()
	}

	for {
		select {
		case <-ctx.Done():
			stopTimer()
			return
		case line := <-lineCh:
			if isReset {
				batch = append(batch, line)
				if len(batch) >= 100 {
					flush()
				} else if flushTimer == nil {
					flushTimer = time.NewTimer(liveLogCoalesceWindow)
					flushC = flushTimer.C
				}
				continue
			}
			// Leading-edge 0ms delivery when idle; 30ms burst-batching under high log volume.
			if len(batch) == 0 && time.Since(lastPush) >= liveLogCoalesceWindow {
				a.hubClient.SendLiveLogs([]string{line}, false)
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
		case <-readDone:
			flush()
			return
		}
	}
}
