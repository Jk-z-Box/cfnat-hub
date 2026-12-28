package app

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"

	"github.com/Jk-z-Box/cfnat-hub/internal/hubproto"
)

const (
	defaultChannelLogCap = 300
	defaultSystemLogCap  = 200
)

type logEntry struct {
	seq     uint64
	channel string
	line    string
}

type logRing struct {
	cap   int
	items []logEntry
	head  int
	full  bool
}

func newLogRing(cap int) *logRing {
	if cap < 16 {
		cap = 16
	}
	return &logRing{cap: cap, items: make([]logEntry, cap)}
}

func (r *logRing) append(e logEntry) {
	r.items[r.head] = e
	r.head = (r.head + 1) % r.cap
	if r.head == 0 {
		r.full = true
	}
}

func (r *logRing) snapshot() []logEntry {
	if !r.full {
		out := make([]logEntry, r.head)
		copy(out, r.items[:r.head])
		return out
	}
	out := make([]logEntry, r.cap)
	n := copy(out, r.items[r.head:])
	copy(out[n:], r.items[:r.head])
	return out
}

type logSub struct {
	ch string
	c  chan string
}

// ChannelLogHub stores bounded per-channel in-memory log rings and fans out live lines.
type ChannelLogHub struct {
	mu    sync.Mutex
	seq   uint64
	rings map[string]*logRing
	subs  map[*logSub]struct{}
}

func NewChannelLogHub() *ChannelLogHub {
	return &ChannelLogHub{
		rings: map[string]*logRing{
			hubproto.ProviderCloudflare: newLogRing(defaultChannelLogCap),
			hubproto.ProviderCloudFront: newLogRing(defaultChannelLogCap),
			hubproto.ProviderGcore:      newLogRing(defaultChannelLogCap),
			hubproto.ChannelSystem:      newLogRing(defaultSystemLogCap),
		},
		subs: make(map[*logSub]struct{}),
	}
}

func (h *ChannelLogHub) normalize(ch string) string {
	ch = strings.ToLower(strings.TrimSpace(ch))
	if ch == "" || ch == hubproto.ChannelSystem {
		return hubproto.ChannelSystem
	}
	if ch == "all" {
		return "all"
	}
	if hubproto.IsValidProvider(ch) {
		return hubproto.NormalizeProvider(ch)
	}
	return hubproto.ChannelSystem
}

// Append stores a log line under channel ch and notifies matching subscribers non-blockingly.
func (h *ChannelLogHub) Append(ch, line string) {
	if h == nil || line == "" {
		return
	}
	bucket := h.normalize(ch)
	if bucket == "all" {
		bucket = hubproto.ChannelSystem
	}

	h.mu.Lock()
	h.seq++
	entry := logEntry{seq: h.seq, channel: bucket, line: line}
	ring := h.rings[bucket]
	if ring == nil {
		ring = newLogRing(defaultChannelLogCap)
		h.rings[bucket] = ring
	}
	ring.append(entry)

	for sub := range h.subs {
		if sub.ch != "all" && sub.ch != bucket {
			continue
		}
		select {
		case sub.c <- line:
		default:
			// Drop oldest or skip for slow subscriber to never block logging.
		}
	}
	h.mu.Unlock()
}

// Snapshot returns buffered lines for channel ("cloudflare" | "cloudfront" | "gcore" | "system" | "all").
func (h *ChannelLogHub) Snapshot(ch string) []string {
	if h == nil {
		return nil
	}
	norm := h.normalize(ch)
	h.mu.Lock()
	defer h.mu.Unlock()
	if norm == "all" {
		var all []logEntry
		for _, ring := range h.rings {
			all = append(all, ring.snapshot()...)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
		if len(all) > defaultChannelLogCap {
			all = all[len(all)-defaultChannelLogCap:]
		}
		out := make([]string, len(all))
		for i, e := range all {
			out[i] = e.line
		}
		return out
	}
	ring := h.rings[norm]
	if ring == nil {
		return nil
	}
	entries := ring.snapshot()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.line
	}
	return out
}

// Subscribe returns the current snapshot, a live update channel, and an unsubscribe function.
func (h *ChannelLogHub) Subscribe(ch string) ([]string, <-chan string, func()) {
	if h == nil {
		c := make(chan string)
		close(c)
		return nil, c, func() {}
	}
	norm := h.normalize(ch)
	sub := &logSub{ch: norm, c: make(chan string, 128)}

	h.mu.Lock()
	snap := h.snapshotLocked(norm)
	h.subs[sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, sub)
			h.mu.Unlock()
		})
	}
	return snap, sub.c, unsub
}

func (h *ChannelLogHub) snapshotLocked(norm string) []string {
	if norm == "all" {
		var all []logEntry
		for _, ring := range h.rings {
			all = append(all, ring.snapshot()...)
		}
		sort.Slice(all, func(i, j int) bool { return all[i].seq < all[j].seq })
		if len(all) > defaultChannelLogCap {
			all = all[len(all)-defaultChannelLogCap:]
		}
		out := make([]string, len(all))
		for i, e := range all {
			out[i] = e.line
		}
		return out
	}
	ring := h.rings[norm]
	if ring == nil {
		return nil
	}
	entries := ring.snapshot()
	out := make([]string, len(entries))
	for i, e := range entries {
		out[i] = e.line
	}
	return out
}

type teeHandler struct {
	next    slog.Handler
	hub     *ChannelLogHub
	channel string
	attrs   []slog.Attr
	groups  []string
}

// NewTeeHandler wraps next (stdout/stderr JSON handler) and mirrors formatted lines into ChannelLogHub.
func NewTeeHandler(next slog.Handler, hub *ChannelLogHub) slog.Handler {
	return &teeHandler{next: next, hub: hub}
}

func (t *teeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	if t.next != nil {
		return t.next.Enabled(ctx, level)
	}
	return true
}

func (t *teeHandler) Handle(ctx context.Context, rec slog.Record) error {
	ch := t.channel
	var b strings.Builder
	b.WriteString(rec.Time.Local().Format("2006-01-02 15:04:05"))
	b.WriteString(" [")
	b.WriteString(rec.Level.String())
	b.WriteByte(']')

	extra := make([]slog.Attr, 0, len(t.attrs)+rec.NumAttrs())
	seen := make(map[string]struct{}, len(t.attrs))
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "channel" {
			val := strings.TrimSpace(a.Value.String())
			if val != "" && ch == "" {
				ch = val
			}
			return true
		}
		if _, ok := seen[a.Key]; !ok {
			seen[a.Key] = struct{}{}
			extra = append(extra, a)
		}
		return true
	})
	for _, a := range t.attrs {
		if a.Key == "channel" {
			continue
		}
		if _, ok := seen[a.Key]; !ok {
			extra = append(extra, a)
		}
	}

	tag := ch
	if tag == "" {
		tag = hubproto.ChannelSystem
	}
	b.WriteString(" [")
	b.WriteString(tag)
	b.WriteString("] ")
	b.WriteString(rec.Message)
	for _, a := range extra {
		b.WriteByte(' ')
		b.WriteString(a.Key)
		b.WriteByte('=')
		b.WriteString(fmt.Sprint(a.Value.Any()))
	}
	t.hub.Append(tag, b.String())

	if t.next != nil {
		return t.next.Handle(ctx, rec)
	}
	return nil
}

func (t *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	ch := t.channel
	kept := make([]slog.Attr, 0, len(t.attrs)+len(attrs))
	kept = append(kept, t.attrs...)
	for _, a := range attrs {
		if a.Key == "channel" {
			val := strings.TrimSpace(a.Value.String())
			if val != "" {
				ch = val
			}
			continue
		}
		kept = append(kept, a)
	}
	var next slog.Handler
	if t.next != nil {
		next = t.next.WithAttrs(attrs)
	}
	return &teeHandler{next: next, hub: t.hub, channel: ch, attrs: kept, groups: t.groups}
}

func (t *teeHandler) WithGroup(name string) slog.Handler {
	var next slog.Handler
	if t.next != nil {
		next = t.next.WithGroup(name)
	}
	groups := append(append([]string(nil), t.groups...), name)
	return &teeHandler{next: next, hub: t.hub, channel: t.channel, attrs: t.attrs, groups: groups}
}
