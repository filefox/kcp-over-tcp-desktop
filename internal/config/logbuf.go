package config

import (
	"bytes"
	"strings"
	"sync"
	"time"
)

// LogEntry represents a structured log line from either kcp-over-tcp or Mihomo.
type LogEntry struct {
	Seq     uint64    `json:"seq"`
	Source  string    `json:"source"` // "desktop", "kcp", "mihomo"
	Time    time.Time `json:"time"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// LogBuffer is a thread-safe ring buffer with SSE subscription support.
type LogBuffer struct {
	mu      sync.Mutex
	max     int
	entries []LogEntry
	nextSeq uint64
	subs    map[uint64]chan LogEntry
	nextSub uint64
}

func NewLogBuffer(max int) *LogBuffer {
	if max <= 0 {
		max = 1500
	}
	return &LogBuffer{
		max:     max,
		entries: make([]LogEntry, 0, max),
		subs:    make(map[uint64]chan LogEntry),
	}
}

func detectLevel(msg string) string {
	u := strings.ToUpper(msg)
	switch {
	case strings.Contains(u, "ERROR"), strings.Contains(u, "FATAL"), strings.Contains(u, "FAILED"), strings.Contains(u, "PANIC"), strings.Contains(u, "LEVEL=ERROR"):
		return "error"
	case strings.Contains(u, "WARN"), strings.Contains(u, "LEVEL=WARNING"):
		return "warn"
	case strings.Contains(u, "[STATS]"):
		return "stats"
	default:
		return "info"
	}
}

func (b *LogBuffer) Add(source, msg string) {
	trimmed := strings.TrimRight(msg, "\r\n")
	if trimmed == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextSeq++
	entry := LogEntry{
		Seq:     b.nextSeq,
		Source:  source,
		Time:    time.Now(),
		Level:   detectLevel(trimmed),
		Message: trimmed,
	}
	if len(b.entries) >= b.max {
		copy(b.entries, b.entries[1:])
		b.entries[len(b.entries)-1] = entry
	} else {
		b.entries = append(b.entries, entry)
	}
	for _, ch := range b.subs {
		select {
		case ch <- entry:
		default:
		}
	}
}

func (b *LogBuffer) Writer(source string) *SourceWriter {
	return &SourceWriter{buf: b, source: source}
}

func (b *LogBuffer) Recent(limit int) []LogEntry {
	b.mu.Lock()
	defer b.mu.Unlock()
	if limit <= 0 || limit >= len(b.entries) {
		out := make([]LogEntry, len(b.entries))
		copy(out, b.entries)
		return out
	}
	out := make([]LogEntry, limit)
	copy(out, b.entries[len(b.entries)-limit:])
	return out
}

func (b *LogBuffer) Clear() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries = b.entries[:0]
}

func (b *LogBuffer) Subscribe() (<-chan LogEntry, func()) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.nextSub++
	id := b.nextSub
	ch := make(chan LogEntry, 128)
	b.subs[id] = ch
	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if existing, ok := b.subs[id]; ok {
			delete(b.subs, id)
			close(existing)
		}
	}
}

type SourceWriter struct {
	mu      sync.Mutex
	buf     *LogBuffer
	source  string
	partial bytes.Buffer
}

func (w *SourceWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.partial.Write(p)
	for {
		line, err := w.partial.ReadString('\n')
		if err != nil {
			w.partial.WriteString(line)
			break
		}
		w.buf.Add(w.source, line)
	}
	return len(p), nil
}
