package httpserver

import (
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

func isEventStreamContentType(ct string) bool {
	if ct == "" {
		return false
	}
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(strings.TrimSpace(ct)), protocol.MediaTypeEventStream)
	}
	return mediaType == protocol.MediaTypeEventStream
}

// sseKeepaliveWriter wraps an http.ResponseWriter to emit SSE keepalive
// comments when a text/event-stream response sits idle at an event boundary.
type sseKeepaliveWriter struct {
	w        http.ResponseWriter
	interval time.Duration

	mu         sync.Mutex
	headerSent bool
	isSSE      bool
	atBoundary bool
	trailingNL int
	lastWrite  time.Time
	closed     bool
	done       chan struct{}
}

func newSSEKeepaliveWriter(w http.ResponseWriter, interval time.Duration) *sseKeepaliveWriter {
	return &sseKeepaliveWriter{
		w:        w,
		interval: interval,
		done:     make(chan struct{}),
	}
}

func (k *sseKeepaliveWriter) Header() http.Header {
	return k.w.Header()
}

func (k *sseKeepaliveWriter) Unwrap() http.ResponseWriter {
	return k.w
}

func (k *sseKeepaliveWriter) WriteHeader(code int) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.writeHeaderLocked(code)
}

func (k *sseKeepaliveWriter) writeHeaderLocked(code int) {
	if k.headerSent {
		return
	}
	k.headerSent = true
	if isEventStreamContentType(k.w.Header().Get(protocol.HeaderContentType)) {
		k.isSSE = true
		k.atBoundary = true
		k.trailingNL = 2
		k.lastWrite = time.Now()
		if k.w.Header().Get(protocol.HeaderAccelBuffering) == "" {
			k.w.Header().Set(protocol.HeaderAccelBuffering, "no")
		}
		if k.interval > 0 && !k.closed {
			go k.keepaliveLoop()
		}
	}
	k.w.WriteHeader(code)
}

func (k *sseKeepaliveWriter) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.headerSent {
		k.writeHeaderLocked(http.StatusOK)
	}
	n, err := k.w.Write(p)
	if k.isSSE && n > 0 {
		k.lastWrite = time.Now()
		for _, b := range p[:n] {
			switch b {
			case '\r':
			case '\n':
				k.trailingNL++
			default:
				k.trailingNL = 0
			}
		}
		k.atBoundary = k.trailingNL >= 2
	}
	return n, err
}

func (k *sseKeepaliveWriter) Flush() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.headerSent {
		k.writeHeaderLocked(http.StatusOK)
	}
	if flusher, ok := k.w.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (k *sseKeepaliveWriter) keepaliveLoop() {
	ticker := time.NewTicker(k.interval)
	defer ticker.Stop()
	for {
		select {
		case <-k.done:
			return
		case <-ticker.C:
			k.mu.Lock()
			if k.closed {
				k.mu.Unlock()
				return
			}
			if k.isSSE && k.atBoundary && time.Since(k.lastWrite) >= k.interval {
				if _, err := k.w.Write([]byte(": keepalive\n\n")); err == nil {
					if flusher, ok := k.w.(http.Flusher); ok {
						flusher.Flush()
					}
					k.lastWrite = time.Now()
					k.trailingNL = 2
					k.atBoundary = true
				}
			}
			k.mu.Unlock()
		}
	}
}

func (k *sseKeepaliveWriter) Close() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.closed {
		k.closed = true
		close(k.done)
	}
}
