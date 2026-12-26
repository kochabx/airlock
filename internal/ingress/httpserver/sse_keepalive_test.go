package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/broker/protocol"
)

type syncRecorder struct {
	mu     sync.Mutex
	header http.Header
	code   int
	buf    strings.Builder
}

func newSyncRecorder() *syncRecorder {
	return &syncRecorder{header: make(http.Header)}
}

func (r *syncRecorder) Header() http.Header {
	return r.header
}

func (r *syncRecorder) WriteHeader(code int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.code == 0 {
		r.code = code
	}
}

func (r *syncRecorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.buf.Write(p)
}

func (r *syncRecorder) Flush() {}

func (r *syncRecorder) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.buf.String()
}

func TestSSEKeepaliveWriterEmitsAtBoundary(t *testing.T) {
	rec := newSyncRecorder()
	kw := newSSEKeepaliveWriter(rec, 20*time.Millisecond)
	defer kw.Close()

	kw.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream+"; charset=utf-8")
	kw.WriteHeader(http.StatusOK)
	if got := kw.Header().Get(protocol.HeaderAccelBuffering); got != "no" {
		t.Fatalf("X-Accel-Buffering = %q, want no", got)
	}
	if _, err := kw.Write([]byte("event: message\ndata: {}\n\n")); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(deadline) {
		if strings.Contains(rec.String(), ": keepalive\n\n") {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("expected keepalive comment, got %q", rec.String())
}

func TestSSEKeepaliveWriterSkipsMidFrameAndJSON(t *testing.T) {
	t.Run("mid-frame", func(t *testing.T) {
		rec := newSyncRecorder()
		kw := newSSEKeepaliveWriter(rec, 15*time.Millisecond)
		defer kw.Close()

		kw.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream)
		kw.WriteHeader(http.StatusOK)
		if _, err := kw.Write([]byte("event: message\ndata: partial")); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)
		if strings.Contains(rec.String(), ": keepalive") {
			t.Fatalf("unexpected keepalive mid-frame: %q", rec.String())
		}
	})

	t.Run("json", func(t *testing.T) {
		rec := httptest.NewRecorder()
		kw := newSSEKeepaliveWriter(rec, 15*time.Millisecond)
		defer kw.Close()

		kw.Header().Set(protocol.HeaderContentType, "application/json")
		kw.WriteHeader(http.StatusOK)
		if _, err := kw.Write([]byte(`{"ok":true}`)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(60 * time.Millisecond)
		if strings.Contains(rec.Body.String(), ": keepalive") {
			t.Fatalf("unexpected keepalive on json response: %q", rec.Body.String())
		}
	})
}

func TestSSEKeepaliveWriterConcurrentRace(t *testing.T) {
	rec := newSyncRecorder()
	kw := newSSEKeepaliveWriter(rec, 5*time.Millisecond)
	kw.Header().Set(protocol.HeaderContentType, protocol.MediaTypeEventStream)
	kw.WriteHeader(http.StatusOK)

	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 20 {
				_, _ = kw.Write([]byte("data: ok\n\n"))
				kw.Flush()
				time.Sleep(2 * time.Millisecond)
			}
		})
	}
	wg.Wait()
	kw.Close()
}
