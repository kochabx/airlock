package ingress

import (
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
)

// GET /events streams change signals for the console's pending badges as
// Server-Sent Events. Each event names only a kind (plans, grants,
// exports); the console refetches that list through its own authorized
// route, so a stream never reveals more than its viewer could read.

const (
	// eventsCoalesce gathers a burst (a batch approval, a scan) into one event per kind.
	eventsCoalesce = 500 * time.Millisecond
	// eventsRetry is the reconnect delay the browser is told to use.
	eventsRetry = 3 * time.Second
	// eventsPerSubject caps one principal's open streams on this replica.
	eventsPerSubject = 8
	// eventsWriteGrace bounds each write; the server-wide write timeout
	// would otherwise end every stream after a few minutes.
	eventsWriteGrace = 30 * time.Second
)

// eventsHeartbeat keeps proxies and the browser from timing the stream out,
// and paces the credential re-check (a variable for tests).
var eventsHeartbeat = 25 * time.Second

// eventStreams counts open streams per principal.
type eventStreams struct {
	mu   sync.Mutex
	open map[string]int
}

func (s *eventStreams) acquire(subject string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open == nil {
		s.open = map[string]int{}
	}
	if s.open[subject] >= eventsPerSubject {
		return false
	}
	s.open[subject]++
	return true
}

func (s *eventStreams) release(subject string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.open[subject]--; s.open[subject] <= 0 {
		delete(s.open, subject)
	}
}

// pendingEvents serves the stream from hub. Every heartbeat re-checks the
// viewer's credentials with authn, so a logout, a revoked token or a lost
// role ends the stream instead of leaving it open until the browser leaves.
func (h *HTTP) pendingEvents(hub *broker.PendingHub, authn broker.AuthN) gin.HandlerFunc {
	streams := &eventStreams{}
	return func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		if !streams.acquire(principal.Subject) {
			problem(c, http.StatusTooManyRequests, "rate_limited", "too many open event streams")
			return
		}
		defer streams.release(principal.Subject)

		listener := hub.Listen()
		defer listener.Close()
		rc := http.NewResponseController(c.Writer)
		write := func(s string) bool {
			_ = rc.SetWriteDeadline(time.Now().Add(eventsWriteGrace))
			if _, err := c.Writer.WriteString(s); err != nil {
				return false
			}
			if rc.Flush() != nil {
				return false
			}
			// Between writes the stream may idle: no deadline then.
			_ = rc.SetWriteDeadline(time.Time{})
			return true
		}
		stillAllowed := func() bool {
			p, err := h.resolvePrincipal(c.Request.Context(), c.Request, authn, planeReviewer, planeRoles(planeReviewer))
			return err == nil && p.Subject == principal.Subject
		}
		c.Header("Content-Type", "text/event-stream")
		c.Header("Cache-Control", "no-cache")
		c.Header("X-Accel-Buffering", "no")
		c.Status(http.StatusOK)
		if !write("retry: " + strconv.FormatInt(eventsRetry.Milliseconds(), 10) + "\n\n") {
			return
		}

		ctx, done := c.Request.Context(), hub.Done()
		heartbeat := time.NewTicker(eventsHeartbeat)
		defer heartbeat.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case <-heartbeat.C:
				if !stillAllowed() {
					return
				}
				if !write(": ping\n\n") {
					return
				}
			case <-listener.Ready():
				select {
				case <-ctx.Done():
					return
				case <-done:
					return
				case <-time.After(eventsCoalesce):
				}
				var b strings.Builder
				for _, kind := range listener.Take() {
					b.WriteString("event: pending\ndata: ")
					b.WriteString(string(kind))
					b.WriteString("\n\n")
				}
				if b.Len() > 0 && !write(b.String()) {
					return
				}
			}
		}
	}
}
