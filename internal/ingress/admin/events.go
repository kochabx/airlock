package admin

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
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

func startEventStream(c *gin.Context) (func(string) bool, bool) {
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
	c.Header(protocol.HeaderContentType, protocol.MediaTypeEventStream)
	c.Header(protocol.HeaderCacheControl, protocol.CacheNoCache)
	c.Header(protocol.HeaderAccelBuffering, "no")
	c.Status(http.StatusOK)
	return write, write("retry: " + strconv.FormatInt(eventsRetry.Milliseconds(), 10) + "\n\n")
}

const (
	statusStreamTick    = 2 * time.Second
	statusProbeCacheAge = 15 * time.Second
	sseEventPending     = "pending"
	sseEventStatus      = "status"
)

type statusSubscriber interface {
	StatusSnapshot() (any, []byte)
	SubscribeStatus() (<-chan []byte, func())
}

func parseEventTopics(c *gin.Context) (pending, syncOnly, status bool) {
	if raw := strings.TrimSpace(c.Query("topics")); raw != "" {
		for tok := range strings.SplitSeq(raw, ",") {
			switch strings.TrimSpace(tok) {
			case "pending":
				pending = true
			case "sync":
				syncOnly = true
			case "status":
				status = true
			}
		}
		if pending || syncOnly || status {
			return pending, syncOnly, status
		}
		return true, false, false
	}
	if c.Query("scope") == "sync" {
		return false, true, false
	}
	return true, false, false
}

// eventsStream serves the unified Server-Sent Events stream for /events.
// Callers select topics via ?topics=pending,status (or ?scope=sync):
//   - pending: review/config change signals (event: pending)
//   - sync: configuration sync signals only (event: pending, data: sync)
//   - status: runtime status snapshots (event: status)
//
// Credentials are re-checked on every heartbeat.
func (h *Handler) eventsStream() gin.HandlerFunc {
	streams := &eventStreams{}
	return func(c *gin.Context) {
		principal := httpserver.Actor(c)
		if !streams.acquire(principal.Subject) {
			httpserver.Problem(c, http.StatusTooManyRequests, httpserver.CodeRateLimited, "too many open event streams")
			return
		}
		defer streams.release(principal.Subject)

		wantsPending, wantsSync, wantsStatus := parseEventTopics(c)
		stillAllowed := func() bool {
			if wantsPending {
				if h.Reviewer == nil {
					return false
				}
				p, err := h.rt.ResolvePrincipal(c.Request.Context(), c.Request, h.Reviewer, httpserver.PlaneReviewer,
					httpserver.PlaneRoles(httpserver.PlaneReviewer))
				if err != nil || p.Subject != principal.Subject {
					return false
				}
			}
			if wantsSync || wantsStatus {
				if h.AdminAuth == nil {
					return false
				}
				p, err := h.rt.ResolvePrincipal(c.Request.Context(), c.Request, h.AdminAuth, httpserver.PlaneObserve,
					httpserver.PlaneRoles(httpserver.PlaneObserve))
				if err != nil || p.Subject != principal.Subject {
					return false
				}
			}
			return true
		}

		var listener *controlplane.PendingListener
		var pendingReady, shutdown <-chan struct{}
		if (wantsPending || wantsSync) && h.Pending != nil {
			listener = h.Pending.Listen()
			defer listener.Close()
			pendingReady, shutdown = listener.Ready(), h.Pending.Done()
		}

		var statusCh <-chan []byte
		var statusTickC <-chan time.Time
		var readStatus func(context.Context, time.Duration) ([]byte, error)
		var lastStatus []byte
		var initialStatus []byte

		if wantsStatus && h.Admin != nil {
			if sub, ok := h.Admin.(statusSubscriber); ok {
				ch, unsubscribe := sub.SubscribeStatus()
				defer unsubscribe()
				statusCh = ch
				_, initialStatus = sub.StatusSnapshot()
			} else {
				readStatus = func(ctx context.Context, maxAge time.Duration) ([]byte, error) {
					var v any
					if cached, ok := h.Admin.(interface {
						CachedStatus(context.Context, time.Duration) any
					}); ok {
						v = cached.CachedStatus(ctx, maxAge)
					} else {
						v = h.Admin.Status(ctx)
					}
					return json.Marshal(v)
				}
				if payload, err := readStatus(c.Request.Context(), statusProbeCacheAge); err == nil {
					initialStatus = payload
				}
				tick := time.NewTicker(statusStreamTick)
				defer tick.Stop()
				statusTickC = tick.C
			}
		}

		write, ok := startEventStream(c)
		if !ok {
			return
		}
		if len(initialStatus) > 0 {
			lastStatus = initialStatus
			if !write("event: " + sseEventStatus + "\ndata: " + string(initialStatus) + "\n\n") {
				return
			}
		}

		ctx := c.Request.Context()
		heartbeat := time.NewTicker(eventsHeartbeat)
		defer heartbeat.Stop()

		emitStatus := func(payload []byte) bool {
			if len(payload) == 0 || bytes.Equal(payload, lastStatus) {
				return true
			}
			lastStatus = payload
			return write("event: " + sseEventStatus + "\ndata: " + string(payload) + "\n\n")
		}

		for {
			select {
			case <-ctx.Done():
				return
			case <-shutdown:
				return
			case <-heartbeat.C:
				if !stillAllowed() {
					return
				}
				if !write(": ping\n\n") {
					return
				}
			case <-pendingReady:
				select {
				case <-ctx.Done():
					return
				case <-shutdown:
					return
				case <-time.After(eventsCoalesce):
				}
				kinds := listener.Take()
				var b strings.Builder
				for _, kind := range kinds {
					if !wantsPending && kind != controlplane.PendingSync {
						continue
					}
					b.WriteString("event: " + sseEventPending + "\ndata: ")
					b.WriteString(string(kind))
					b.WriteString("\n\n")
				}
				if b.Len() > 0 && !write(b.String()) {
					return
				}
				if readStatus != nil && slices.Contains(kinds, controlplane.PendingSync) {
					if payload, err := readStatus(ctx, -1); err == nil {
						if !emitStatus(payload) {
							return
						}
					}
				}
			case payload, ok := <-statusCh:
				if !ok {
					return
				}
				if !emitStatus(payload) {
					return
				}
			case <-statusTickC:
				if payload, err := readStatus(ctx, statusProbeCacheAge); err == nil {
					if !emitStatus(payload) {
						return
					}
				}
			}
		}
	}
}
