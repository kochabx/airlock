package broker

import (
	"context"
	"errors"
	"strings"
	"time"
)

// Shared-state ports: adapters in internal/storage implement them with
// Redis (replicated gateways) and the owning packages keep in-process
// fallbacks for a single replica.

// MCPSessionKeyPrefix namespaces persisted MCP session records.
const MCPSessionKeyPrefix = "mcp-session:"

// Limiter is a per-key rate limiter.
type Limiter interface {
	Allow(ctx context.Context, key string, perSecond int) (bool, error)
}

// Counter is a shared expiring counter. Incr and IncrBy renew the TTL on
// every hit (an idle timeout, as the loop guard needs).
type Counter interface {
	Incr(ctx context.Context, key string, ttl time.Duration) (int64, error)
	IncrBy(ctx context.Context, key string, delta int64, ttl time.Duration) (int64, error)
	Get(ctx context.Context, key string) (int64, error)
	Reset(ctx context.Context, key string) error
}

// WindowCounter is a Counter that can also count in fixed windows: the
// TTL is set when the window opens and not renewed, so a steady caller
// gets a fresh budget every window. Rate limits use it when available.
type WindowCounter interface {
	IncrWindow(ctx context.Context, key string, window time.Duration) (int64, error)
}

// IncrWindow counts key in a fixed window when c supports it, else falls
// back to c.Incr.
func IncrWindow(ctx context.Context, c Counter, key string, window time.Duration) (int64, error) {
	if w, ok := c.(WindowCounter); ok {
		return w.IncrWindow(ctx, key, window)
	}
	return c.Incr(ctx, key, window)
}

// LoopTraces records an agent's recent completions and reports whether the
// last limit of them form a loop.
type LoopTraces interface {
	Update(ctx context.Context, key, signature, operation, outcome string, limit int) (bool, error)
}

// DriftMark records one tool whose schema no longer matches its review.
type DriftMark struct {
	Upstream string `json:"upstream"`
	Tool     string `json:"tool"`
	Expected string `json:"expected"`
	Actual   string `json:"actual"`
}

// DriftStore shares drift between gateway replicas so one replica's
// detection pauses the server everywhere, and one operator's resume
// resumes it everywhere.
type DriftStore interface {
	// Report records a mark and notifies every watcher.
	Report(ctx context.Context, mark DriftMark) error
	// Marks lists the marks for one server.
	Marks(ctx context.Context, server string) ([]DriftMark, error)
	// Clear removes the marks for one server and notifies every watcher
	// with a mark carrying only Upstream.
	Clear(ctx context.Context, server string) error
	// Watch calls f for every mark reported or cleared (by any replica)
	// until ctx ends.
	Watch(ctx context.Context, f func(DriftMark)) error
}

// ReplayGuard remembers used one-time codes. Claim reports false when key
// was already claimed within ttl.
type ReplayGuard interface {
	Claim(ctx context.Context, key string, ttl time.Duration) (bool, error)
}

// SessionStore keeps per-session state that replicas share: the tools a
// session activated through tool search, and temporary query artifacts.
// Artifact store bounds, shared by every SessionStore implementation.
const (
	MaxArtifactBytes  = 1 << 20
	MaxOwnerArtifacts = 8
	MaxArtifacts      = 1024
)

// MCPSessionStore registers authenticated HTTP sessions independently of the transport.
type MCPSessionStore interface {
	RegisterMCP(ctx context.Context, subject, id string) error
	TouchMCP(ctx context.Context, subject, id string) (bool, error)
	DeleteMCP(ctx context.Context, subject, id string) (bool, error)
}

type SessionStore interface {
	MCPSessionStore
	// Activated returns the tool names activated under key.
	Activated(ctx context.Context, key string) (map[string]bool, error)
	// Activate adds names under key (at most maxActivated per key).
	Activate(ctx context.Context, key string, names []string) error
	// SaveArtifact keeps raw under (owner, id) for ArtifactTTL. Each owner
	// keeps its newest MaxOwnerArtifacts and the store its newest
	// MaxArtifacts; older ones are evicted, never refused.
	SaveArtifact(ctx context.Context, id, owner string, raw []byte) error
	// LoadArtifact returns owner's artifact id; ErrArtifactGone when it is
	// missing, expired, evicted or another owner's.
	LoadArtifact(ctx context.Context, id, owner string) ([]byte, error)
}

// SaltStore holds the per-session secret used for pseudonyms. Salts are
// destroyed when a session ends or expires, which breaks the mapping.
type SaltStore interface {
	Salt(ctx context.Context, session string) ([]byte, error)
	Forget(ctx context.Context, session string) error
}

// AuditQuery selects audit events; empty fields match everything.
type AuditQuery struct {
	TraceID, Tool, Subject, Outcome, PlanID string
	Since, Until                            time.Time
	// Limit stops after this many matches (0: no limit).
	Limit int
	// Offset skips this many newest matches before returning results.
	Offset int
	// HidePre excludes pre-execution records ("planned" and "*_intent").
	HidePre bool
}

// IsPreRecord reports whether an audit result represents a pre-execution record.
func IsPreRecord(result string) bool {
	return result == "planned" || strings.HasSuffix(result, "_intent")
}

// AuditPage is a paginated audit search result (events are oldest-first within the page).
type AuditPage struct {
	Events []AuditEvent `json:"events"`
	Total  int          `json:"total"`
}

// Match reports whether e passes the query.
func (q AuditQuery) Match(e AuditEvent) bool {
	if q.HidePre && IsPreRecord(e.Result) {
		return false
	}
	return (q.TraceID == "" || e.TraceID == q.TraceID) && (q.Tool == "" || e.Tool == q.Tool) &&
		(q.Subject == "" || e.Principal == q.Subject) && (q.Outcome == "" || e.Result == q.Outcome) &&
		(q.PlanID == "" || e.PlanID == q.PlanID) &&
		(q.Since.IsZero() || !e.Time.Before(q.Since)) && (q.Until.IsZero() || e.Time.Before(q.Until))
}

// ErrArtifactGone means a saved query artifact expired or never existed.
var ErrArtifactGone = errors.New("artifact expired or unavailable")

// Loop detection keeps the last LoopHistory failed completions of an agent
// session for LoopTraceTTL after the latest one; every LoopTraces adapter
// applies the same window so replicas and modes agree.
const (
	LoopHistory  = 32
	LoopTraceTTL = 15 * time.Minute
)

// ArtifactTTL is how long a saved query artifact stays readable.
const ArtifactTTL = 5 * time.Minute

// HistoryEntry is one recorded call: never arguments or results.
type HistoryEntry struct {
	Tool      string    `json:"tool"`
	Access    string    `json:"access"`
	Outcome   string    `json:"outcome"`
	Redacted  bool      `json:"redacted"`
	Injection bool      `json:"injection"`
	Time      time.Time `json:"time"`
}

// HistorySnapshot is a session's recent calls and its sticky flags: once a
// call returned redacted data or injection, the session keeps the flag
// after that call leaves the window.
type HistorySnapshot struct {
	Calls     []HistoryEntry `json:"calls"`
	Redacted  bool           `json:"redacted"`
	Injection bool           `json:"injection"`
}

// HistoryStore keeps per-session call history for policy. Replicas share
// it in postgres mode, so a tainted session is judged the same everywhere.
type HistoryStore interface {
	// Load returns the history under key (empty when unknown or idle).
	Load(ctx context.Context, key string) (HistorySnapshot, error)
	// Append records entry, keeps the newest size entries and forgets the
	// session after idle without calls.
	Append(ctx context.Context, key string, entry HistoryEntry, size int, idle time.Duration) error
}

// HistoryKey scopes call history like the loop guard scopes its counters:
// per session when the client keeps one, else per subject. Every reader and
// writer of a HistoryStore must use it so a taint recorded by one protocol
// is seen by the others.
func HistoryKey(p Principal) string {
	if p.EphemeralSession || p.SessionID == "" {
		return "subject\x00" + p.Subject
	}
	return "session\x00" + p.Subject + "\x00" + p.SessionID
}
