package protocol

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// Custom Airlock HTTP headers shared across ingress, approval, A2A and LLM.
const (
	HeaderSession         = "X-Airlock-Session"
	HeaderTimestamp       = "X-Airlock-Timestamp"
	HeaderSignature       = "X-Airlock-Signature"
	HeaderDelegationChain = "X-Airlock-Delegation-Chain"
	HeaderTraceID         = "X-Airlock-Trace-Id"
	HeaderDataSensitivity = "X-Airlock-Data-Sensitivity"
)

// Standard HTTP, MCP wire headers, media types, and shared API error codes.
const (
	HeaderAuthorization  = "Authorization"
	BearerPrefix         = "Bearer "
	HeaderContentType    = "Content-Type"
	HeaderAccept         = "Accept"
	HeaderCacheControl   = "Cache-Control"
	HeaderMCPSessionID   = "Mcp-Session-Id"
	HeaderMCPMethod      = "Mcp-Method"
	HeaderAccelBuffering = "X-Accel-Buffering"

	MediaTypeJSON        = "application/json"
	MediaTypeForm        = "application/x-www-form-urlencoded"
	MediaTypeEventStream = "text/event-stream"
	CacheNoStore         = "no-store"
	CacheNoCache         = "no-cache"

	CodeInvalidRequest = "invalid_request"
	CodeUnauthorized   = "unauthorized"
	CodeForbidden      = "forbidden"
	CodeRateLimited    = "rate_limited"
)

type multiprotocolPrincipalKey struct{}

// WithPrincipal attaches an authenticated Principal to ctx for modular
// protocol handlers mounted behind ingress authentication.
func WithPrincipal(ctx context.Context, p broker.Principal) context.Context {
	return context.WithValue(ctx, multiprotocolPrincipalKey{}, p)
}

// PrincipalFromContext extracts the authenticated Principal from ctx.
func PrincipalFromContext(ctx context.Context) (broker.Principal, bool) {
	p, ok := ctx.Value(multiprotocolPrincipalKey{}).(broker.Principal)
	return p, ok
}

// SanitizeTraceID validates an inbound X-Airlock-Trace-Id header and returns
// a fresh random 32-hex ID if the value is empty, oversized, or contains
// non-token characters.
func SanitizeTraceID(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 0 && len(s) <= 128 {
		valid := true
		for i := 0; i < len(s); i++ {
			c := s[i]
			letter := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
			digit := c >= '0' && c <= '9'
			punctuation := c == '.' || c == '_' || c == '-' || c == ':'
			if !letter && !digit && !punctuation {
				valid = false
				break
			}
		}
		if valid {
			return s
		}
	}
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// SecretLeaser issues short-lived credential leases and returns a release
// callback that revokes and zeroes the credential after use.
type SecretLeaser interface {
	Lease(ctx context.Context, principal broker.Principal, ref string) (broker.SecretLease, func(context.Context) error, error)
}

// TextScrubOptions configures content governance for non-MCP protocol payloads
// (A2A messages/artifacts and LLM prompts/responses).
type TextScrubOptions struct {
	RedactProfile        string
	Pseudonymize         bool
	SessionID            string
	BlockPromptInjection bool
}

// TextScrubResult is the governed text and its redaction/injection summary.
type TextScrubResult struct {
	Text      string
	Redacted  int
	Injection []string
	Blocked   bool
}

// StreamScrubber scrubs incremental text chunks using a sliding overlap
// window so secrets split across SSE delta frames are still redacted.
type StreamScrubber interface {
	Write(chunk string) (emit string, redacted int, injection []string, blocked bool)
	Flush() (emit string, redacted int, injection []string, blocked bool)
}

// TextScrubber is a reusable per-request or per-stream text scrubber that
// fetches any session state (such as pseudonymization salt) once.
type TextScrubber interface {
	Scrub(text string) TextScrubResult
}

// ContentScrubber applies egress DLP, pseudonymization and prompt-injection
// detection to arbitrary text and streaming outputs.
type ContentScrubber interface {
	ScrubText(ctx context.Context, opts TextScrubOptions, text string) (TextScrubResult, error)
	NewTextScrubber(ctx context.Context, opts TextScrubOptions) (TextScrubber, error)
	NewStreamScrubber(ctx context.Context, opts TextScrubOptions) (StreamScrubber, error)
}

// ForensicsRecorder records encrypted forensic payloads when policy demands
// recordForensics.
type ForensicsRecorder interface {
	Record(traceID string, payload any) error
}

// PlanCreator opens a two-phase approval plan when policy returns
// DecisionRequireApproval.
type PlanCreator interface {
	CreatePlan(ctx context.Context, call *broker.Call, dryRunDiff string) (string, error)
}
