package ingress

import (
	"bytes"
	"encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/gin-gonic/gin/binding"
)

// AuditQuery is the read-only audit search contract of GET /admin/audit.
type AuditQuery struct {
	TraceID   string    `form:"traceId" binding:"omitempty,max=128"`
	Tool      string    `form:"tool" binding:"omitempty,max=128"`
	Subject   string    `form:"subject" binding:"omitempty,max=128"`
	Outcome   string    `form:"outcome" binding:"omitempty,max=64"`
	PlanID    string    `form:"planId" binding:"omitempty,max=64"`
	Since     string    `form:"since" binding:"omitempty,max=64"`
	Until     string    `form:"until" binding:"omitempty,max=64"`
	SinceTime time.Time `form:"-"`
	UntilTime time.Time `form:"-"`
	Limit     int       `form:"limit" binding:"omitempty,min=1,max=500"`
}

// ErrAuditUnsearchable means neither a database audit log nor a local
// audit file is available.
var ErrAuditUnsearchable = errors.New("audit log is not searchable on this gateway")

// Request contracts, validated by ShouldBind.
// GrantCreateRequest asks for a JIT access window for the caller itself.
type GrantCreateRequest struct {
	Environment string              `json:"environment" binding:"required,max=64"`
	Scopes      map[string][]string `json:"scopes" binding:"max=32,dive,keys,required,max=64,endkeys,max=32,dive,required,max=253"`
	Upstreams   []string            `json:"upstreams" binding:"max=32,dive,required,max=64"`
	TTLSeconds  int                 `json:"ttlSeconds" binding:"required,min=60,max=86400"`
	Reason      string              `json:"reason" binding:"required,min=1,max=500"`
}

// ResetRequest is the body of a password or TOTP reset: the
// administrator's own current TOTP code.
type ResetRequest struct {
	TOTP string `json:"totp" binding:"required,len=6,numeric"`
}

// GrantActionRequest is the optional body of approve and revoke.
type GrantActionRequest struct {
	TOTP string `json:"totp" binding:"omitempty,len=6,numeric"`
}

type PlanURI struct {
	ID string `uri:"id" binding:"required,uuid"`
}

// ReviewActionRequest is the optional body of approve and reject. TOTP is
// the reviewer's 6-digit code when the gateway requires one.
type ReviewActionRequest struct {
	Reason string `json:"reason" binding:"omitempty,max=500"`
	TOTP   string `json:"totp" binding:"omitempty,len=6,numeric"`
}

type BreakGlassRequest struct {
	Reason string `json:"reason" binding:"required,min=1,max=500"`
	TOTP   string `json:"totp" binding:"omitempty,len=6,numeric"`
}

// ListPlansQuery filters the review queue; ShouldBindQuery validates it.
type ListPlansQuery struct {
	State string `form:"state" binding:"omitempty,oneof=planned approved rejected expired executing succeeded failed unknown"`
	// A pointer, so an explicit limit=0 is validated instead of skipped.
	Limit *int   `form:"limit" binding:"omitempty,min=1,max=200"`
	Owner string `form:"owner" binding:"omitempty,max=128"`
	Tool  string `form:"tool" binding:"omitempty,max=128"`
}

type ResolveRequest struct {
	State       string `json:"state" binding:"required,oneof=succeeded failed"`
	ExecutionID string `json:"executionId" binding:"omitempty,max=128"`
}

// strictJSON decodes with encoding/json/v2 and rejects unknown members, so
// extra fields cannot be smuggled past the contract; then it runs the
// binding validator. Gin's default JSON binding silently ignores them.
type strictJSON struct{ optional bool }

func (strictJSON) Name() string { return "json" }

func (b strictJSON) Bind(req *http.Request, obj any) error {
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return err
	}
	return b.BindBody(body, obj)
}

func (b strictJSON) BindBody(body []byte, obj any) error {
	if len(bytes.TrimSpace(body)) == 0 {
		if !b.optional {
			return errors.New("request body is required")
		}
	} else if err := json.Unmarshal(body, obj, json.RejectUnknownMembers(true)); err != nil {
		return err
	}
	return binding.Validator.ValidateStruct(obj)
}

// ExportsQuery filters GET /exports (pending, approved, rejected,
// superseded; empty lists every state).
type ExportsQuery struct {
	State string `form:"state" binding:"omitempty,oneof=pending approved rejected superseded"`
}

// BulkReviewRequest approves several tool reviews with one TOTP code.
type BulkReviewRequest struct {
	IDs  []string `json:"ids" binding:"required,min=1,max=500,dive,uuid"`
	TOTP string   `json:"totp" binding:"required,len=6,numeric"`
}
