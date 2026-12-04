package ingress

import (
	"encoding/json/v2"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// mountManagement adds the review, JIT, admin and console routes.
func (h HTTP) mountManagement(engine *gin.Engine) {
	protect := http.NewCrossOriginProtection()
	// One limiter per plane, shared by every route group on that plane, so a
	// principal's budget does not grow with the number of groups.
	limits := h.Limits.withDefaults()
	limiters := map[string]gin.HandlerFunc{
		planeReviewer: limitPerPrincipal(limits.Review),
		planeRequest:  limitPerPrincipal(limits.Review),
		planeAdmin:    limitPerPrincipal(limits.Admin),
	}
	guards := func(a broker.AuthN, plane string) []gin.HandlerFunc {
		return []gin.HandlerFunc{h.authenticate(a, plane), crossOrigin(protect), limiters[plane], noStore}
	}
	if h.Reviewer != nil && h.Plans != nil {
		review := engine.Group("/approvals", guards(h.Reviewer, planeReviewer)...)
		review.GET("", h.listPlans)
		review.GET("/:id", h.viewPlan)
		review.POST("/:id", limitBody(maxSmallJSONBody), h.review("approve"))
		review.POST("/:id/reject", limitBody(maxSmallJSONBody), h.review("reject"))
		review.POST("/:id/break-glass", limitBody(maxSmallJSONBody), h.review("break_glass"))
		review.POST("/:id/resolve", limitBody(maxSmallJSONBody), h.review("resolve"))
	}
	if h.Reviewer != nil && h.Grants != nil {
		grants := engine.Group("/grants", guards(h.Reviewer, planeReviewer)...)
		grants.GET("", h.listGrants)
		grants.POST("/:id/approve", limitBody(maxSmallJSONBody), h.grantAction("approve"))
		grants.POST("/:id/revoke", limitBody(maxSmallJSONBody), h.grantAction("revoke"))
	}
	if h.Reviewer != nil && h.Exports != nil {
		review := engine.Group("/exports", guards(h.Reviewer, planeReviewer)...)
		review.GET("", h.listExports)
		review.POST("/discover", h.discoverExports)
		review.POST("/approve", limitBody(64<<10), h.approveExports)
		review.POST("/prune", h.pruneExports)
		review.GET("/snapshot", h.exportSnapshot)
		review.POST("/:id/approve", limitBody(maxSmallJSONBody), h.exportAction("approve"))
		review.POST("/:id/reject", limitBody(maxSmallJSONBody), h.exportAction("reject"))
	}
	if h.Requester != nil && h.Grants != nil {
		// JIT self-service: a window is always for the signed-in caller.
		access := engine.Group("/access", guards(h.Requester, planeRequest)...)
		access.GET("", h.myGrants)
		access.GET("/options", h.grantOptions)
		access.POST("", limitBody(8<<10), h.requestGrant)
		access.POST("/:id/revoke", limitBody(maxSmallJSONBody), h.grantAction("withdraw"))
	}
	if h.AdminAuth != nil && h.Admin != nil {
		admin := engine.Group("/admin", guards(h.AdminAuth, planeAdmin)...)
		admin.GET("/snapshot", func(c *gin.Context) { c.JSON(http.StatusOK, h.Admin.Snapshot(c.Request.Context())) })
		admin.GET("/status", h.adminStatus)
		admin.POST("/upstreams/:upstream/resume", h.resumeUpstream)
		if h.AuditSearch != nil {
			admin.GET("/audit", h.searchAudit)
		}
		admin.POST("/reload", h.reload)
	}
	h.mountAccounts(engine, guards)
	if h.UI {
		mountUI(engine, protect, h.UIAuth)
	}
}

// adminStatus streams the runtime status document.
func (h HTTP) adminStatus(c *gin.Context) {
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, h.Admin.Status(c.Request.Context()))
}

// resumeUpstream clears an upstream paused by schema drift.
func (h HTTP) resumeUpstream(c *gin.Context) {
	logger := h.logger()
	var uri struct {
		Upstream string `uri:"upstream" binding:"required,max=64"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "upstream name does not match the contract")
		return
	}
	if err := h.Admin.ResumeUpstream(c.Request.Context(), uri.Upstream); err != nil {
		logger.Error("upstream resume rejected", "error", err)
		problem(c, http.StatusNotFound, "not_found", "upstream not found or drift marks unavailable")
		return
	}
	c.Status(http.StatusNoContent)
}

// searchAudit queries the audit log (100 events unless limit is given).
func (h HTTP) searchAudit(c *gin.Context) {
	logger := h.logger()
	var q AuditQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		problem(
			c,
			http.StatusBadRequest,
			"invalid_request",
			"query parameters do not match the audit contract",
		)
		return
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	events, err := h.AuditSearch(c.Request.Context(), q)
	switch {
	case errors.Is(err, ErrAuditUnsearchable):
		problem(c, http.StatusNotImplemented, "audit_unsearchable", err.Error())
		return
	case err != nil:
		logger.Error("audit search failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if events == nil {
		events = []any{}
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, map[string]any{"events": events})
}

// reload rebuilds the runtime from the configuration files.
func (h HTTP) reload(c *gin.Context) {
	logger := h.logger()
	version, err := h.Admin.Reload(c.Request.Context())
	if err != nil {
		logger.Error("configuration reload rejected", "error", err)
		problem(
			c,
			http.StatusUnprocessableEntity,
			"reload_rejected",
			"configuration reload was rejected; see gateway logs",
		)
		return
	}
	c.JSON(http.StatusOK, gin.H{"version": version})
}

// RateLimits are per-principal request rates by plane. Review covers the
// reviewer and requester planes (/approvals, /grants, /access, /account).
type RateLimits struct {
	Review, Admin rate.Limit
}

// withDefaults fills zero rates. A console page load fans out to several
// endpoints at once (lists, options, status polling), so the defaults and
// the burst (see limitPerPrincipal) allow a few seconds' worth.
func (l RateLimits) withDefaults() RateLimits {
	if l.Review <= 0 {
		l.Review = 10
	}
	if l.Admin <= 0 {
		l.Admin = 5
	}
	return l
}

// crossOrigin rejects browser requests forged from another origin
// (Sec-Fetch-Site / Origin checks); non-browser clients are unaffected.
func crossOrigin(protect *http.CrossOriginProtection) gin.HandlerFunc {
	return func(c *gin.Context) {
		if err := protect.Check(c.Request); err != nil {
			problem(c, http.StatusForbidden, "cross_origin_rejected", "cross-origin request rejected")
			return
		}
		c.Next()
	}
}

// limitPerPrincipal gives every authenticated principal its own bucket.
func limitPerPrincipal(perSecond rate.Limit) gin.HandlerFunc {
	var mu sync.Mutex
	buckets := map[string]*rate.Limiter{}
	burst := max(4, int(perSecond*4))
	return func(c *gin.Context) {
		subject := c.MustGet(principalCtxKeyName).(broker.Principal).Subject
		mu.Lock()
		bucket, ok := buckets[subject]
		if !ok {
			bucket = rate.NewLimiter(perSecond, burst)
			buckets[subject] = bucket
		}
		mu.Unlock()
		if !bucket.Allow() {
			problem(c, http.StatusTooManyRequests, "rate_limited", "too many requests")
			return
		}
		c.Next()
	}
}

func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Next()
}

func (h HTTP) listPlans(c *gin.Context) {
	var query ListPlansQuery
	if err := c.ShouldBindQuery(&query); err != nil {
		problem(c, http.StatusBadRequest, "invalid_request", "query parameters do not match the list contract")
		return
	}
	limit := 0
	if query.Limit != nil {
		limit = *query.Limit
	}
	plans, err := h.Plans.List(
		c.Request.Context(),
		broker.PlanQuery{State: query.State, Owner: query.Owner, Tool: query.Tool, Limit: limit, Reviewer: actor(c)},
	)
	if err != nil {
		h.logger().Error("list plans failed", "error", err)
		problem(c, http.StatusInternalServerError, "internal_error", "internal gateway error")
		return
	}
	if plans == nil {
		plans = []any{}
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, map[string]any{"plans": plans})
}

func (h HTTP) viewPlan(c *gin.Context) {
	var uri PlanURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, "not_found", "plan not found")
		return
	}
	plan, err := h.Plans.View(c.Request.Context(), uri.ID, actor(c))
	if err != nil {
		problem(c, http.StatusNotFound, "not_found", "plan not found")
		return
	}
	c.Header("Content-Type", "application/json")
	c.Status(http.StatusOK)
	_ = json.MarshalWrite(c.Writer, plan)
}

func (h HTTP) review(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, "not_found", "plan not found")
			return
		}
		var reason, state, executionID, totp string
		var err error
		switch action {
		case "break_glass":
			var body BreakGlassRequest
			err = c.ShouldBindWith(&body, strictJSON{})
			reason, totp = body.Reason, body.TOTP
		case "resolve":
			var body ResolveRequest
			err = c.ShouldBindWith(&body, strictJSON{})
			state, executionID = body.State, body.ExecutionID
		default:
			var body ReviewActionRequest
			err = c.ShouldBindWith(&body, strictJSON{optional: true})
			reason, totp = body.Reason, body.TOTP
		}
		if err != nil {
			problem(
				c,
				http.StatusBadRequest,
				"invalid_request",
				"request body does not match the "+strings.ReplaceAll(action, "_", "-")+" contract",
			)
			return
		}
		reviewer := c.MustGet(principalCtxKeyName).(broker.Principal)
		ctx := c.Request.Context()
		decision := string(broker.DecisionAllow)
		if action == "reject" {
			decision = string(broker.DecisionDeny)
		}
		event := broker.AuditEvent{
			Time:      time.Now().UTC(),
			TraceID:   uuid.NewV7().String(),
			Principal: reviewer.Subject,
			Agent:     planeReviewer,
			Tool:      action + "_plan",
			PlanID:    uri.ID,
			Decision:  decision,
			Reason:    reason,
			Result:    broker.OutcomeReviewIntent,
		}
		if err := h.Audit.Write(ctx, event); err != nil {
			problem(c, http.StatusServiceUnavailable, "audit_unavailable", "audit unavailable")
			return
		}
		switch action {
		case "approve":
			err = h.Plans.Approve(ctx, uri.ID, reviewer, totp)
		case "reject":
			err = h.Plans.Reject(ctx, uri.ID, reviewer)
		case "break_glass":
			err = h.Plans.BreakGlass(ctx, uri.ID, reviewer, reason, totp)
		case "resolve":
			err = h.Plans.Resolve(ctx, uri.ID, state, executionID)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			// Record the failed second factor; the code itself is never logged.
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), "totp_rejected", ""
			event.Time = time.Now().UTC()
			_ = h.Audit.Write(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			problemTOTPInvalid(c, http.StatusForbidden)
		case errors.Is(err, broker.ErrPlanNotFound):
			problem(c, http.StatusNotFound, "not_found", "plan not found")
		case errors.Is(err, broker.ErrReviewDenied):
			problem(c, http.StatusForbidden, "forbidden", "reviewer may not take this action")
		case err != nil:
			problem(c, http.StatusConflict, "conflict", "plan cannot be reviewed in its current state")
		default:
			c.Status(http.StatusNoContent)
		}
	}
}
