package ingress

import (
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"golang.org/x/time/rate"
)

// Review actions are also recorded in audit events.
const (
	actionApprove    = "approve"
	actionReject     = "reject"
	actionBreakGlass = "break_glass"
	actionResolve    = "resolve"
	actionRevoke     = "revoke"
	actionWithdraw   = "withdraw"

	auditTOTPRejected = "totp_rejected"
)

// mountManagement adds the review, JIT, admin and console routes.
func (h *HTTP) mountManagement(engine *gin.Engine) {
	protect := http.NewCrossOriginProtection()
	// One limiter per plane, shared by every route group on that plane, so a
	// principal's budget does not grow with the number of groups.
	limits := h.Limits.withDefaults()
	limiters := map[string]gin.HandlerFunc{
		planeReviewer: limitPerPrincipal(planeReviewer, limits.Review, h.SharedLimits),
		planeRequest:  limitPerPrincipal(planeRequest, limits.Review, h.SharedLimits),
		planeObserve:  limitPerPrincipal(planeObserve, limits.Admin, h.SharedLimits),
		planeAdmin:    limitPerPrincipal(planeAdmin, limits.Admin, h.SharedLimits),
	}
	guards := func(a broker.AuthN, plane string) []gin.HandlerFunc {
		return []gin.HandlerFunc{h.authenticate(a, plane), crossOrigin(protect), limiters[plane], noStore}
	}
	if h.Reviewer != nil && h.Plans != nil {
		review := engine.Group("/approvals", guards(h.Reviewer, planeReviewer)...)
		review.GET("", h.listPlans)
		review.GET("/:id", h.viewPlan)
		review.POST("/:id", limitBody(maxSmallJSONBody), h.review(actionApprove))
		review.POST("/:id/reject", limitBody(maxSmallJSONBody), h.review(actionReject))
		review.POST("/:id/break-glass", limitBody(maxSmallJSONBody), h.review(actionBreakGlass))
		review.POST("/:id/resolve", limitBody(maxSmallJSONBody), h.review(actionResolve))
	}
	if h.Reviewer != nil && h.Grants != nil {
		grants := engine.Group("/grants", append(guards(h.Reviewer, planeReviewer), requireRole(broker.RoleApprover))...)
		grants.GET("", h.listGrants)
		grants.POST("/:id/approve", limitBody(maxSmallJSONBody), h.grantAction(actionApprove))
		grants.POST("/:id/revoke", limitBody(maxSmallJSONBody), h.grantAction(actionRevoke))
	}
	if h.Reviewer != nil && h.Exports != nil {
		review := engine.Group("/exports", append(guards(h.Reviewer, planeReviewer), requireRole(broker.RoleApprover))...)
		review.GET("", h.listExports)
		review.POST("/approve", limitBody(64<<10), h.approveExports)
		review.POST("/:id/approve", limitBody(maxSmallJSONBody), h.exportAction(actionApprove))
		review.POST("/:id/reject", limitBody(maxSmallJSONBody), h.exportAction(actionReject))
	}
	if h.Pending != nil && (h.Reviewer != nil || h.AdminAuth != nil) {
		byScope := func(review, observe gin.HandlerFunc) gin.HandlerFunc {
			return func(c *gin.Context) {
				if c.Query("scope") == "sync" {
					observe(c)
				} else {
					review(c)
				}
			}
		}
		engine.GET("/events",
			byScope(h.authenticate(h.Reviewer, planeReviewer), h.authenticate(h.AdminAuth, planeObserve)),
			crossOrigin(protect),
			byScope(limiters[planeReviewer], limiters[planeObserve]),
			noStore,
			byScope(h.pendingEvents(h.Pending, h.Reviewer, planeReviewer), h.pendingEvents(h.Pending, h.AdminAuth, planeObserve)),
		)
	}
	if h.Requester != nil && h.Grants != nil {
		// JIT self-service: a window is always for the signed-in caller.
		access := engine.Group("/access", guards(h.Requester, planeRequest)...)
		access.GET("", h.myGrants)
		access.GET("/options", h.grantOptions)
		access.POST("", limitBody(8<<10), h.requestGrant)
		access.POST("/:id/revoke", limitBody(maxSmallJSONBody), h.grantAction(actionWithdraw))
	}
	if h.Requester != nil && h.Registry != nil {
		engine.GET("/registry", append(guards(h.Requester, planeRequest), h.registry)...)
	}
	if h.AdminAuth != nil && h.Admin != nil {
		observe := engine.Group("/admin", guards(h.AdminAuth, planeObserve)...)
		observe.GET("/snapshot", func(c *gin.Context) { writeJSON(c, http.StatusOK, h.Admin.Snapshot(c.Request.Context())) })
		observe.GET("/status", h.adminStatus)
		observe.GET("/status/stream", h.adminStatusStream())
		if h.AuditSearch != nil {
			observe.GET("/audit", h.searchAudit)
		}
		admin := engine.Group("/admin", guards(h.AdminAuth, planeAdmin)...)
		admin.POST("/upstreams/:upstream/resume", h.resumeUpstream)
		admin.POST("/sync", h.syncConfiguration)
		h.mountUpstreams(observe, admin)
		h.mountRoles(observe, admin)
		h.mountGovernance(observe, admin)
	}
	if h.OAuth != nil && h.Requester != nil && h.UI {
		h.mountOAuthConsole(engine, guards)
	}
	h.mountAccounts(engine, guards)
	if h.UI {
		mountUI(engine, protect, h.UIAuth)
	}
}

// adminStatus streams the runtime status document.
func (h *HTTP) adminStatus(c *gin.Context) {
	writeJSON(c, http.StatusOK, h.Admin.Status(c.Request.Context()))
}

// resumeUpstream clears an upstream paused by schema drift.
func (h *HTTP) resumeUpstream(c *gin.Context) {
	logger := h.logger()
	var uri struct {
		Upstream string `uri:"upstream" binding:"required,max=64"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "upstream name does not match the contract")
		return
	}
	if err := h.Admin.ResumeUpstream(c.Request.Context(), uri.Upstream); err != nil {
		if errors.Is(err, broker.ErrUnknownUpstream) {
			problem(c, http.StatusNotFound, codeNotFound, "upstream not found")
			return
		}
		logger.Error("upstream resume failed", "upstream", uri.Upstream, "error", err)
		problem(c, http.StatusServiceUnavailable, codeUnavailable, "drift marks unavailable")
		return
	}
	c.Status(http.StatusNoContent)
}

// searchAudit queries the audit log (100 events unless limit is given).
func (h *HTTP) searchAudit(c *gin.Context) {
	logger := h.logger()
	var q AuditQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		problem(
			c,
			http.StatusBadRequest,
			codeInvalidRequest,
			"query parameters do not match the audit contract",
		)
		return
	}
	if q.Since != "" {
		t, err := time.Parse(time.RFC3339Nano, q.Since)
		if err != nil {
			problem(c, http.StatusBadRequest, codeInvalidRequest, "invalid since timestamp")
			return
		}
		q.SinceTime = t
	}
	if q.Until != "" {
		t, err := time.Parse(time.RFC3339Nano, q.Until)
		if err != nil {
			problem(c, http.StatusBadRequest, codeInvalidRequest, "invalid until timestamp")
			return
		}
		q.UntilTime = t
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
		problemInternal(c)
		return
	}
	if events == nil {
		events = []broker.AuditEvent{}
	}
	writeJSON(c, http.StatusOK, map[string]any{"events": events})
}

func (h *HTTP) syncConfiguration(c *gin.Context) {
	if err := h.writeAudit(c.Request.Context(), broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: actor(c).Subject,
		Agent: planeAdmin, Tool: "configuration_sync", Decision: string(broker.DecisionAllow),
		Result: "admin_intent",
	}); err != nil {
		problemAuditUnavailable(c)
		return
	}
	wait := c.Query("wait") == "true"
	version, status, err := h.Admin.Sync(c.Request.Context(), wait)
	if errors.Is(err, broker.ErrSyncUnavailable) {
		h.logger().Warn("configuration sync unavailable", "error", err)
		problem(c, http.StatusServiceUnavailable, "sync_unavailable", "could not schedule configuration sync across replicas")
		return
	}
	if err != nil {
		h.logger().Error("configuration sync rejected", "error", err)
		problem(c, http.StatusUnprocessableEntity, "sync_rejected", "configuration sync failed; see gateway logs")
		return
	}
	if wait {
		writeJSON(c, http.StatusOK, gin.H{"version": version})
		return
	}
	markSyncPending(c)
	writeJSON(c, http.StatusAccepted, gin.H{"sync": status})
}

func markSyncPending(c *gin.Context) {
	c.Header("X-Airlock-Sync", string(broker.SyncPending))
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

// sharedWindow is the fixed window over which burst requests average out
// to every: a shared counter allowing burst per window grants the same
// sustained rate and the same burst as a local token bucket.
func sharedWindow(every rate.Limit, burst int) time.Duration {
	if every <= 0 {
		return time.Hour
	}
	return max(time.Second, time.Duration(float64(burst)/float64(every)*float64(time.Second)))
}

// limitPerPrincipal gives every authenticated principal its own budget on
// a plane. With shared counters (Redis in postgres mode) the budget holds
// across replicas with the same rate and burst as the local token bucket
// used otherwise (one per principal in this process, bounded in number).
func limitPerPrincipal(plane string, perSecond rate.Limit, shared broker.Counter) gin.HandlerFunc {
	burst := max(4, int(perSecond*4))
	window := sharedWindow(perSecond, burst)
	allow := func(c *gin.Context, subject string) bool {
		n, err := broker.IncrWindow(c.Request.Context(), shared, "ratelimit:"+plane+":"+subject, window)
		return err == nil && n <= int64(burst) // a counter that fails refuses (fail closed)
	}
	if shared == nil {
		local := &buckets{every: perSecond, burst: burst}
		allow = func(_ *gin.Context, subject string) bool { return local.allow(subject) }
	}
	return func(c *gin.Context) {
		subject := c.MustGet(principalCtxKeyName).(broker.Principal).Subject
		if !allow(c, subject) {
			problem(c, http.StatusTooManyRequests, codeRateLimited, "too many requests")
			return
		}
		c.Next()
	}
}

// maxBuckets bounds a process-local limiter's table.
const maxBuckets = 10000

// buckets is a bounded table of token buckets. Only buckets that refilled
// completely are dropped, so flooding it with new keys cannot reset the
// budget of a key under attack; while it stays full, new keys are refused
// (fail closed).
type buckets struct {
	every rate.Limit
	burst int

	mu    sync.Mutex
	table map[string]*rate.Limiter
	swept time.Time
}

func (b *buckets) allow(keys ...string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	if b.table == nil {
		b.table, b.swept = map[string]*rate.Limiter{}, now
	}
	if len(b.table)+len(keys) > maxBuckets || now.Sub(b.swept) > time.Hour {
		for key, l := range b.table {
			if l.TokensAt(now) >= float64(b.burst) {
				delete(b.table, key)
			}
		}
		b.swept = now
	}
	limiters := make([]*rate.Limiter, 0, len(keys))
	for _, key := range keys {
		l, found := b.table[key]
		if !found {
			if len(b.table) >= maxBuckets {
				return false
			}
			l = rate.NewLimiter(b.every, b.burst)
			b.table[key] = l
		}
		if l.TokensAt(now) < 1 {
			return false
		}
		limiters = append(limiters, l)
	}
	for _, l := range limiters {
		l.AllowN(now, 1)
	}
	return true
}

func noStore(c *gin.Context) {
	c.Header("Cache-Control", "no-store")
	c.Next()
}

func (h *HTTP) adminGuard(c *gin.Context, action, target string) bool {
	p := actor(c)
	ctx := c.Request.Context()
	event := broker.AuditEvent{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: p.Subject,
		Agent:     planeAdmin,
		Tool:      action,
		Decision:  string(broker.DecisionAllow),
		Reason:    target,
		Result:    "admin_intent",
	}
	if err := h.writeAudit(ctx, event); err != nil {
		problemAuditUnavailable(c)
		return false
	}
	if h.TOTP != nil {
		code := strings.TrimSpace(c.GetHeader("X-Airlock-TOTP"))
		if err := h.TOTP.Verify(ctx, p.Subject, code); err != nil {
			event.Decision, event.Result = string(broker.DecisionDeny), auditTOTPRejected
			event.Time = time.Now().UTC()
			_ = h.writeAudit(ctx, event)
			problemTOTPInvalid(c, http.StatusForbidden)
			return false
		}
	}
	return true
}

func (h *HTTP) listPlans(c *gin.Context) {
	var query ListPlansQuery
	if err := c.ShouldBindQuery(&query); err != nil {
		problem(c, http.StatusBadRequest, codeInvalidRequest, "query parameters do not match the list contract")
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
		problemInternal(c)
		return
	}
	if plans == nil {
		plans = []broker.PlanView{}
	}
	writeJSON(c, http.StatusOK, map[string]any{"plans": plans})
}

func (h *HTTP) viewPlan(c *gin.Context) {
	var uri PlanURI
	if err := c.ShouldBindUri(&uri); err != nil {
		problem(c, http.StatusNotFound, codeNotFound, "plan not found")
		return
	}
	plan, err := h.Plans.View(c.Request.Context(), uri.ID, actor(c))
	if err != nil {
		problem(c, http.StatusNotFound, codeNotFound, "plan not found")
		return
	}
	writeJSON(c, http.StatusOK, plan)
}

func (h *HTTP) review(action string) gin.HandlerFunc {
	return func(c *gin.Context) {
		var uri PlanURI
		if err := c.ShouldBindUri(&uri); err != nil {
			problem(c, http.StatusNotFound, codeNotFound, "plan not found")
			return
		}
		var reason, state, executionID, totp string
		var err error
		switch action {
		case actionBreakGlass:
			var body BreakGlassRequest
			err = c.ShouldBindWith(&body, strictJSON{})
			reason, totp = body.Reason, body.TOTP
		case actionResolve:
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
				codeInvalidRequest,
				"request body does not match the "+strings.ReplaceAll(action, "_", "-")+" contract",
			)
			return
		}
		reviewer := c.MustGet(principalCtxKeyName).(broker.Principal)
		ctx := c.Request.Context()
		decision := string(broker.DecisionAllow)
		if action == actionReject {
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
		if err := h.writeAudit(ctx, event); err != nil {
			problemAuditUnavailable(c)
			return
		}
		switch action {
		case actionApprove:
			err = h.Plans.Approve(ctx, uri.ID, reviewer, totp)
		case actionReject:
			err = h.Plans.Reject(ctx, uri.ID, reviewer)
		case actionBreakGlass:
			err = h.Plans.BreakGlass(ctx, uri.ID, reviewer, reason, totp)
		case actionResolve:
			err = h.Plans.Resolve(ctx, uri.ID, reviewer, state, executionID)
		}
		if errors.Is(err, broker.ErrTOTPInvalid) {
			// Record the failed second factor; the code itself is never logged.
			event.Decision, event.Result, event.Reason = string(broker.DecisionDeny), auditTOTPRejected, ""
			event.Time = time.Now().UTC()
			_ = h.writeAudit(ctx, event)
		}
		switch {
		case errors.Is(err, broker.ErrTOTPInvalid):
			problemTOTPInvalid(c, http.StatusForbidden)
		case errors.Is(err, broker.ErrPlanNotFound):
			problem(c, http.StatusNotFound, codeNotFound, "plan not found")
		case errors.Is(err, broker.ErrReviewDenied):
			problem(c, http.StatusForbidden, codeForbidden, "reviewer may not take this action")
		case errors.Is(err, broker.ErrPlanConflict):
			problem(c, http.StatusConflict, codeConflict, "plan cannot be reviewed in its current state")
		case err != nil:
			h.logger().Error("plan review failed", "plan_id", uri.ID, "action", action, "error", err)
			problem(c, http.StatusInternalServerError, codeInternalError, "the review could not be recorded")
		default:
			c.Status(http.StatusNoContent)
		}
	}
}
