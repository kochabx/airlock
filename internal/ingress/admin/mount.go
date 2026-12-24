package admin

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

// Review actions are also recorded in audit events.
const (
	actionApprove    = plans.ActionApprove
	actionReject     = plans.ActionReject
	actionBreakGlass = "break_glass"
	actionResolve    = "resolve"
	actionRevoke     = "revoke"
	actionWithdraw   = "withdraw"
)

// AdminAPI is the control plane as the admin routes see it.
type AdminAPI interface {
	Snapshot(ctx context.Context) map[string]any
	Status(ctx context.Context) any
	Sync(ctx context.Context, wait bool) (version string, status controlplane.SyncStatus, err error)
	ResumeUpstream(ctx context.Context, server string) error
}

// ExportReview is the tool review desk behind /exports. Approvals need the
// reviewer's TOTP.
type ExportReview interface {
	ListExports(ctx context.Context, state string) ([]controlplane.ToolReview, error)
	ApproveExport(ctx context.Context, id string, p broker.Principal, totp string) (controlplane.ToolReview, error)
	ApproveExports(ctx context.Context, ids []string, p broker.Principal, totp string) (controlplane.ReviewBatch, error)
	RejectExport(ctx context.Context, id string, p broker.Principal) (controlplane.ToolReview, error)
}

// Config configures all management-plane routes (/approvals, /grants, /exports,
// /access, /registry, /events, /admin/*, /account, /oauth/consent).
type Config struct {
	EffectiveConfig func() (any, error)
	Reviewer        broker.AuthN
	AdminAuth       broker.AuthN
	Requester       broker.AuthN
	Plans           broker.PlanDesk
	Grants          broker.GrantDesk
	Exports         ExportReview
	Pending         *controlplane.PendingHub
	Admin           AdminAPI
	Upstreams       UpstreamManager
	Roles           RoleManager
	Governance      GovernanceManager
	ExportsConfig   ExportsConfigManager
	AuditSearch     func(ctx context.Context, q AuditQuery) (broker.AuditPage, error)
	AuditSummary    func(ctx context.Context, since, until time.Time, buckets int) (broker.AuditSummary, error)
	Registry        RegistrySource
	Directory       iam.AccountDirectory
	APITokens       iam.TokenManager
	Security        iam.AccountSecurity
	TOTP            httpserver.TOTPChecker
	IAMGuard        iam.ChangeGuard
	UserOptions     func(context.Context) (UserOptions, error)
	OAuth           iam.OAuthServer
	UI              bool
}

// Handler serves the management-plane routes using Config and httpserver.Runtime.
type Handler struct {
	Config
	rt *httpserver.Runtime
}

// Mount registers all configured management-plane routes on engine.
func Mount(engine *gin.Engine, rt *httpserver.Runtime, cfg Config) {
	h := &Handler{Config: cfg, rt: rt}
	guards := rt.Guards
	if h.Reviewer != nil && h.Plans != nil {
		review := engine.Group("/approvals", guards(h.Reviewer, httpserver.PlaneReviewer)...)
		review.GET("", h.listPlans)
		review.GET("/:id", h.viewPlan)
		review.POST("/:id", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.review(actionApprove))
		review.POST("/:id/reject", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.review(actionReject))
		review.POST("/:id/break-glass", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.review(actionBreakGlass))
		review.POST("/:id/resolve", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.review(actionResolve))
	}
	if h.Reviewer != nil && h.Grants != nil {
		grants := engine.Group("/grants", append(guards(h.Reviewer, httpserver.PlaneReviewer), httpserver.RequireRole(iam.RoleApprover))...)
		grants.GET("", h.listGrants)
		grants.POST("/:id/approve", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.grantAction(actionApprove))
		grants.POST("/:id/revoke", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.grantAction(actionRevoke))
	}
	if h.Reviewer != nil && h.Exports != nil {
		review := engine.Group("/exports", append(guards(h.Reviewer, httpserver.PlaneReviewer),
			httpserver.RequireRole(iam.RoleApprover))...)
		review.GET("", h.listExports)
		review.POST("/approve", httpserver.LimitBody(64<<10), h.approveExports)
		review.POST("/:id/approve", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.exportAction(actionApprove))
		review.POST("/:id/reject", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.exportAction(actionReject))
	}
	if (h.Pending != nil && (h.Reviewer != nil || h.AdminAuth != nil)) || (h.AdminAuth != nil && h.Admin != nil) {
		reviewAuth := rt.Authenticate(h.Reviewer, httpserver.PlaneReviewer)
		observeAuth := rt.Authenticate(h.AdminAuth, httpserver.PlaneObserve)
		reviewLimit := rt.Limiter(httpserver.PlaneReviewer)
		observeLimit := rt.Limiter(httpserver.PlaneObserve)
		engine.GET("/events",
			func(c *gin.Context) {
				wantsPending, wantsSync, wantsStatus := parseEventTopics(c)
				if wantsPending {
					if h.Reviewer == nil {
						c.AbortWithStatus(http.StatusUnauthorized)
						return
					}
					reviewAuth(c)
					if c.IsAborted() {
						return
					}
				}
				if wantsSync || wantsStatus {
					if h.AdminAuth == nil {
						c.AbortWithStatus(http.StatusUnauthorized)
						return
					}
					observeAuth(c)
				}
			},
			httpserver.CrossOrigin(rt.Protect()),
			func(c *gin.Context) {
				_, wantsSync, wantsStatus := parseEventTopics(c)
				if wantsSync || wantsStatus {
					observeLimit(c)
					return
				}
				reviewLimit(c)
			},
			httpserver.NoStore,
			h.eventsStream(),
		)
	}
	if h.Requester != nil && h.Grants != nil {
		access := engine.Group("/access", guards(h.Requester, httpserver.PlaneRequest)...)
		access.GET("", h.myGrants)
		access.GET("/options", h.grantOptions)
		access.POST("", httpserver.LimitBody(8<<10), h.requestGrant)
		access.POST("/:id/revoke", httpserver.LimitBody(httpserver.MaxSmallJSONBody), h.grantAction(actionWithdraw))
	}
	if h.Requester != nil && h.Registry != nil {
		engine.GET("/registry", append(guards(h.Requester, httpserver.PlaneRequest), h.registry)...)
	}
	if h.AdminAuth != nil && h.Admin != nil {
		observe := engine.Group("/admin", guards(h.AdminAuth, httpserver.PlaneObserve)...)
		observe.GET("/snapshot", func(c *gin.Context) { httpserver.WriteJSON(c, http.StatusOK, h.Admin.Snapshot(c.Request.Context())) })
		observe.GET("/status", h.adminStatus)
		if h.AuditSearch != nil {
			observe.GET("/audit", h.searchAudit)
		}
		if h.AuditSummary != nil {
			observe.GET("/audit/summary", h.summarizeAudit)
		}
		adminGroup := engine.Group("/admin", guards(h.AdminAuth, httpserver.PlaneAdmin)...)
		adminGroup.POST("/upstreams/:upstream/resume", h.resumeUpstream)
		adminGroup.POST("/sync", h.syncConfiguration)
		if cfg.EffectiveConfig != nil {
			adminGroup.GET("/config/effective", h.effectiveConfig)
		}
		h.mountUpstreams(observe, adminGroup)
		h.mountRoles(observe, adminGroup)
		h.mountGovernance(observe, adminGroup)
		mountExportsConfig(observe, adminGroup, h)
	}
	if h.OAuth != nil && h.Requester != nil && h.UI {
		h.mountOAuthConsole(engine, guards)
	}
	h.mountAccounts(engine, guards)
}

func (h *Handler) logger() *slog.Logger { return h.rt.Logger() }

func (h *Handler) writeAudit(ctx context.Context, event broker.AuditEvent) error {
	return h.rt.WriteAudit(ctx, event)
}

func (h *Handler) adminStatus(c *gin.Context) {
	if c.Query("refresh") != "true" {
		if sub, ok := h.Admin.(statusSubscriber); ok {
			st, _ := sub.StatusSnapshot()
			httpserver.WriteJSON(c, http.StatusOK, st)
			return
		}
		if cached, ok := h.Admin.(interface {
			CachedStatus(context.Context, time.Duration) any
		}); ok {
			httpserver.WriteJSON(c, http.StatusOK, cached.CachedStatus(c.Request.Context(), statusProbeCacheAge))
			return
		}
	}
	httpserver.WriteJSON(c, http.StatusOK, h.Admin.Status(c.Request.Context()))
}

func (h *Handler) resumeUpstream(c *gin.Context) {
	logger := h.logger()
	var uri struct {
		Upstream string `uri:"upstream" binding:"required,max=64"`
	}
	if err := c.ShouldBindUri(&uri); err != nil {
		httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "upstream name does not match the contract")
		return
	}
	if err := h.Admin.ResumeUpstream(c.Request.Context(), uri.Upstream); err != nil {
		if errors.Is(err, broker.ErrUnknownUpstream) {
			httpserver.Problem(c, http.StatusNotFound, httpserver.CodeNotFound, "upstream not found")
			return
		}
		logger.Error("upstream resume failed", "upstream", uri.Upstream, "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeUnavailable, "drift marks unavailable")
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) searchAudit(c *gin.Context) {
	logger := h.logger()
	var q AuditQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		httpserver.Problem(
			c,
			http.StatusBadRequest,
			httpserver.CodeInvalidRequest,
			"query parameters do not match the audit contract",
		)
		return
	}
	if q.Since != "" {
		t, err := time.Parse(time.RFC3339Nano, q.Since)
		if err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid since timestamp")
			return
		}
		q.SinceTime = t
	}
	if q.Until != "" {
		t, err := time.Parse(time.RFC3339Nano, q.Until)
		if err != nil {
			httpserver.Problem(c, http.StatusBadRequest, httpserver.CodeInvalidRequest, "invalid until timestamp")
			return
		}
		q.UntilTime = t
	}
	if q.Limit == 0 {
		q.Limit = 100
	}
	page, err := h.AuditSearch(c.Request.Context(), q)
	switch {
	case errors.Is(err, ErrAuditUnsearchable):
		httpserver.Problem(c, http.StatusNotImplemented, "audit_unsearchable", err.Error())
		return
	case err != nil:
		logger.Error("audit search failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	if page.Events == nil {
		page.Events = []broker.AuditEvent{}
	}
	httpserver.WriteJSON(c, http.StatusOK, map[string]any{
		"events": page.Events,
		"total":  page.Total,
		"limit":  q.Limit,
		"offset": q.Offset,
	})
}

var summaryWindows = map[string]time.Duration{
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"24h": 24 * time.Hour,
	"7d":  7 * 24 * time.Hour,
}

func (h *Handler) summarizeAudit(c *gin.Context) {
	logger := h.logger()
	var q AuditSummaryQuery
	if err := c.ShouldBindQuery(&q); err != nil {
		httpserver.Problem(
			c,
			http.StatusBadRequest,
			httpserver.CodeInvalidRequest,
			"query parameters do not match the audit summary contract",
		)
		return
	}
	if q.Window == "" {
		q.Window = "24h"
	}
	if q.Buckets == 0 {
		q.Buckets = 12
	}
	dur := summaryWindows[q.Window]
	until := time.Now().UTC()
	since := until.Add(-dur)
	summary, err := h.AuditSummary(c.Request.Context(), since, until, q.Buckets)
	switch {
	case errors.Is(err, ErrAuditUnsearchable):
		httpserver.Problem(c, http.StatusNotImplemented, "audit_unsearchable", err.Error())
		return
	case err != nil:
		logger.Error("audit summary failed", "error", err)
		httpserver.ProblemInternal(c)
		return
	}
	summary.Window = q.Window
	httpserver.WriteJSON(c, http.StatusOK, summary)
}

func (h *Handler) syncConfiguration(c *gin.Context) {
	if err := h.writeAudit(c.Request.Context(), broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: httpserver.Actor(c).Subject,
		Agent: httpserver.PlaneAdmin, Tool: "configuration_sync", Decision: broker.DecisionAllow,
		Result: "admin_intent",
	}); err != nil {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	wait := c.Query("wait") == "true"
	version, status, err := h.Admin.Sync(c.Request.Context(), wait)
	if errors.Is(err, controlplane.ErrSyncUnavailable) {
		h.logger().Warn("configuration sync unavailable", "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, "sync_unavailable", "could not schedule configuration sync across replicas")
		return
	}
	if err != nil {
		h.logger().Error("configuration sync rejected", "error", err)
		httpserver.Problem(c, http.StatusUnprocessableEntity, "sync_rejected", "configuration sync failed; see gateway logs")
		return
	}
	if wait {
		httpserver.WriteJSON(c, http.StatusOK, gin.H{"version": version})
		return
	}
	markSyncPending(c)
	httpserver.WriteJSON(c, http.StatusAccepted, gin.H{"sync": status})
}

func markSyncPending(c *gin.Context) {
	c.Header("X-Airlock-Sync", string(controlplane.SyncPending))
}

func (h *Handler) adminGuard(c *gin.Context, action, target string) bool {
	p := httpserver.Actor(c)
	ctx := c.Request.Context()
	event := broker.AuditEvent{
		Time:      time.Now().UTC(),
		TraceID:   uuid.NewV7().String(),
		Principal: p.Subject,
		Agent:     httpserver.PlaneAdmin,
		Tool:      action,
		Decision:  broker.DecisionAllow,
		Reason:    target,
		Result:    "admin_intent",
	}
	if err := h.writeAudit(ctx, event); err != nil {
		httpserver.ProblemAuditUnavailable(c)
		return false
	}
	if h.TOTP != nil {
		code := strings.TrimSpace(c.GetHeader("X-Airlock-TOTP"))
		if err := h.TOTP.Verify(ctx, p.Subject, code); err != nil {
			event.Decision, event.Result = broker.DecisionDeny, httpserver.AuditTOTPRejected
			event.Time = time.Now().UTC()
			_ = h.writeAudit(ctx, event)
			switch {
			case errors.Is(err, broker.ErrTOTPNotEnrolled):
				httpserver.Problem(c, http.StatusForbidden, "totp_not_enrolled", "the current account has no enrolled TOTP authenticator")
			case errors.Is(err, broker.ErrTOTPReplay):
				httpserver.Problem(c, http.StatusForbidden, "totp_replayed", "TOTP code already used")
			case errors.Is(err, broker.ErrTOTPVerificationUnavailable):
				h.logger().ErrorContext(ctx, "admin TOTP verification unavailable", "err", err)
				httpserver.Problem(c, http.StatusServiceUnavailable, "totp_verification_unavailable", "TOTP verification unavailable")
			default:
				httpserver.ProblemTOTPInvalid(c, http.StatusForbidden)
			}
			return false
		}
	}
	return true
}

func (h *Handler) effectiveConfig(c *gin.Context) {
	value, err := h.EffectiveConfig()
	if err != nil {
		h.logger().Error("effective configuration projection failed", "error", err)
		httpserver.Problem(c, http.StatusServiceUnavailable, httpserver.CodeUnavailable, "effective configuration unavailable")
		return
	}
	if err := h.writeAudit(c.Request.Context(), broker.AuditEvent{
		Time: time.Now().UTC(), TraceID: uuid.NewV7().String(), Principal: httpserver.Actor(c).Subject,
		Agent: httpserver.PlaneAdmin, Tool: "config", Reason: broker.AuditConfigEffectiveRead, Result: "ok",
	}); err != nil {
		httpserver.ProblemAuditUnavailable(c)
		return
	}
	httpserver.WriteJSON(c, http.StatusOK, value)
}
