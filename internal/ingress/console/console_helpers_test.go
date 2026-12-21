package console

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type (
	Tokens      = httpserver.Tokens
	Static      = httpserver.Static
	Chain       = httpserver.Chain
	OIDC        = httpserver.OIDC
	GroupGrant  = httpserver.GroupGrant
	RateLimits  = httpserver.RateLimits
	AuditQuery  = admin.AuditQuery
	UserOptions = admin.UserOptions
)

const maxBuckets = httpserver.MaxBuckets

type fakeAdmin struct{}

func (fakeAdmin) Snapshot(context.Context) map[string]any { return map[string]any{"version": "v1"} }
func (fakeAdmin) Status(context.Context) any              { return map[string]any{"upstreams": []any{}} }
func (fakeAdmin) ResumeUpstream(_ context.Context, server string) error {
	if server != "k8s" {
		return fmt.Errorf("%w: %s", broker.ErrUnknownUpstream, server)
	}
	return nil
}
func (fakeAdmin) Sync(_ context.Context, _ bool) (string, controlplane.SyncStatus, error) {
	return "v1", controlplane.SyncStatus{State: controlplane.SyncPending}, nil
}

type HTTP struct {
	Agent       broker.AuthN
	Server      *mcp.Server
	Reviewer    broker.AuthN
	AdminAuth   broker.AuthN
	Requester   broker.AuthN
	Plans       broker.PlanDesk
	Grants      broker.GrantDesk
	Exports     admin.ExportReview
	Pending     *controlplane.PendingHub
	Admin       admin.AdminAPI
	Directory   iam.AccountDirectory
	APITokens   iam.TokenManager
	Security    iam.AccountSecurity
	TOTP        httpserver.TOTPChecker
	UserOptions func(context.Context) (admin.UserOptions, error)
	UI          bool
	UIAuth      *UIAuth
	Audit       broker.AuditSink
	Logger      *slog.Logger
	Limits      httpserver.RateLimits
}

func (h HTTP) Handler() http.Handler {
	var cookieAuth httpserver.CookieAuth
	if h.UIAuth != nil {
		cookieAuth = h.UIAuth
	}
	return httpserver.Server{
		Data: httpserver.DataPlaneConfig{
			Agent:  h.Agent,
			Server: h.Server,
		},
		Admin: httpserver.AdminPlaneConfig{
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				admin.Mount(engine, rt, admin.Config{
					Reviewer:    h.Reviewer,
					AdminAuth:   h.AdminAuth,
					Requester:   h.Requester,
					Plans:       h.Plans,
					Grants:      h.Grants,
					Exports:     h.Exports,
					Pending:     h.Pending,
					Admin:       h.Admin,
					Directory:   h.Directory,
					APITokens:   h.APITokens,
					Security:    h.Security,
					TOTP:        h.TOTP,
					UserOptions: h.UserOptions,
					UI:          h.UI,
				})
			},
		},
		Console: httpserver.ConsoleConfig{
			UI:         h.UI,
			CookieAuth: cookieAuth,
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				Mount(engine, rt, h.UIAuth)
			},
		},
		Shared: httpserver.SharedInfraConfig{
			Audit:  h.Audit,
			Logger: h.Logger,
			Limits: h.Limits,
		},
	}.Handler()
}

func consoleHandler(t *testing.T, ui bool, search func(context.Context, AuditQuery) ([]broker.AuditEvent, error)) http.Handler {
	return HTTP{
		Requester: Tokens{"alice": {Subject: "alice"}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{},
		Server:    mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Limits:    RateLimits{Review: 1000, Admin: 1000},
		UI:        ui,
	}.Handler()
}

func send(h http.Handler, token, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	return w
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func connect(t testing.TB, handler http.Handler, token string) *mcp.ClientSession {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	client := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		r.Header.Set("Authorization", "Bearer "+token)
		return http.DefaultTransport.RoundTrip(r)
	})}
	session, err := mcp.NewClient(&mcp.Implementation{Name: "t", Version: "1"}, nil).Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: server.URL + "/mcp", HTTPClient: client, DisableStandaloneSSE: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { session.Close() })
	return session
}
