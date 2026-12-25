package admin_test

import (
	"context"
	"log/slog"
	"net/http"

	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/console"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
	ingressmcp "github.com/kochabx/airlock/internal/ingress/mcp"

	"github.com/kochabx/airlock/internal/storage/sqlstore"

	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type (
	Tokens                  = httpserver.Tokens
	Static                  = httpserver.Static
	Chain                   = httpserver.Chain
	OIDC                    = httpserver.OIDC
	GroupGrant              = httpserver.GroupGrant
	RateLimits              = httpserver.RateLimits
	ProtectedResource       = httpserver.ProtectedResource
	UIAuth                  = console.UIAuth
	AuditQuery              = admin.AuditQuery
	AdminAPI                = admin.AdminAPI
	UpstreamManager         = admin.UpstreamManager
	RoleManager             = admin.RoleManager
	GovernanceManager       = admin.GovernanceManager
	CapabilityManager          = admin.CapabilityManager
	CapabilityOps              = admin.CapabilityOps
	ToolsSource          = admin.ToolsSource
	ToolsView            = admin.ToolsView
	UserOptions             = admin.UserOptions
	UpstreamCreateRequest   = admin.UpstreamCreateRequest
	UpstreamUpdateRequest   = admin.UpstreamUpdateRequest
	UpstreamUpgradeRequest  = admin.UpstreamUpgradeRequest
	UpstreamRollbackRequest = admin.UpstreamRollbackRequest
	Access                  = ingressmcp.Access
	OptimizationSettings    = ingressmcp.OptimizationSettings
	ToolSearch              = ingressmcp.ToolSearch
)

const (
	SessionHeader     = httpserver.SessionHeader
	AccessOptionsTool = ingressmcp.AccessOptionsTool
	RequestAccessTool = ingressmcp.RequestAccessTool
	SearchToolsTool   = ingressmcp.SearchToolsTool
	CallToolTool      = ingressmcp.CallToolTool
	ReadArtifactTool  = ingressmcp.ReadArtifactTool
	mcpSessionHeader  = "Mcp-Session-Id"
)

var (
	NewServer            = ingressmcp.NewServer
	ResolveSchema        = ingressmcp.ResolveSchema
	ErrAuditUnsearchable = admin.ErrAuditUnsearchable
)

type HTTP struct {
	EffectiveConfig func() (any, error)
	MCPSessions     broker.MCPSessionStore
	Agent           broker.AuthN
	Server          *mcp.Server
	Ready           func(context.Context) error
	Resource        *httpserver.ProtectedResource
	A2A             http.Handler
	LLM             http.Handler
	Reviewer        broker.AuthN
	AdminAuth       broker.AuthN
	Requester       broker.AuthN
	Plans           broker.PlanDesk
	Grants          broker.GrantDesk
	Pending         *controlplane.PendingHub
	Admin           admin.AdminAPI
	Upstreams       admin.UpstreamManager
	Roles           admin.RoleManager
	Governance      admin.GovernanceManager
	Capabilities    admin.CapabilityManager
	CapabilityOps   admin.CapabilityOps
	AuditSearch     func(ctx context.Context, q admin.AuditQuery) (broker.AuditPage, error)
	AuditSummary    func(ctx context.Context, since, until time.Time, buckets int) (broker.AuditSummary, error)
	Tools           admin.ToolsSource
	Directory       iam.AccountDirectory
	APITokens       iam.TokenManager
	Security        iam.AccountSecurity
	TOTP            httpserver.TOTPChecker
	UserOptions     func(context.Context) (admin.UserOptions, error)
	AdminListen     string
	UI              bool
	UIAuth          *console.UIAuth
	OAuth           iam.OAuthServer
	OAuthConsoleURL string
	Audit           broker.AuditSink
	Logger          *slog.Logger
	Limits          httpserver.RateLimits
	SharedLimits    broker.Counter
	TrustedProxies  []string
}

func (h HTTP) toServer() httpserver.Server {
	var onShutdown func()
	if h.Pending != nil {
		onShutdown = h.Pending.Shutdown
	}
	var cookieAuth httpserver.CookieAuth
	if h.UIAuth != nil {
		cookieAuth = h.UIAuth
	}
	return httpserver.Server{
		Data: httpserver.DataPlaneConfig{
			MCPSessions:     h.MCPSessions,
			Agent:           h.Agent,
			Server:          h.Server,
			Ready:           h.Ready,
			Resource:        h.Resource,
			A2A:             h.A2A,
			LLM:             h.LLM,
			OAuth:           h.OAuth,
			OAuthConsoleURL: h.OAuthConsoleURL,
		},
		Admin: httpserver.AdminPlaneConfig{
			Listen:     h.AdminListen,
			OnShutdown: onShutdown,
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				admin.Mount(engine, rt, admin.Config{
					Reviewer:        h.Reviewer,
					AdminAuth:       h.AdminAuth,
					EffectiveConfig: h.EffectiveConfig,
					Requester:       h.Requester,
					Plans:           h.Plans,
					Grants:          h.Grants,
					Pending:         h.Pending,
					Admin:           h.Admin,
					Upstreams:       h.Upstreams,
					Roles:           h.Roles,
					Governance:      h.Governance,
					Capabilities:         h.Capabilities,
					CapabilityOps:      h.CapabilityOps,
					AuditSearch:     h.AuditSearch,
					AuditSummary:    h.AuditSummary,
					Tools:        h.Tools,
					Directory:       h.Directory,
					APITokens:       h.APITokens,
					Security:        h.Security,
					TOTP:            h.TOTP,
					UserOptions:     h.UserOptions,
					OAuth:           h.OAuth,
					UI:              h.UI,
				})
			},
		},
		Console: httpserver.ConsoleConfig{
			UI:         h.UI,
			CookieAuth: cookieAuth,
			Mount: func(engine *gin.Engine, rt *httpserver.Runtime) {
				console.Mount(engine, rt, h.UIAuth)
			},
		},
		Shared: httpserver.SharedInfraConfig{
			Audit:          h.Audit,
			Logger:         h.Logger,
			Limits:         h.Limits,
			SharedLimits:   h.SharedLimits,
			TrustedProxies: h.TrustedProxies,
		},
	}
}

func newAccounts(t *testing.T) *sqlstore.AccountStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	sealer, err := sqlstore.ParseEncryptionKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := sqlstore.OpenAccounts(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (h HTTP) Handler() http.Handler           { return h.toServer().Handler() }
func (h HTTP) DataHandler() http.Handler       { return h.toServer().DataHandler() }
func (h HTTP) ManagementHandler() http.Handler { return h.toServer().ManagementHandler() }
func (h HTTP) Listen(ctx context.Context, addr string) error {
	return h.toServer().Listen(ctx, addr)
}
