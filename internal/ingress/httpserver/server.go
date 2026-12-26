package httpserver

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/protocol"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

var (
	ginInit      sync.Once
	sessionValue = regexp.MustCompile(`^[A-Za-z0-9._-]{8,128}$`)
)

var mcpHTTPResponseBytes, _ = otel.Meter("airlock").Int64Histogram(
	"airlock.mcp.http.response.bytes",
	metric.WithUnit("By"),
	metric.WithDescription("MCP response body bytes written by the HTTP handler, including transport framing"),
)

const (
	mcpSessionHeader   = protocol.HeaderMCPSessionID
	mcpSessionStoreKey = "airlock.mcpSessionStore"
)

type mcpSessionHeaderKey struct{}

// errUnauthorized is any failed plane authentication.
var (
	errUnauthorized = errors.New("unauthorized")
	errForbidden    = errors.New("forbidden")
)

func (s *Server) logger() *slog.Logger {
	if s.Shared.Logger != nil {
		return s.Shared.Logger
	}
	return slog.New(slog.DiscardHandler)
}

func (s *Server) writeAudit(ctx context.Context, event broker.AuditEvent) error {
	if s.Shared.Audit == nil {
		return nil
	}
	if event.ClientIP == "" {
		event.ClientIP = broker.ClientIPFromContext(ctx)
	}
	return s.Shared.Audit.Write(ctx, event)
}

// Handler serves every route on one engine (no Admin.Listen: development).
func (s Server) Handler() http.Handler {
	engine := s.engine()
	s.mountData(engine)
	s.mountManagement(engine)
	return engine
}

// DataHandler is the agent-facing plane: /mcp and the health probes only.
func (s Server) DataHandler() http.Handler {
	engine := s.engine()
	s.mountData(engine)
	return engine
}

// ManagementHandler is the review, admin and console plane plus health probes.
func (s Server) ManagementHandler() http.Handler {
	engine := s.engine()
	s.mountManagement(engine)
	return engine
}

func (s *Server) mountManagement(engine *gin.Engine) {
	rt := NewRuntime(s)
	if s.Admin.Mount != nil {
		s.Admin.Mount(engine, rt)
	}
	if s.Console.UI && s.Console.Mount != nil {
		s.Console.Mount(engine, rt)
	}
}

func (s *Server) engine() *gin.Engine {
	ginInit.Do(func() {
		gin.SetMode(gin.ReleaseMode)
		gin.DefaultWriter, gin.DefaultErrorWriter = io.Discard, io.Discard
	})
	logger := s.logger()
	engine := gin.New()
	engine.ContextWithFallback = true
	engine.HandleMethodNotAllowed = true
	if err := engine.SetTrustedProxies(s.Shared.TrustedProxies); err != nil {
		logger.Error("invalid trusted proxies; trusting none", "error", err)
		_ = engine.SetTrustedProxies(nil)
	}
	engine.Use(gin.CustomRecoveryWithWriter(io.Discard, func(c *gin.Context, recovered any) {
		logger.Error("http handler panic", "path", c.FullPath(), "panic", recovered)
		ProblemInternal(c)
	}), accessLog(logger), func(c *gin.Context) {
		c.Request = c.Request.WithContext(broker.WithClientIP(c.Request.Context(), c.ClientIP()))
		c.Next()
	})

	engine.GET("/healthz", func(c *gin.Context) { c.Status(http.StatusOK) })
	engine.GET("/readyz", func(c *gin.Context) {
		ctx, cancel := context.WithTimeout(c.Request.Context(), time.Second)
		defer cancel()
		if s.Data.Ready != nil && s.Data.Ready(ctx) != nil {
			c.Status(http.StatusServiceUnavailable)
			return
		}
		c.Status(http.StatusOK)
	})
	return engine
}

// PlaneCheck pairs an authenticator with the plane whose roles are required.
type PlaneCheck struct {
	Auth  broker.AuthN
	Plane string
}

func (s *Server) authenticate(a broker.AuthN, plane string) gin.HandlerFunc {
	return s.requirePlanes(PlaneCheck{Auth: a, Plane: plane})
}

func (s *Server) requirePlanes(checks ...PlaneCheck) gin.HandlerFunc {
	return func(c *gin.Context) {
		var principal broker.Principal
		for _, check := range checks {
			p, err := s.resolvePrincipal(c.Request.Context(), c.Request, check.Auth, check.Plane, PlaneRoles(check.Plane))
			if errors.Is(err, errForbidden) {
				Problem(c, http.StatusForbidden, CodeForbidden, "forbidden")
				return
			}
			if err != nil {
				if check.Plane == PlaneAgent {
					challenge := "Bearer"
					if s.Data.Resource != nil {
						challenge += ` resource_metadata="` + s.Data.Resource.MetadataURL() + `"`
					}
					c.Header("WWW-Authenticate", challenge)
				}
				Problem(c, http.StatusUnauthorized, CodeUnauthorized, "unauthorized")
				return
			}
			principal = p
		}
		if len(checks) > 0 {
			c.Set(principalCtxKeyName, principal)
		}
		c.Next()
	}
}

func routeLabel(c *gin.Context) string {
	if r := c.GetString(routeKey); r != "" {
		return r
	}
	return c.FullPath()
}

func (s *Server) resolvePrincipal(
	ctx context.Context, req *http.Request, a broker.AuthN, plane string, requiredRoles []string,
) (broker.Principal, error) {
	if a == nil {
		return broker.Principal{}, errUnauthorized
	}
	authorization := req.Header.Get(HeaderAuthorization)
	token, _ := strings.CutPrefix(authorization, BearerPrefix)
	if authorization != "" && (token == authorization || strings.TrimSpace(token) == "") {
		return broker.Principal{}, errUnauthorized
	}
	var principal broker.Principal
	var err error
	if authorization == "" && plane != PlaneAgent && s.Console.UI && s.Console.CookieAuth != nil {
		principal, err = s.Console.CookieAuth.PrincipalFromCookie(ctx, req)
	} else {
		principal, err = a.Authenticate(ctx, token, nil)
	}
	if err != nil {
		return broker.Principal{}, errUnauthorized
	}
	if (plane != PlaneAgent && principal.AccountKind == broker.AccountKindService) ||
		(len(requiredRoles) > 0 &&
			!slices.ContainsFunc(requiredRoles, func(r string) bool { return slices.Contains(principal.SystemRoles, r) })) {
		return broker.Principal{}, errForbidden
	}
	return principal, nil
}

func (s *Server) mountData(engine *gin.Engine) {
	if r := s.Data.Resource; r != nil {
		metadata := func(c *gin.Context) {
			c.Header("Cache-Control", "public, max-age=3600")
			WriteJSON(c, http.StatusOK, r)
		}
		engine.GET(r.MetadataPath(), metadata)
		if path := r.MetadataPath(); path != wellKnownResource {
			engine.GET(wellKnownResource, metadata)
		}
	}
	if s.Data.OAuth != nil {
		s.mountOAuthPublic(engine)
	}
	stream := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return s.Data.Server },
		&mcp.StreamableHTTPOptions{
			Stateless:                    true,
			PropagateRequestCancellation: true,
		},
	)
	verified := auth.RequireBearerToken(func(ctx context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		p, ok := r.Context().Value(principalCtxKey{}).(broker.Principal)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			UserID:     p.Subject,
			Expiration: time.Now().Add(time.Hour),
			Extra:      map[string]any{PrincipalKey: p, mcpSessionStoreKey: s.Data.MCPSessions},
		}, nil
	}, nil)(stream)
	trust := NewProxyTrust(s.Shared.TrustedProxies)
	engine.Any("/mcp", s.authenticate(s.Data.Agent, PlaneAgent), LimitBody(maxRequestBytes), func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		if !s.applyMCPSession(c, &principal) {
			return
		}
		if s.Console.UI {
			principal.ConsoleURL = consoleURL(c.Request, trust)
		}
		r := c.Request.WithContext(context.WithValue(c.Request.Context(), principalCtxKey{}, principal))
		r.Header.Set(HeaderAuthorization, BearerPrefix+"authenticated")
		if s.Data.MCPSessions != nil {
			r = r.WithContext(context.WithValue(r.Context(), mcpSessionHeaderKey{}, c.Writer.Header()))
		}
		var w http.ResponseWriter = c.Writer
		if strings.Contains(c.Request.Header.Get(protocol.HeaderAccept), protocol.MediaTypeEventStream) {
			_ = http.NewResponseController(c.Writer).SetWriteDeadline(time.Time{})
			kw := newSSEKeepaliveWriter(c.Writer, mcpSSEKeepaliveInterval)
			defer kw.Close()
			w = kw
		}
		verified.ServeHTTP(w, r)
		if size := c.Writer.Size(); size >= 0 {
			mcpHTTPResponseBytes.Record(r.Context(), int64(size))
		}
	})
	authAgent := s.authenticate(s.Data.Agent, PlaneAgent)
	if s.Data.A2A != nil {
		forwardA2A := s.forwardMultiprotocol(s.Data.A2A)
		pin := pinProtocol(s.Data.PinA2A)
		engine.GET("/.well-known/agent-card.json", pin, authAgent, forwardA2A)
		engine.Any("/a2a", pin, authAgent, LimitBody(4<<20), forwardA2A)
		engine.Any("/a2a/*path", pin, authAgent, LimitBody(4<<20), forwardA2A)
	}
	if s.Data.LLM != nil {
		forwardLLM := s.forwardMultiprotocol(s.Data.LLM)
		pin := pinProtocol(s.Data.PinLLM)
		engine.GET("/v1/models", pin, authAgent, forwardLLM)
		engine.POST("/v1/chat/completions", pin, authAgent, LimitBody(8<<20), forwardLLM)
		engine.POST("/v1/responses", pin, authAgent, LimitBody(8<<20), forwardLLM)
		engine.POST("/v1/messages", pin, authAgent, LimitBody(8<<20), forwardLLM)
	}
}

func pinProtocol(pin func(context.Context) (context.Context, bool)) gin.HandlerFunc {
	return func(c *gin.Context) {
		if pin != nil {
			ctx, enabled := pin(c.Request.Context())
			if !enabled {
				c.AbortWithStatus(http.StatusNotFound)
				return
			}
			c.Request = c.Request.WithContext(ctx)
		}
		c.Next()
	}
}

func (s *Server) forwardMultiprotocol(next http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		r := c.Request.WithContext(protocol.WithPrincipal(c.Request.Context(), principal))
		r.Header.Del(HeaderAuthorization)
		next.ServeHTTP(c.Writer, r)
	}
}

func sessionID(r *http.Request, p broker.Principal) string {
	if value := r.Header.Get(SessionHeader); sessionValue.MatchString(value) {
		return p.Subject + "/" + value
	}
	return p.Subject + "/request-" + uuid.NewV7().String()
}

func consoleURL(r *http.Request, trust ProxyTrust) string {
	host := trust.host(r)
	if host == "" || strings.ContainsAny(host, "/?#@\\ \t\r\n") {
		return ""
	}
	scheme := "http"
	if trust.https(r) {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: host, Path: "/ui/"}).String()
}

// RegisterMCPSession issues an artifact session ID on legacy initialize.
func RegisterMCPSession(ctx context.Context, req mcp.Request) error {
	extra := req.GetExtra()
	if extra == nil || extra.TokenInfo == nil || extra.Header.Get(mcpSessionHeader) != "" {
		return nil
	}
	store, _ := extra.TokenInfo.Extra[mcpSessionStoreKey].(broker.MCPSessionStore)
	if store == nil {
		return nil
	}
	p, _ := extra.TokenInfo.Extra[PrincipalKey].(broker.Principal)
	header, _ := ctx.Value(mcpSessionHeaderKey{}).(http.Header)
	if header == nil {
		return nil
	}
	id := RandomToken()
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := store.RegisterMCP(ctx, p.Subject, id); err != nil {
		return &jsonrpc.Error{Code: jsonrpc.CodeInternalError, Message: "MCP session store unavailable"}
	}
	header.Set(mcpSessionHeader, id)
	return nil
}

func (s *Server) applyMCPSession(c *gin.Context, principal *broker.Principal) bool {
	id := c.GetHeader(mcpSessionHeader)
	if s.Data.MCPSessions == nil || id == "" || (c.Request.Method != http.MethodPost && c.Request.Method != http.MethodDelete) {
		return true
	}
	if !sessionValue.MatchString(id) {
		c.Status(http.StatusNotFound)
		return false
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 2*time.Second)
	defer cancel()
	use := s.Data.MCPSessions.TouchMCP
	if c.Request.Method == http.MethodDelete {
		use = s.Data.MCPSessions.DeleteMCP
	}
	found, err := use(ctx, principal.Subject, id)
	if err != nil {
		c.Status(http.StatusServiceUnavailable)
		return false
	}
	if !found {
		c.Status(http.StatusNotFound)
		return false
	}
	if c.Request.Method == http.MethodDelete {
		c.Status(http.StatusNoContent)
		return false
	}
	if principal.EphemeralSession {
		principal.SessionID = principal.Subject + "/mcp/" + id
		principal.EphemeralSession = false
	}
	return true
}

// Listen serves plaintext HTTP until ctx ends, then shuts down gracefully.
func (s Server) Listen(ctx context.Context, addr string) error {
	if s.Admin.Listen == "" {
		//nolint:contextcheck // Handler construction registers request-scoped callbacks.
		return serve(ctx, s.endStreamsOnShutdown(newHTTPServer(addr, s.Handler())))
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	servers := []*http.Server{
		//nolint:contextcheck // Handler construction registers request-scoped callbacks.
		newHTTPServer(addr, s.DataHandler()),
		//nolint:contextcheck // Handler construction registers request-scoped callbacks.
		s.endStreamsOnShutdown(newHTTPServer(s.Admin.Listen, s.ManagementHandler())),
	}
	errs := make(chan error, len(servers))
	for _, server := range servers {
		go func() {
			err := serve(ctx, server)
			cancel()
			errs <- err
		}()
	}
	var all []error
	for range servers {
		all = append(all, <-errs)
	}
	return errors.Join(all...)
}

func (s *Server) endStreamsOnShutdown(server *http.Server) *http.Server {
	if s.Admin.OnShutdown != nil {
		server.RegisterOnShutdown(s.Admin.OnShutdown)
	}
	return server
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		IdleTimeout:       idleTimeout,
		WriteTimeout:      writeTimeout,
	}
}

func serve(ctx context.Context, server *http.Server) error {
	done := make(chan struct{})
	//nolint:contextcheck // Shutdown work runs after the serving context is canceled.
	stop := context.AfterFunc(ctx, func() {
		defer close(done)
		shutdown, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := server.Shutdown(shutdown); err != nil {
			_ = server.Close()
		}
	})
	err := server.ListenAndServe()
	if !stop() {
		<-done
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func accessLog(logger *slog.Logger) gin.HandlerFunc {
	return func(c *gin.Context) {
		start := time.Now()
		c.Next()
		status := c.Writer.Status()
		if status == http.StatusOK {
			switch c.FullPath() {
			case "/healthz", "/readyz":
				return
			}
		}
		logger.Info(
			"http request",
			"method",
			c.Request.Method,
			"route",
			routeLabel(c),
			"status",
			status,
			"duration_ms",
			time.Since(start).Milliseconds(),
		)
	}
}
