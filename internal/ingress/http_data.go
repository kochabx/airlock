package ingress

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/metric"
)

// ProtectedResource is the RFC 9728 metadata of the /mcp endpoint.
type ProtectedResource struct {
	// Resource is the canonical URL of /mcp as clients reach it, such as
	// https://airlock.example/mcp; tokens must carry it as audience.
	Resource             string   `json:"resource"`
	AuthorizationServers []string `json:"authorization_servers"`
	Scopes               []string `json:"scopes_supported,omitempty"`
	BearerMethods        []string `json:"bearer_methods_supported"`
	ResourceName         string   `json:"resource_name,omitempty"`
}

// MetadataPath is where the metadata for resource is served: the
// well-known prefix followed by the resource's path (RFC 9728 section 3.1).
func (p *ProtectedResource) MetadataPath() string {
	u, err := url.Parse(p.Resource)
	if err != nil {
		return wellKnownResource
	}
	return wellKnownResource + strings.TrimRight(u.Path, "/")
}

// MetadataURL is the absolute URL clients fetch, sent in WWW-Authenticate.
func (p *ProtectedResource) MetadataURL() string {
	u, err := url.Parse(p.Resource)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host + p.MetadataPath()
}

const wellKnownResource = "/.well-known/oauth-protected-resource"

var mcpHTTPResponseBytes, _ = otel.Meter("airlock").Int64Histogram(
	"airlock.mcp.http.response.bytes",
	metric.WithUnit("By"),
	metric.WithDescription("MCP response body bytes written by the HTTP handler, including transport framing"),
)

// mountData adds the Streamable HTTP endpoint for agents.
func (h *HTTP) mountData(engine *gin.Engine) {
	if r := h.Resource; r != nil {
		metadata := func(c *gin.Context) {
			c.Header("Cache-Control", "public, max-age=3600")
			writeJSON(c, http.StatusOK, r)
		}
		engine.GET(r.MetadataPath(), metadata)
		if path := r.MetadataPath(); path != wellKnownResource {
			engine.GET(wellKnownResource, metadata) // clients that skip the path suffix
		}
	}
	if h.OAuth != nil {
		h.mountOAuthPublic(engine)
	}
	stream := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return h.Server },
		&mcp.StreamableHTTPOptions{Stateless: true},
	)
	// The SDK carries TokenInfo into every request handler; the principal
	// authenticated here rides along in TokenInfo.Extra.
	verified := auth.RequireBearerToken(func(ctx context.Context, _ string, r *http.Request) (*auth.TokenInfo, error) {
		p, ok := r.Context().Value(principalCtxKey{}).(broker.Principal)
		if !ok {
			return nil, auth.ErrInvalidToken
		}
		return &auth.TokenInfo{
			UserID:     p.Subject,
			Expiration: time.Now().Add(time.Hour),
			Extra:      map[string]any{principalKey: p, mcpSessionStoreKey: h.MCPSessions},
		}, nil
	}, nil)(stream)
	trust := NewProxyTrust(h.TrustedProxies)
	engine.Any("/mcp", h.authenticate(h.Agent, planeAgent), limitBody(maxRequestBytes), func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		if !h.applyMCPSession(c, &principal) {
			return
		}
		if h.UI {
			principal.ConsoleURL = consoleURL(c.Request, trust)
		}
		r := c.Request.WithContext(context.WithValue(c.Request.Context(), principalCtxKey{}, principal))
		// Replace the credential so it never travels further than this check.
		r.Header.Set(headerAuthorization, bearerPrefix+"authenticated")
		if h.MCPSessions != nil {
			r = r.WithContext(context.WithValue(r.Context(), mcpSessionHeaderKey{}, c.Writer.Header()))
		}
		verified.ServeHTTP(c.Writer, r)
		if size := c.Writer.Size(); size >= 0 {
			mcpHTTPResponseBytes.Record(r.Context(), int64(size))
		}
	})
	if h.A2A != nil {
		forwardA2A := h.forwardMultiprotocol(h.A2A)
		engine.GET("/.well-known/agent-card.json", h.authenticate(h.Agent, planeAgent), forwardA2A)
		engine.Any("/a2a", h.authenticate(h.Agent, planeAgent), limitBody(4<<20), forwardA2A)
		engine.Any("/a2a/*path", h.authenticate(h.Agent, planeAgent), limitBody(4<<20), forwardA2A)
	}
	if h.LLM != nil {
		forwardLLM := h.forwardMultiprotocol(h.LLM)
		engine.GET("/v1/models", h.authenticate(h.Agent, planeAgent), forwardLLM)
		engine.POST("/v1/chat/completions", h.authenticate(h.Agent, planeAgent), limitBody(8<<20), forwardLLM)
		engine.POST("/v1/responses", h.authenticate(h.Agent, planeAgent), limitBody(8<<20), forwardLLM)
		engine.POST("/v1/messages", h.authenticate(h.Agent, planeAgent), limitBody(8<<20), forwardLLM)
	}
}

func (h *HTTP) forwardMultiprotocol(next http.Handler) gin.HandlerFunc {
	return func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		r := c.Request.WithContext(broker.WithPrincipal(c.Request.Context(), principal))
		r.Header.Del("Authorization")
		next.ServeHTTP(c.Writer, r)
	}
}

// sessionID scopes pseudonym sessions. With the session header a client
// keeps stable pseudonyms across requests; without it every request gets
// a fresh session, so stateless calls never share one long-lived salt.
func sessionID(r *http.Request, p broker.Principal) string {
	if value := r.Header.Get(SessionHeader); sessionValue.MatchString(value) {
		return p.Subject + "/" + value
	}
	return p.Subject + "/request-" + uuid.NewV7().String()
}

// consoleURL is the console address on the origin the request reached:
// https when TLS ends here or at a trusted proxy that says so. Forwarded
// headers from anyone else are ignored, so a client cannot plant a
// phishing host in approval notifications.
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
