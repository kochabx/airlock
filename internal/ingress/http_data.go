package ingress

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
	"uuid"

	"airlock/internal/broker"
	"github.com/gin-gonic/gin"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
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

// mountData adds the Streamable HTTP endpoint for agents.
func (h HTTP) mountData(engine *gin.Engine) {
	if r := h.Resource; r != nil {
		metadata := func(c *gin.Context) {
			c.Header("Cache-Control", "public, max-age=3600")
			c.JSON(http.StatusOK, r)
		}
		engine.GET(r.MetadataPath(), metadata)
		if path := r.MetadataPath(); path != wellKnownResource {
			engine.GET(wellKnownResource, metadata) // clients that skip the path suffix
		}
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
			Extra:      map[string]any{principalKey: p},
		}, nil
	}, nil)(stream)
	engine.Any("/mcp", h.authenticate(h.Agent, planeAgent), func(c *gin.Context) {
		principal := c.MustGet(principalCtxKeyName).(broker.Principal)
		principal.SessionID = sessionID(c.Request, principal)
		principal.EphemeralSession = !sessionValue.MatchString(c.Request.Header.Get(SessionHeader))
		r := c.Request.WithContext(context.WithValue(c.Request.Context(), principalCtxKey{}, principal))
		// Replace the credential so it never travels further than this check.
		r.Header.Set("Authorization", "Bearer authenticated")
		r.Body = http.MaxBytesReader(c.Writer, r.Body, maxRequestBytes)
		verified.ServeHTTP(c.Writer, r)
	})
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
