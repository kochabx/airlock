package httpserver

import "time"

// Limits and timeouts of the HTTP ingress, kept in one place.
const (
	// maxRequestBytes caps one /mcp request body.
	maxRequestBytes = 1 << 20
	// MaxIdPResponseBytes caps what an identity provider (JWKS, discovery,
	// token endpoint) may return.
	MaxIdPResponseBytes = 1 << 20
	// ClockSkew is the leeway for exp/nbf/iat when verifying JWTs.
	ClockSkew  = 30 * time.Second
	clockSkew  = ClockSkew
	jwksMaxAge = 10 * time.Minute
	// IdPTimeout bounds one request to the identity provider.
	IdPTimeout    = 10 * time.Second
	idpTimeout    = IdPTimeout
	notifyTimeout = 5 * time.Second
	shutdownGrace = 10 * time.Second

	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second
	idleTimeout       = 60 * time.Second
	writeTimeout      = 5 * time.Minute
	mcpSSEKeepalive   = 25 * time.Second

	maxIdPResponseBytes = MaxIdPResponseBytes
)

// mcpSSEKeepaliveInterval is the interval for SSE keepalive comments on /mcp;
// mutable in tests.
var mcpSSEKeepaliveInterval = mcpSSEKeepalive
