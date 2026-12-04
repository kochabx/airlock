package ingress

import "time"

// Limits and timeouts of the HTTP ingress, kept in one place.
const (
	// maxRequestBytes caps one /mcp request body.
	maxRequestBytes = 1 << 20
	// maxIdPResponseBytes caps what an identity provider (JWKS, discovery,
	// token endpoint) may return.
	maxIdPResponseBytes = 1 << 20
	// clockSkew is the leeway for exp/nbf/iat when verifying JWTs.
	clockSkew = 30 * time.Second
	// jwksMaxAge refreshes the signing keys at least this often.
	jwksMaxAge = 10 * time.Minute
	// idpTimeout bounds one request to the identity provider.
	idpTimeout = 10 * time.Second
	// notifyTimeout bounds delivery of one progress notification.
	notifyTimeout = 5 * time.Second
	// shutdownGrace lets in-flight requests finish when the server stops.
	shutdownGrace = 10 * time.Second

	readHeaderTimeout = 5 * time.Second
	readTimeout       = 15 * time.Second
	idleTimeout       = 60 * time.Second
	// writeTimeout is long: a tool call may stream progress for minutes.
	writeTimeout = 5 * time.Minute
)
