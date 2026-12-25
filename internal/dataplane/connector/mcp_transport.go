package connector

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/broker/protocol"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Transports: runner-proxied container MCP (Streamable HTTP), Streamable HTTP
// with TLS/mTLS and SSRF netguard, and in-process OpenAPI.

func (s *MCP) transport(ctx context.Context) (mcp.Transport, error) {
	if s.Settings.Transport == broker.TransportOpenAPI {
		return s.openAPI(ctx)
	}
	if s.Settings.Transport == broker.TransportStdio && s.Settings.Endpoint == "" {
		return nil, errors.New("container upstream requires airlock runner (set AIRLOCK_RUNNER_ENDPOINT)")
	}
	client, err := HTTPClient(ctx, s.Settings, s.ResolveCredential)
	if err != nil {
		return nil, err
	}
	return &mcp.StreamableClientTransport{
		Endpoint:             s.Settings.Endpoint,
		HTTPClient:           client,
		DisableStandaloneSSE: s.Settings.Transport != broker.TransportStdio,
		MaxRetries:           -1,
	}, nil
}

// remote reports an upstream reached over HTTP (MCP or OpenAPI): it takes
// per-call credentials and a slow request does not mean a dead session.
func (s *MCP) remote() bool {
	return s.Settings.Transport == broker.TransportHTTP || s.Settings.Transport == broker.TransportOpenAPI
}

// defaultHTTPTimeout bounds one HTTP exchange with an upstream whose
// timeout is unset, so a stalled server cannot hold a call forever.
const defaultHTTPTimeout = 2 * time.Minute

func HTTPClient(ctx context.Context, settings Upstream, resolve func(context.Context, string) (string, error)) (*http.Client, error) {
	return newHTTPClient(ctx, settings, resolve, netguard.TransportOptions{})
}

func newHTTPClient(ctx context.Context, settings Upstream, resolve func(context.Context, string) (string,
	error), options netguard.TransportOptions) (*http.Client, error) {
	var caFile, certFile, keyFile string
	if settings.TLS != nil {
		caFile, certFile, keyFile = settings.TLS.CAFile, settings.TLS.CertFile, settings.TLS.KeyFile
	}
	tlsCfg, err := broker.ClientTLS(caFile, certFile, keyFile)
	if err != nil {
		return nil, err
	}
	options.TLS = tlsCfg
	base := netguard.NewTransport(options)
	limit := settings.MaxDownstreamBytes
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	timeout := time.Duration(settings.Timeout) * time.Second
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	h := headerTransport{next: base, limit: limit, timeout: timeout}
	secretKey := settings.StoreSecret
	if secretKey == "" && strings.HasPrefix(settings.SecretRef, broker.SecretPrefixEnv) {
		secretKey = strings.TrimPrefix(settings.SecretRef, broker.SecretPrefixEnv)
	}
	if secretKey != "" {
		if resolve == nil {
			return nil, errors.New("upstream secret provider is unavailable")
		}
		token, err := resolve(ctx, secretKey)
		if err != nil {
			return nil, err
		}
		h.header, h.value = settings.Header, token
		if h.header == "" {
			h.header, h.value = protocol.HeaderAuthorization, protocol.BearerPrefix+token
		}
	}
	return &http.Client{
		Transport:     h,
		CheckRedirect: netguard.NoRedirect,
	}, nil
}

// headerTransport adds the call's lease credential (or the static backend
// credential), enforces per-request timeouts for non-SSE exchanges, and bounds
// how much of a response body is read.
type headerTransport struct {
	header, value string
	next          http.RoundTripper
	limit         int64
	timeout       time.Duration
}

func isSubscriptionStream(r *http.Request) bool {
	if !strings.Contains(r.Header.Get(protocol.HeaderAccept), protocol.MediaTypeEventStream) {
		return false
	}
	return r.Method == http.MethodGet ||
		(r.Method == http.MethodPost && r.Header.Get(protocol.HeaderMCPMethod) == "subscriptions/listen")
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ctx := r.Context()
	var cancel context.CancelFunc
	subscription := isSubscriptionStream(r)
	if !subscription && h.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, h.timeout)
	}
	req := r.Clone(ctx)
	if c, ok := ctx.Value(credentialKey{}).(credential); ok {
		req.Header.Set(c.header, c.value)
	} else if h.header != "" {
		req.Header.Set(h.header, h.value)
	}
	resp, err := h.next.RoundTrip(req)
	if err != nil {
		if cancel != nil {
			cancel()
		}
		return nil, err
	}
	if !subscription && h.limit > 0 {
		resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: h.limit}
	}
	if cancel != nil {
		resp.Body = &cancelOnCloseBody{ReadCloser: resp.Body, cancel: cancel}
	}
	return resp, nil
}

type cancelOnCloseBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *cancelOnCloseBody) Close() error {
	err := b.ReadCloser.Close()
	b.cancel()
	return err
}

func (h headerTransport) CloseIdleConnections() {
	if c, ok := h.next.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}

var ErrResponseTooLarge = errors.New("downstream response exceeds max_response_bytes")

// limitedBody fails a read once the downstream sends more than allowed,
// so an oversized response cannot exhaust gateway memory. A body of
// exactly the limit is read to its end.
type limitedBody struct {
	io.ReadCloser
	remaining int64 // bytes still allowed
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// Read one byte past the limit to tell "exactly the limit" from "more".
	if int64(len(p)) > b.remaining+1 {
		p = p[:b.remaining+1]
	}
	n, err := b.ReadCloser.Read(p)
	if int64(n) > b.remaining {
		b.remaining = 0
		return 0, ErrResponseTooLarge
	}
	b.remaining -= int64(n)
	return n, err
}

func (s *MCP) closeIdle() {
	if s.httpClient != nil {
		s.httpClient.CloseIdleConnections()
		s.httpClient = nil
	}
}

// closeOpenAPIIdle drops the OpenAPI client's idle connections, when that
// in-process server was ever built.
func (s *MCP) closeOpenAPIIdle() {
	if client := s.openapiClient.Load(); client != nil {
		client.CloseIdleConnections()
	}
}

type credentialKey struct{}

type credential struct{ header, value string }

// withLease attaches this call's credential to the HTTP request that carries
// it, overriding any static backend credential. Each call carries only its
// own lease, so concurrent callers with different roles never share a token.
func (s *MCP) withLease(ctx context.Context, lease broker.SecretLease) (context.Context, error) {
	token := lease.Values["value"]
	if token == "" {
		return ctx, nil
	}
	if !s.remote() {
		return nil, &broker.Rejection{
			Outcome: broker.OutcomeRejected,
			Reason:  "lease_unsupported",
			Message: "per-call credentials need an HTTP or OpenAPI upstream",
		}
	}
	header, value := s.Settings.Header, token
	if header == "" {
		header = protocol.HeaderAuthorization
		if !strings.Contains(token, " ") {
			value = protocol.BearerPrefix + token
		}
	}
	return context.WithValue(ctx, credentialKey{}, credential{header: header, value: value}), nil
}
