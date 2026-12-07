package connector

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Transports: stdio child processes and Streamable HTTP with TLS/mTLS,
// static headers, per-call credential leases and response size limits.

func (s *MCP) transport() (mcp.Transport, error) {
	if s.Settings.Transport == broker.TransportHTTP {
		client, err := HTTPClient(s.Settings, s.Secrets)
		if err != nil {
			return nil, err
		}
		return &mcp.StreamableClientTransport{
			Endpoint:             s.Settings.Endpoint,
			HTTPClient:           client,
			DisableStandaloneSSE: true,
			MaxRetries:           -1,
		}, nil
	}
	if s.Settings.Transport == broker.TransportOpenAPI {
		return s.openAPI()
	}
	env := []string{}
	for alias, value := range s.PluginEnv {
		env = append(env, alias+"="+value)
	}
	for _, key := range s.Settings.PassEnv {
		if value, ok := os.LookupEnv(key); ok {
			env = append(env, key+"="+value)
		}
	}
	cmd, err := SandboxCommand(s.Settings.Sandbox, s.Settings.Command, s.Settings.Args)
	if err != nil {
		return nil, err
	}
	cmd.Env = env
	// stderr is captured, bounded and scrubbed; the log survives restarts
	// so a crash loop stays visible. WaitDelay bounds the copy goroutine
	// when a grandchild keeps the pipe open.
	capture := s.stderr.Load()
	if capture == nil {
		capture = NewStderrLog(s.Name, s.Logger, s.Scrub)
		s.stderr.Store(capture)
	}
	cmd.Stderr = capture
	cmd.WaitDelay = time.Second
	return &mcp.CommandTransport{Command: cmd, TerminateDuration: terminateGrace}, nil
}

// remote reports an upstream reached over HTTP (MCP or OpenAPI): it takes
// per-call credentials and a slow request does not mean a dead session.
func (s *MCP) remote() bool {
	return s.Settings.Transport == broker.TransportHTTP || s.Settings.Transport == broker.TransportOpenAPI
}

// defaultHTTPTimeout bounds one HTTP exchange with an upstream whose
// timeout is unset, so a stalled server cannot hold a call forever.
const defaultHTTPTimeout = 2 * time.Minute

func HTTPClient(settings Upstream, provider SecretProvider) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	config, err := broker.ClientTLS(settings.CAFile, settings.CertFile, settings.KeyFile)
	if err != nil {
		return nil, err
	}
	transport.TLSClientConfig = config
	limit := settings.MaxResponseBytes
	if limit <= 0 {
		limit = defaultMaxResponseBytes
	}
	h := headerTransport{next: transport, limit: limit}
	if settings.SecretEnv != "" {
		if provider == nil {
			provider = EnvSecrets{}
		}
		token, err := provider.Get(settings.SecretEnv)
		if err != nil {
			return nil, err
		}
		h.header, h.value = settings.Header, token
		if h.header == "" {
			h.header, h.value = "Authorization", "Bearer "+token
		}
	}
	timeout := time.Duration(settings.Timeout) * time.Second
	if timeout <= 0 {
		timeout = defaultHTTPTimeout
	}
	return &http.Client{
		Transport:     h,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

// headerTransport adds the call's lease credential (or the static backend
// credential) and bounds how much of a response body is read.
type headerTransport struct {
	header, value string
	next          *http.Transport
	limit         int64
}

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	req := r.Clone(r.Context())
	if c, ok := r.Context().Value(credentialKey{}).(credential); ok {
		req.Header.Set(c.header, c.value)
	} else if h.header != "" {
		req.Header.Set(h.header, h.value)
	}
	resp, err := h.next.RoundTrip(req)
	if err == nil && h.limit > 0 {
		resp.Body = &limitedBody{ReadCloser: resp.Body, remaining: h.limit}
	}
	return resp, err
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

func (h headerTransport) CloseIdleConnections() { h.next.CloseIdleConnections() }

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
		header = "Authorization"
		if !strings.Contains(token, " ") {
			value = "Bearer " + token
		}
	}
	return context.WithValue(ctx, credentialKey{}, credential{header: header, value: value}), nil
}

// Stderr returns the captured stderr of a stdio upstream; ok is false for
// HTTP upstreams and before the first start.
func (s *MCP) Stderr() (StderrSnapshot, bool) {
	capture := s.stderr.Load()
	if capture == nil {
		return StderrSnapshot{}, false
	}
	return capture.Snapshot(), true
}
