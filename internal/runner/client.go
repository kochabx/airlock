package runner

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

// ClientOptions configures a gateway's HTTP client to an airlock runner.
type ClientOptions struct {
	Endpoint string
	Token    string
	CAFile   string
	CertFile string
	KeyFile  string
}

// Client implements controlplane.RunnerClient over HTTP/HTTPS.
type Client struct {
	endpoint string
	token    string
	http     *http.Client
}

var _ controlplane.RunnerClient = (*Client)(nil)

// NewClient creates a RunnerClient targeting opts.Endpoint.
func NewClient(opts ClientOptions) (*Client, error) {
	ep := strings.TrimRight(strings.TrimSpace(opts.Endpoint), "/")
	if ep == "" {
		return nil, fmt.Errorf("runner endpoint is required")
	}
	tlsCfg, err := broker.ClientTLS(opts.CAFile, opts.CertFile, opts.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("runner tls: %w", err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.MaxIdleConns = 128
	tr.MaxIdleConnsPerHost = 64
	tr.IdleConnTimeout = 90 * time.Second
	tr.TLSClientConfig = tlsCfg
	return &Client{
		endpoint: ep,
		token:    opts.Token,
		http: &http.Client{
			Transport:     tr,
			CheckRedirect: netguard.NoRedirect,
			Timeout:       130 * time.Second,
		},
	}, nil
}

func (c *Client) Endpoint() string { return c.endpoint }
func (c *Client) Token() string    { return c.token }

func (c *Client) Check(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.endpoint+healthPath, nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return fmt.Errorf("runner healthz HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (c *Client) Capabilities(ctx context.Context) (controlplane.RunnerCapabilities, error) {
	var out controlplane.RunnerCapabilities
	err := c.doJSON(ctx, http.MethodGet, capabilitiesPath, nil, &out)
	return out, err
}

func (c *Client) ResolveImage(ctx context.Context, image string) (controlplane.RunnerImageMeta, error) {
	var out controlplane.RunnerImageMeta
	err := c.doJSON(ctx, http.MethodPost, resolveImagePath, resolveImageRequest{Image: image}, &out)
	return out, err
}

func (c *Client) Reconcile(ctx context.Context, revision int64, workloads []controlplane.RunnerWorkload) error {
	return c.doJSON(ctx, http.MethodPut, reconcilePath, reconcileRequest{Revision: revision, Workloads: workloads}, nil)
}

func (c *Client) Status(ctx context.Context) (map[string]controlplane.UpstreamRuntimeState, error) {
	var out map[string]controlplane.UpstreamRuntimeState
	err := c.doJSON(ctx, http.MethodGet, statusPath, nil, &out)
	return out, err
}

func (c *Client) Logs(ctx context.Context, name string, sinceSeq uint64) (controlplane.RunnerLogs, error) {
	var out controlplane.RunnerLogs
	path := fmt.Sprintf("%s%s?%s=%d", logsPath, url.PathEscape(name), logsSinceSeq, sinceSeq)
	err := c.doJSON(ctx, http.MethodGet, path, nil, &out)
	return out, err
}

func (c *Client) Close() error {
	c.http.CloseIdleConnections()
	return nil
}

type responseError struct {
	method, path, body string
	status             int
}

func (e *responseError) Error() string {
	return fmt.Sprintf("runner %s %s: HTTP %d: %s", e.method, e.path, e.status, e.body)
}

func (e *responseError) HTTPStatus() int { return e.status }

func (c *Client) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.endpoint+path, body)
	if err != nil {
		return err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer netguard.DrainAndClose(resp.Body)
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if resp.StatusCode == http.StatusNotFound {
			return controlplane.ErrUpstreamNotFound
		}
		return &responseError{method: method, path: path, status: resp.StatusCode, body: strings.TrimSpace(string(msg))}
	}
	if out != nil {
		return json.UnmarshalRead(resp.Body, out)
	}
	return nil
}
