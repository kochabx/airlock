// Package secrets issues short-lived credentials to connectors at the moment
// of each call. Credentials never enter prompts, tool arguments, audit
// records or results; leases are released as soon as the call ends.
package secrets

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

const (
	// defaultLeaseTTL is a lease's lifetime when its source gives none.
	defaultLeaseTTL = 5 * time.Minute
	// requestTimeout bounds a credential helper run or a Vault / token
	// endpoint request.
	requestTimeout = 15 * time.Second
	// maxResponseBytes caps what a Vault or token endpoint may return.
	maxResponseBytes = 1 << 20
)

// Broker resolves secret references. Reference forms:
//
//	env:<alias>                    static value of the variable secrets.env maps alias to
//	exec:<name>                    credential helper configured by name
//	vault:<path>#<field>           Vault KV v2 or dynamic secret (lease revoked after use)
//	oauth:<name>                   OAuth token exchange (RFC 8693) or client credentials
//
// The lease reaches the MCP server as a bearer token (the "value" or
// "token" field) on the HTTP request that carries the call.
type Broker struct {
	Env   map[string]string   // alias -> environment variable
	Exec  map[string][]string // alias -> helper command
	Vault *Vault
	OAuth map[string]*OAuth // name -> token endpoint settings
	// Store resolves dynamic upstream encrypted KV secrets ("store:<name>#<key>").
	Store func(ctx context.Context, name, key string) (string, error)
	// Reserved are variables holding the gateway's own credentials; no
	// alias may resolve to them even if configuration validation missed it.
	Reserved []string
	envMu    sync.RWMutex
}

// SetEnv replaces the alias->env mapping used by env: secret lookups.
func (b *Broker) SetEnv(env map[string]string) {
	if b == nil {
		return
	}
	b.envMu.Lock()
	b.Env = maps.Clone(env)
	b.envMu.Unlock()
}

// Lease is a broker.SecretLease plus its release function.
type Lease struct {
	broker.SecretLease
	release func(context.Context) error
}

// Release revokes dynamic credentials and clears the values from memory.
func (l *Lease) Release(ctx context.Context) error {
	var err error
	if l.release != nil {
		revokeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
		defer cancel()
		err = l.release(revokeCtx)
	}
	for k := range l.Values {
		l.Values[k] = ""
		delete(l.Values, k)
	}
	return err
}

// Lease resolves ref for one call. Issuance runs under protect, which with
// GOEXPERIMENT=runtimesecret erases the memory credential handling used.
func (b *Broker) Lease(ctx context.Context, principal broker.Principal, ref string) (lease *Lease, err error) {
	protect(func() { lease, err = b.lease(ctx, principal, ref) })
	return lease, err
}

// EnvValue reads a declared environment alias for a connector's static
// credential, applying the same restrictions as an env: lease.
func (b *Broker) EnvValue(alias string) (value string, err error) {
	protect(func() { value, err = b.resolveEnv(alias) })
	return value, err
}

func (b *Broker) resolveEnv(alias string) (string, error) {
	if b == nil {
		return "", errors.New("secret broker is unavailable")
	}
	b.envMu.RLock()
	name, ok := b.Env[alias]
	b.envMu.RUnlock()
	ref := broker.SecretPrefixEnv + alias
	if !ok || name == "" {
		return "", fmt.Errorf("secret %q is not declared in secrets.env", ref)
	}
	if slices.Contains(b.Reserved, name) || strings.HasPrefix(name, "AIRLOCK_") && !strings.HasPrefix(name, "AIRLOCK_TOOL_") {
		return "", fmt.Errorf("secret %q refers to a reserved gateway variable", ref)
	}
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("secret %q is not set", ref)
	}
	return value, nil
}

// wipe zeroes a buffer that held credential bytes.
func wipe(b []byte) { clear(b) }

func (b *Broker) lease(ctx context.Context, principal broker.Principal, ref string) (*Lease, error) {
	lease := &Lease{Ref: ref, Values: map[string]string{}, Expires: time.Now().Add(defaultLeaseTTL)}
	if ref == "" {
		return lease, nil
	}
	kind, target, _ := strings.Cut(ref, ":")
	switch kind {
	case broker.SecretSchemeEnv:
		value, err := b.resolveEnv(target)
		if err != nil {
			return nil, err
		}
		lease.Values["value"] = value
	case broker.SecretSchemeExec:
		command, ok := b.Exec[target]
		if !ok || len(command) == 0 {
			return nil, fmt.Errorf("credential helper %q is not configured", target)
		}
		if err := runHelper(ctx, command, principal, lease); err != nil {
			return nil, err
		}
	case broker.SecretSchemeVault:
		if b.Vault == nil {
			return nil, errors.New("vault is not configured")
		}
		if err := b.Vault.read(ctx, target, lease); err != nil {
			return nil, err
		}
	case broker.SecretSchemeOAuth:
		o, ok := b.OAuth[target]
		if !ok {
			return nil, fmt.Errorf("oauth credential %q is not configured", target)
		}
		if err := o.read(ctx, lease); err != nil {
			return nil, fmt.Errorf("oauth credential %q: %w", target, err)
		}
	case broker.SecretSchemeStore:
		if b.Store == nil {
			return nil, errors.New("dynamic upstream secret store is not configured")
		}
		name, key, _ := strings.Cut(target, "#")
		if name == "" {
			return nil, fmt.Errorf("invalid store secret reference %q", ref)
		}
		val, err := b.Store(ctx, name, key)
		if err != nil {
			return nil, err
		}
		lease.Values["value"] = val
	default:
		return nil, fmt.Errorf("unknown secret reference %q", ref)
	}
	return lease, nil
}

// runHelper executes a credential helper (for KMS, STS or a cloud CLI) with
// a minimal environment. The helper prints {"values": {...}, "expires": RFC3339}
// or {"value": "...", "expires": ...}.
func runHelper(ctx context.Context, command []string, principal broker.Principal, lease *Lease) error {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], command[1:]...) //nolint:gosec // G204: operator-configured secret provider command
	defer configureHelperProcess(cmd)()
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"AIRLOCK_SUBJECT=" + principal.Subject,
	}
	// A helper that leaves children holding stdout open cannot hang the call.
	cmd.WaitDelay = time.Second
	stdout := &cappedBuffer{limit: maxResponseBytes}
	stderr := &cappedBuffer{limit: 4096}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	defer stdout.wipe()
	defer stderr.wipe()
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("credential helper failed (stderr bytes retained: %d, truncated: %t): %w",
			stderr.buf.Len(), stderr.overflow, err)
	}
	if stdout.overflow {
		return errors.New("credential helper output is too large")
	}
	var out struct {
		Value   string            `json:"value"`
		Values  map[string]string `json:"values"`
		Expires time.Time         `json:"expires"`
	}
	if err := json.Unmarshal(stdout.buf.Bytes(), &out); err != nil {
		return errors.New("credential helper returned invalid JSON")
	}
	maps.Copy(lease.Values, out.Values)
	if out.Value != "" {
		lease.Values["value"] = out.Value
	}
	if !out.Expires.IsZero() {
		lease.Expires = out.Expires
	}
	if len(lease.Values) == 0 {
		return errors.New("credential helper returned no credential")
	}
	return nil
}

// cappedBuffer keeps at most limit bytes and remembers an overflow; every
// buffer it grew through is wiped, not only the last one.
type cappedBuffer struct {
	buf      bytes.Buffer
	limit    int
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.buf.Len()+len(p) > c.limit {
		c.overflow = true
		return len(p), nil
	}
	if c.buf.Available() < len(p) {
		grown := make([]byte, c.buf.Len(), max(2*c.buf.Cap(), c.buf.Len()+len(p)))
		copy(grown, c.buf.Bytes())
		wipe(c.buf.Bytes()[:c.buf.Cap()])
		c.buf = *bytes.NewBuffer(grown)
	}
	return c.buf.Write(p)
}

func (c *cappedBuffer) wipe() { wipe(c.buf.Bytes()[:c.buf.Cap()]) }

// Vault talks to the HashiCorp Vault HTTP API.
type Vault struct {
	Address string
	Token   string
	Client  *http.Client
}

func NewVault(address, token, caFile string) (*Vault, error) {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !netguard.IsLoopbackHost(u.Hostname()))) {
		return nil, errors.New("vault address must be https (http only for localhost)")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		raw, err := os.ReadFile(caFile) //nolint:gosec // G304: operator-configured Vault CA bundle path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid Vault CA file")
		}
		tlsCfg.RootCAs = pool
	}
	return &Vault{
		Address: strings.TrimRight(address, "/"),
		Token:   token,
		// A redirect would carry X-Vault-Token to wherever it points.
		Client: &http.Client{
			Transport:     netguard.NewTransport(netguard.TransportOptions{TLS: tlsCfg}),
			Timeout:       requestTimeout,
			CheckRedirect: netguard.NoRedirect,
		},
	}, nil
}

func (v *Vault) do(ctx context.Context, method, path string, body any) (map[string]any, error) {
	// A path is joined under /v1/: dot segments, encoded or not, could
	// climb out of it to another API.
	for segment := range strings.SplitSeq(path, "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil || decoded == ".." || decoded == "." || strings.ContainsAny(decoded, "/%?#\\") {
			return nil, fmt.Errorf("vault path %q is not allowed", path)
		}
	}
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, v.Address+"/v1/"+strings.TrimPrefix(path, "/"), reader)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Vault-Token", v.Token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return map[string]any{}, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		return nil, fmt.Errorf("vault %s %s returned HTTP %d", method, path, resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	defer wipe(raw)
	if err != nil {
		return nil, err
	}
	if len(raw) > maxResponseBytes {
		return nil, errors.New("Vault response too large")
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// read fetches path (KV v2 or a dynamic engine). Dynamic leases are revoked on release.
func (v *Vault) read(ctx context.Context, target string, lease *Lease) (readErr error) {
	path, field, _ := strings.Cut(target, "#")
	out, err := v.do(ctx, http.MethodGet, path, nil)
	if err != nil {
		return err
	}
	if id, _ := out["lease_id"].(string); id != "" {
		lease.release = func(ctx context.Context) error {
			_, err := v.do(ctx, http.MethodPut, "sys/leases/revoke", map[string]any{"lease_id": id})
			return err
		}
	}
	defer func() {
		if readErr != nil {
			readErr = errors.Join(readErr, lease.Release(ctx))
		}
	}()
	data, _ := out["data"].(map[string]any)
	if _, kv2 := data["metadata"].(map[string]any); kv2 {
		data, _ = data["data"].(map[string]any) // KV v2 nests the secret
	}
	for k, value := range data {
		if s, ok := value.(string); ok && (field == "" || k == field) {
			lease.Values[k] = s
		}
	}
	if field != "" {
		value, ok := lease.Values[field]
		if !ok || value == "" {
			return fmt.Errorf("vault secret %q has no field %q", path, field)
		}
		lease.Values["value"] = value
	}
	if len(lease.Values) == 0 {
		return fmt.Errorf("vault secret %q has no usable fields", path)
	}
	if seconds, ok := out["lease_duration"].(float64); ok && seconds > 0 {
		lease.Expires = time.Now().Add(time.Duration(seconds) * time.Second)
	}

	return nil
}
