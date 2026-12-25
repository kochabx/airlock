package secrets

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
	"golang.org/x/sync/singleflight"
)

// OAuth token-exchange grant (RFC 8693) and its token types.
const (
	//nolint:gosec // G101: OAuth 2.0 URN constants, not credentials
	GrantTokenExchange    = "urn:ietf:params:oauth:grant-type:token-exchange"
	GrantClientCredential = "client_credentials"
	TokenTypeJWT          = "urn:ietf:params:oauth:token-type:jwt"          //nolint:gosec // G101: OAuth 2.0 URN constant
	tokenTypeAccess       = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // G101: OAuth 2.0 URN constant
)

// expirySkew renews a cached token this long before the issuer's expiry, so
// a token never runs out in the middle of a call.
const expirySkew = 30 * time.Second

// OAuth mints a narrowly scoped access token for one downstream, referenced
// as oauth:<name>. With SubjectTokenFile it performs an RFC 8693 token
// exchange: the gateway's own workload token (a projected service-account
// token, say) is traded for a token bound to Audience and Scope. Without it,
// it uses the client-credentials grant. The agent's own token never leaves
// the gateway.
//
// Tokens are issued to the gateway, not to the calling principal, and are
// cached until shortly before they expire; the audit trail ties each use to
// the principal. Use an exec helper when the downstream must see the caller.
type OAuth struct {
	TokenURL         string
	ClientID         string
	ClientSecret     string
	SubjectTokenFile string
	SubjectTokenType string
	Audience         string
	Resource         string
	Scope            []string
	Client           *http.Client

	mu        sync.Mutex
	token     string
	expires   time.Time
	flight    singleflight.Group
	refreshAt time.Time
}

// defaultClient is shared by endpoints without their own CA: TLS 1.2+,
// and redirects are not followed so client secrets stay on the token URL.
var defaultClient = &http.Client{
	Timeout:       requestTimeout,
	Transport:     netguard.NewTransport(netguard.TransportOptions{}),
	CheckRedirect: netguard.NoRedirect,
}

// NewOAuthClient returns an HTTP client for a token endpoint, trusting
// caFile when it is set.
func NewOAuthClient(caFile string) (*http.Client, error) {
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		raw, err := os.ReadFile(caFile) //nolint:gosec // G304: operator-configured CA bundle path
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, errors.New("invalid token endpoint CA file")
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Transport:     netguard.NewTransport(netguard.TransportOptions{TLS: tlsCfg}),
		Timeout:       requestTimeout,
		CheckRedirect: netguard.NoRedirect,
	}, nil
}

// read returns the cached token or fetches a new one. The network round
// trip runs outside the lock; concurrent callers wait for the one fetch.
func (o *OAuth) read(ctx context.Context, lease *Lease) error {
	type credential struct {
		token   string
		expires time.Time
	}
	cached := func() (credential, bool) {
		o.mu.Lock()
		defer o.mu.Unlock()
		return credential{o.token, o.expires}, o.token != "" && time.Now().Before(o.refreshAt)
	}
	if token, ok := cached(); ok {
		lease.Values["value"], lease.Expires = token.token, token.expires
		return nil
	}
	result := o.flight.DoChan("token", func() (any, error) {
		if token, ok := cached(); ok {
			return token, nil
		}
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), requestTimeout)
		defer cancel()
		token, expires, err := o.fetch(fctx)
		if err != nil {
			return nil, err
		}
		o.mu.Lock()
		o.token, o.expires = token, expires
		o.refreshAt = expires.Add(-min(expirySkew, time.Until(expires)/2))
		o.mu.Unlock()
		return credential{token, expires}, nil
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case fetched := <-result:
		if fetched.Err != nil {
			return fetched.Err
		}
		token := fetched.Val.(credential)
		lease.Values["value"], lease.Expires = token.token, token.expires
		return nil
	}
}

func (o *OAuth) fetch(ctx context.Context) (string, time.Time, error) {
	if err := netguard.ValidateSecureURL(o.TokenURL, true); err != nil {
		return "", time.Time{}, fmt.Errorf("token endpoint: %w", err)
	}
	form := url.Values{}
	if o.SubjectTokenFile != "" {
		// Read on every exchange: projected tokens rotate on disk.
		file, err := os.Open(o.SubjectTokenFile) //nolint:gosec // Configured subject token path.
		if err != nil {
			return "", time.Time{}, fmt.Errorf("subject token: %w", err)
		}
		defer file.Close()
		raw, err := io.ReadAll(io.LimitReader(file, maxResponseBytes+1))
		defer wipe(raw)
		if err != nil {
			return "", time.Time{}, fmt.Errorf("subject token: %w", err)
		}
		if len(raw) > maxResponseBytes {
			return "", time.Time{}, errors.New("subject token file too large")
		}
		form.Set("grant_type", GrantTokenExchange)
		form.Set("subject_token", strings.TrimSpace(string(raw)))
		form.Set("subject_token_type", cmpOrString(o.SubjectTokenType, TokenTypeJWT))
		form.Set("requested_token_type", tokenTypeAccess)
	} else {
		form.Set("grant_type", GrantClientCredential)
	}
	if o.Audience != "" {
		form.Set("audience", o.Audience)
	}
	if o.Resource != "" {
		form.Set("resource", o.Resource)
	}
	if len(o.Scope) > 0 {
		form.Set("scope", strings.Join(o.Scope, " "))
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", time.Time{}, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if o.ClientID != "" {
		req.SetBasicAuth(url.QueryEscape(o.ClientID), url.QueryEscape(o.ClientSecret))
	}
	client := o.Client
	if client == nil {
		client = defaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("token endpoint: %w", err)
	}
	defer func() {
		// Drain what is left so the connection can be reused.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxResponseBytes))
		_ = resp.Body.Close()
	}()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	defer wipe(raw)
	defer func() { form.Del("subject_token") }()
	if err != nil {
		return "", time.Time{}, err
	}
	if len(raw) > maxResponseBytes {
		return "", time.Time{}, errors.New("token endpoint response too large")
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	// Only the error code is reported: descriptions may echo the request.
	if err := json.Unmarshal(raw, &out); err != nil || resp.StatusCode != http.StatusOK {
		if out.Error != "" {
			return "", time.Time{}, fmt.Errorf("token endpoint returned HTTP %d (%s)", resp.StatusCode, out.Error)
		}
		return "", time.Time{}, fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	if out.AccessToken == "" {
		return "", time.Time{}, errors.New("token endpoint returned no access_token")
	}
	if out.TokenType != "" && !strings.EqualFold(out.TokenType, "bearer") && !strings.EqualFold(out.TokenType, "N_A") {
		return "", time.Time{}, fmt.Errorf("token endpoint returned unsupported token_type %q", out.TokenType)
	}
	lifetime := time.Duration(out.ExpiresIn) * time.Second
	if out.ExpiresIn <= 0 {
		lifetime = defaultLeaseTTL // no expiry given: keep it briefly
	}
	return out.AccessToken, time.Now().Add(lifetime), nil
}

func cmpOrString(v, def string) string {
	if v != "" {
		return v
	}
	return def
}
