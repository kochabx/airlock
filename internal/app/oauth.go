package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/oauth"
	"airlock/internal/storage/oauthstore"
)

// maxClientDocument caps a Client ID Metadata Document.
const maxClientDocument = 64 << 10

// newOAuthServer builds the built-in authorization server on the gateway's
// database and account store.
func newOAuthServer(
	ctx context.Context, cfg controlplane.Config, gw *Gateway, sink broker.AuditSink, logger *slog.Logger,
) (*oauth.Server, error) {
	a := cfg.AuthorizationServer
	if gw.store == nil || gw.store.DB == nil || gw.Accounts == nil {
		return nil, errors.New("authorizationServer needs the account database")
	}
	raw, err := a.SigningKey.Reveal()
	if err != nil {
		return nil, err
	}
	key, err := sessionKey(raw)
	if err != nil {
		return nil, fmt.Errorf("authorizationServer.signingKey: %w", err)
	}
	store, err := oauthstore.Open(ctx, gw.store.DB)
	if err != nil {
		return nil, err
	}
	s := &oauth.Server{
		Issuer: a.Issuer, ConsoleURL: a.ConsoleURL, Key: key,
		AccessTTL:    time.Duration(a.AccessTokenSeconds) * time.Second,
		RefreshTTL:   time.Duration(a.RefreshTokenDays) * 24 * time.Hour,
		RedirectURIs: a.RedirectURIs, MaxClients: a.MaxClients,
		ClientIdle:              time.Duration(a.ClientIdleDays) * 24 * time.Hour,
		ClientMetadataDocuments: a.ClientMetadataDocuments,
		Store:                   store, Users: gw.Accounts, Audit: sink, Logger: logger,
	}
	if a.ClientMetadataDocuments {
		s.Fetch = fetchClientDocument
	}
	return s, nil
}

// fetchClientDocument reads a Client ID Metadata Document over https,
// never from an internal address and without following redirects.
func fetchClientDocument(ctx context.Context, url string) ([]byte, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = connector.GuardedDialer(false)
	client := &http.Client{
		Transport:     transport,
		Timeout:       10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	defer client.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("client metadata document: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxClientDocument+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxClientDocument {
		return nil, errors.New("client metadata document too large")
	}
	return body, nil
}
