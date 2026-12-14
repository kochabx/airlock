package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/oauth"
	"github.com/kochabx/airlock/internal/storage/oauthstore"
)

// cimdClient fetches metadata documents: guarded dials (no internal or
// metadata addresses, checked after DNS), no proxy, no redirects.
var cimdClient = &http.Client{
	Transport:     netguard.NewTransport(netguard.TransportOptions{Guard: true}),
	Timeout:       10 * time.Second,
	CheckRedirect: netguard.NoRedirect,
}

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
	sealer, err := encryptionKey(cfg)
	if err != nil {
		return nil, err
	}
	if sealer == nil {
		return nil, errors.New("authorizationServer requires secretKey")
	}
	derived, err := sealer.Derive("airlock:oauth-jwt:v1")
	if err != nil {
		return nil, err
	}
	key := derived.MasterBytes()
	store, err := oauthstore.Open(ctx, gw.store.DB)
	if err != nil {
		return nil, err
	}
	s := &oauth.Server{
		Issuer: cfg.OAuthIssuer(), ConsoleURL: cfg.ConsoleOrigin(), Key: key,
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
	// Pruning runs off the request path, never inside Register.
	gw.goBackground(func(ctx context.Context) {
		ticker := time.NewTicker(oauth.PruneEvery)
		defer ticker.Stop()
		for {
			s.Prune(ctx)
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
	return s, nil
}

// fetchClientDocument reads a Client ID Metadata Document over https,
// never from an internal address and without following redirects.
func fetchClientDocument(ctx context.Context, url string) ([]byte, error) {
	client := cimdClient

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
