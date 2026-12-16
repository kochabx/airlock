package oauth

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
)

// cimdFetchTimeout bounds one metadata document fetch.
const cimdFetchTimeout = 10 * time.Second

// cimdDocument is a Client ID Metadata Document.
type cimdDocument struct {
	ClientID     string   `json:"client_id"`
	ClientName   string   `json:"client_name"`
	RedirectURIs []string `json:"redirect_uris"`
}

// client resolves a client ID: a registered client, or an https URL whose
// metadata document is fetched (and cached) when CIMD is enabled.
func (s *Server) client(ctx context.Context, id string) (iam.OAuthClient, error) {
	if !strings.HasPrefix(id, "https://") {
		return s.Store.Client(ctx, id)
	}
	if !s.ClientMetadataDocuments || s.Fetch == nil {
		return iam.OAuthClient{}, iam.ErrOAuthNotFound
	}
	now := s.now()
	cached, err := s.Store.Client(ctx, id)
	if err == nil && now.Sub(cached.Fetched) < cimdFresh {
		return cached, nil
	}
	if errors.Is(err, iam.ErrOAuthNotFound) {
		// A new document client takes a slot like a registration does, so
		// unauthenticated authorize requests cannot fill the table.
		count, cerr := s.Store.CountClients(ctx)
		if cerr != nil {
			return iam.OAuthClient{}, cerr
		}
		if count >= s.maxClients() {
			_ = s.audit(ctx, "", "register", "", broker.DecisionDeny, "denied", "client_limit")
			return iam.OAuthClient{}, iam.ErrOAuthNotFound
		}
	}
	// Concurrent requests for one client_id share a single fetch, which
	// does not die with the request that started it.
	v, fetchErr, _ := s.documents.Do(id, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cimdFetchTimeout)
		defer cancel()
		return s.fetchDocument(fctx, id, now)
	})
	if fetchErr == nil {
		fresh := v.(iam.OAuthClient)
		if !cached.Created.IsZero() {
			fresh.Created = cached.Created
		}
		if err := s.Store.SaveClient(ctx, fresh); err != nil {
			return iam.OAuthClient{}, err
		}
		return fresh, nil
	}
	s.logger().Warn("client metadata document unavailable", "client", agentName(id), "error", fetchErr)
	if err == nil && now.Sub(cached.Fetched) < cimdStale {
		return cached, nil
	}
	return iam.OAuthClient{}, iam.ErrOAuthNotFound
}

func (s *Server) fetchDocument(ctx context.Context, id string, now time.Time) (iam.OAuthClient, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" || u.Path == "" || u.Path == "/" {
		return iam.OAuthClient{}, errors.New("client_id is not a metadata document URL")
	}
	raw, err := s.Fetch(ctx, id)
	if err != nil {
		return iam.OAuthClient{}, err
	}
	var doc cimdDocument
	if err := json.Unmarshal(raw, &doc); err != nil {
		return iam.OAuthClient{}, fmt.Errorf("metadata document: %w", err)
	}
	if doc.ClientID != id {
		return iam.OAuthClient{}, errors.New("metadata document client_id does not match its URL")
	}
	if len(doc.RedirectURIs) == 0 || len(doc.RedirectURIs) > maxRedirectURIs {
		return iam.OAuthClient{}, errors.New("metadata document needs 1 to 8 redirect_uris")
	}
	for _, r := range doc.RedirectURIs {
		if !s.redirectAllowed(r, u.Hostname()) {
			return iam.OAuthClient{}, fmt.Errorf("metadata document redirect URI %q not allowed", r)
		}
	}
	return iam.OAuthClient{
		ID: id, Kind: iam.OAuthClientCIMD, Name: clientName(doc.ClientName), RedirectURIs: doc.RedirectURIs,
		Created: now, LastUsed: now, Fetched: now,
	}, nil
}
