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
	if err != nil && !errors.Is(err, iam.ErrOAuthNotFound) {
		return iam.OAuthClient{}, err
	}
	// Concurrent requests for one client_id share a single fetch, which
	// does not die with the request that started it.
	v, fetchErr, _ := s.documents.Do(id, func() (any, error) {
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cimdFetchTimeout)
		defer cancel()
		current, err := s.Store.Client(fctx, id)
		if err == nil && now.Sub(current.Fetched) < cimdFresh {
			return current, nil
		}
		if err != nil && !errors.Is(err, iam.ErrOAuthNotFound) {
			return nil, err
		}
		fresh, err := s.fetchDocument(fctx, id, now)
		if err != nil {
			return nil, err
		}
		if !current.Created.IsZero() {
			fresh.Created = current.Created
		}
		if err := s.Store.SaveClientLimited(fctx, fresh, s.maxClients()); err != nil {
			if errors.Is(err, iam.ErrOAuthClientLimit) {
				_ = s.audit(fctx, "", "register", "", broker.DecisionDeny, "denied", "client_limit")
			}
			return nil, err
		}
		return fresh, nil
	})
	if fetchErr == nil {
		return v.(iam.OAuthClient), nil
	}
	s.logger().Warn("client metadata document unavailable", "client", agentName(id), "error", fetchErr)
	if err == nil && now.Sub(cached.Fetched) < cimdStale {
		return cached, nil
	}
	return iam.OAuthClient{}, iam.ErrOAuthNotFound
}

func (s *Server) fetchDocument(ctx context.Context, id string, now time.Time) (iam.OAuthClient, error) {
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" ||
		u.RawQuery != "" || u.ForceQuery || hasParentSegment(u.Path) || u.Path == "" || u.Path == "/" {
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

func hasParentSegment(path string) bool {
	for segment := range strings.SplitSeq(path, "/") {
		if segment == ".." {
			return true
		}
	}
	return false
}
