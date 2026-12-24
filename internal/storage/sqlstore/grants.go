package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/plans"
)

// CreateGrant stores a new access window (Sweep removes ended ones).
func (s *PlanStore) CreateGrant(ctx context.Context, g plans.Grant) (plans.Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	doc, err := s.marshalGrant(g)
	if err != nil {
		return plans.Grant{}, err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.db.Rebind(
			`INSERT INTO airlock_grants (id, subject, expires_unix, created_unix, version, document) VALUES ($1, $2, $3, $4, 1, $5)`,
		),
		g.ID,
		g.Subject,
		g.Expires.UnixNano(),
		g.Created.UnixNano(),
		string(doc),
	)
	return g, err
}

func (s *PlanStore) loadGrant(ctx context.Context, id string) (plans.Grant, int64, error) {
	var doc string
	var version int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT document, version FROM airlock_grants WHERE id = $1`), id).
		Scan(&doc, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return plans.Grant{}, 0, plans.ErrGrantUnavailable
	}
	if err != nil {
		return plans.Grant{}, 0, err
	}
	g, err := s.unmarshalGrant(id, doc)
	return g, version, err
}

// marshalGrant encodes a window (sealed when a key is set).
func (s *PlanStore) marshalGrant(g plans.Grant) (string, error) {
	raw, err := json.Marshal(g)
	if err != nil {
		return "", err
	}
	return s.encode("grant:"+g.ID, raw)
}

func (s *PlanStore) unmarshalGrant(id, doc string) (plans.Grant, error) {
	raw, err := s.decode("grant:"+id, doc)
	if err != nil {
		return plans.Grant{}, err
	}
	var stored struct {
		plans.Grant
		LegacyEnvironment string `json:"environment"`
	}
	if err := json.Unmarshal(raw, &stored); err != nil {
		return plans.Grant{}, err
	}
	g := stored.Grant
	// An existing approval was bounded by a dimension that no longer exists.
	if stored.LegacyEnvironment != "" && g.Live(s.Clock.Now()) {
		g.State = plans.GrantExpired
	}
	return g, nil
}

func (s *PlanStore) GetGrant(ctx context.Context, id string) (plans.Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	g, _, err := s.loadGrant(ctx, id)
	return g, err
}

// UpdateGrant is a version compare-and-swap, so two replicas approving or
// revoking at once cannot both apply.
func (s *PlanStore) UpdateGrant(ctx context.Context, id string, apply func(*plans.Grant) error) (plans.Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	for range 8 {
		g, version, err := s.loadGrant(ctx, id)
		if errors.Is(err, plans.ErrGrantUnavailable) {
			return plans.Grant{}, fmt.Errorf("%w: %w", broker.ErrPlanNotFound, err)
		}
		if err != nil {
			return plans.Grant{}, err
		}
		if err := apply(&g); err != nil {
			return plans.Grant{}, err
		}
		doc, err := s.marshalGrant(g)
		if err != nil {
			return plans.Grant{}, err
		}
		result, err := s.db.ExecContext(
			ctx,
			s.db.Rebind(
				`UPDATE airlock_grants SET document = $1, expires_unix = $2, version = version + 1 WHERE id = $3 AND version = $4`,
			),
			string(doc),
			g.Expires.UnixNano(),
			id,
			version,
		)
		if err != nil {
			return plans.Grant{}, err
		}
		if n, err := result.RowsAffected(); err != nil {
			return plans.Grant{}, err
		} else if n == 1 {
			return g, nil
		}
	}
	return plans.Grant{}, fmt.Errorf("grant %s: too much contention", id)
}

func (s *PlanStore) Grants(ctx context.Context, subject string) ([]plans.Grant, error) {
	return s.listGrants(ctx, subject, time.Time{})
}

func (s *PlanStore) ActiveGrants(ctx context.Context, subject string, now time.Time) ([]plans.Grant, error) {
	return s.listGrants(ctx, subject, now)
}

func (s *PlanStore) listGrants(ctx context.Context, subject string, activeAt time.Time) ([]plans.Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	var (
		rows *sql.Rows
		err  error
	)
	switch {
	case !activeAt.IsZero():
		rows, err = s.db.QueryContext(ctx, s.db.Rebind(`SELECT id, document FROM airlock_grants
			WHERE subject = $1 AND expires_unix > $2 ORDER BY created_unix DESC`), subject, activeAt.UnixNano())
	case subject != "":
		rows, err = s.db.QueryContext(
			ctx,
			s.db.Rebind(`SELECT id, document FROM airlock_grants WHERE subject = $1 ORDER BY created_unix DESC LIMIT 200`),
			subject,
		)
	default:
		rows, err = s.db.QueryContext(
			ctx,
			`SELECT id, document FROM airlock_grants ORDER BY created_unix DESC LIMIT 200`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []plans.Grant
	for rows.Next() {
		var id, doc string
		if err := rows.Scan(&id, &doc); err != nil {
			return nil, err
		}
		g, err := s.unmarshalGrant(id, doc)
		if err != nil {
			return nil, err
		}
		if activeAt.IsZero() || g.Effective(activeAt) == plans.GrantActive {
			out = append(out, g)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	plans.SortGrants(out, s.Clock.Now())
	return out, nil
}
