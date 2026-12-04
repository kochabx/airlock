package approval

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"
	"uuid"

	"airlock/internal/broker"
	_ "github.com/jackc/pgx/v5/stdlib" // registers "pgx"
	_ "modernc.org/sqlite"             // registers "sqlite"
)

// SQL stores plans in SQLite (single node) or PostgreSQL (replicated
// gateways). Every transition is a compare-and-swap on a version column, so
// concurrent replicas can never claim one plan twice.
type SQL struct {
	db      *sql.DB
	dialect string
	// sealer encrypts plan documents (nil: stored as JSON).
	sealer *Sealer
	// Clock decides expiry and stamps decisions (nil: time.Now).
	Clock Clock
}

// database/sql driver names OpenSQL accepts.
const (
	DriverSQLite   = "sqlite"
	DriverPostgres = "pgx"
)

// OpenSQL opens and migrates a plan store. driver is DriverSQLite or DriverPostgres.
func OpenSQL(ctx context.Context, driver, dsn string) (*SQL, error) {
	db, err := sql.Open(driver, dsn)
	if err != nil {
		return nil, err
	}
	s := &SQL{db: db, dialect: driver}
	if driver == DriverSQLite {
		db.SetMaxOpenConns(1)
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000"); err != nil {
			db.Close()
			return nil, err
		}
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS airlock_plans (
		id TEXT PRIMARY KEY,
		idempotency_key TEXT NOT NULL UNIQUE,
		state TEXT NOT NULL,
		owner TEXT NOT NULL,
		expires_unix BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		version BIGINT NOT NULL,
		document TEXT NOT NULL
	)`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `CREATE INDEX IF NOT EXISTS airlock_plans_state ON airlock_plans (state, created_unix)`); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS airlock_grants (
		id TEXT PRIMARY KEY,
		subject TEXT NOT NULL,
		expires_unix BIGINT NOT NULL,
		created_unix BIGINT NOT NULL,
		version BIGINT NOT NULL,
		document TEXT NOT NULL
	)`); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *SQL) Close() error { return s.db.Close() }

// DB and Dialect let other stores (console accounts) share the connection
// and its migrations run beside the plan tables.
func (s *SQL) DB() *sql.DB { return s.db }

func (s *SQL) Dialect() string { return s.dialect }

// marshal encodes a plan for storage (encrypted when a key is set).
func (s *SQL) marshal(plan Plan) (string, error) {
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return s.encode(plan.ID, raw)
}

var placeholder = regexp.MustCompile(`\$[0-9]+`)

func (s *SQL) q(query string) string {
	if s.dialect == DriverSQLite {
		return placeholder.ReplaceAllString(query, "?")
	}
	return query
}

func (s *SQL) Create(ctx context.Context, plan Plan) (Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	now := s.Clock.Now()
	if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM airlock_plans WHERE expires_unix < $1 AND state IN ('planned','approved','rejected','expired')`), now.Add(-retention).UnixNano()); err != nil {
		return Plan{}, err
	}
	plan.ID, plan.State, plan.Created = uuid.NewV7().String(), Planned, now
	doc, err := s.marshal(plan)
	if err != nil {
		return Plan{}, err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.q(
			`INSERT INTO airlock_plans (id, idempotency_key, state, owner, expires_unix, created_unix, version, document) VALUES ($1, $2, $3, $4, $5, $6, 1, $7)`,
		),
		plan.ID,
		plan.ID,
		string(plan.State),
		plan.Owner,
		plan.Expires.UnixNano(),
		now.UnixNano(),
		string(doc),
	)
	return plan, err
}

func (s *SQL) load(ctx context.Context, id string) (Plan, int64, error) {
	var doc string
	var version int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT document, version FROM airlock_plans WHERE id = $1`), id).
		Scan(&doc, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return Plan{}, 0, ErrUnavailable
	}
	if err != nil {
		return Plan{}, 0, err
	}
	raw, err := s.decode(id, doc)
	if err != nil {
		return Plan{}, 0, err
	}
	var plan Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return Plan{}, 0, err
	}
	return plan, version, nil
}

func (s *SQL) Get(ctx context.Context, id string) (Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	plan, _, err := s.load(ctx, id)
	if err != nil {
		return Plan{}, err
	}
	if !plan.State.Claimed() && !s.Clock.Now().Before(plan.Expires) {
		return Plan{}, ErrUnavailable
	}
	return plan, nil
}

// update reads, applies and writes back with a version check, retrying on
// concurrent modification. live requires the plan to be unexpired.
func (s *SQL) update(ctx context.Context, id string, live bool, apply func(*Plan) error) (Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	for range 8 {
		plan, version, err := s.load(ctx, id)
		if err != nil {
			return Plan{}, err
		}
		if live && !plan.State.Claimed() && !s.Clock.Now().Before(plan.Expires) {
			return Plan{}, ErrUnavailable
		}
		if err := apply(&plan); err != nil {
			return Plan{}, err
		}
		doc, err := s.marshal(plan)
		if err != nil {
			return Plan{}, err
		}
		result, err := s.db.ExecContext(
			ctx,
			s.q(
				`UPDATE airlock_plans SET document = $1, state = $2, version = version + 1 WHERE id = $3 AND version = $4`,
			),
			string(doc),
			string(plan.State),
			id,
			version,
		)
		if err != nil {
			return Plan{}, err
		}
		if n, _ := result.RowsAffected(); n == 1 {
			return plan, nil
		}
	}
	return Plan{}, fmt.Errorf("plan %s: too much contention", id)
}

func (s *SQL) Approve(ctx context.Context, id string, reviewer Reviewer) (Plan, error) {
	return s.update(ctx, id, true, func(p *Plan) error { return review(p, reviewer, s.Clock.Now()) })
}

func (s *SQL) Reject(ctx context.Context, id string, reviewer Reviewer) error {
	_, err := s.update(ctx, id, true, func(p *Plan) error {
		if p.State != Planned || !p.NeedsApproval || reviewer.Subject == "" {
			return ErrTransition
		}
		if reviewer.Subject == p.Owner {
			return ErrSelfReview
		}
		if p.serviceRequest() && !p.serviceReviewer(reviewer) {
			return ErrRole
		}
		p.State = Rejected
		return nil
	})
	return err
}

func (s *SQL) BreakGlass(ctx context.Context, id string, reviewer Reviewer, reason string) (Plan, error) {
	return s.update(ctx, id, true, func(p *Plan) error { return breakGlass(p, reviewer, reason, s.Clock.Now()) })
}

// Claim is a single conditional update: only the replica whose version
// check succeeds moves the plan to Executing.
func (s *SQL) Claim(ctx context.Context, id, owner, hash string) (Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	plan, version, err := s.load(ctx, id)
	if err != nil {
		return Plan{}, err
	}
	if !s.Clock.Now().Before(plan.Expires) {
		return Plan{}, ErrUnavailable
	}
	if err := claimable(plan, owner, hash); err != nil {
		return Plan{}, err
	}
	previous := plan.State
	plan.State = Executing
	doc, err := s.marshal(plan)
	if err != nil {
		return Plan{}, err
	}
	result, err := s.db.ExecContext(
		ctx,
		s.q(
			`UPDATE airlock_plans SET document = $1, state = 'executing', version = version + 1 WHERE id = $2 AND version = $3 AND state = $4`,
		),
		string(doc),
		id,
		version,
		string(previous),
	)
	if err != nil {
		return Plan{}, err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return Plan{}, ErrTransition
	}
	return plan, nil
}

func (s *SQL) Complete(ctx context.Context, id string, state State, executionID string, result any) error {
	_, err := s.update(ctx, id, false, func(p *Plan) error {
		if p.State != Executing || !finalState(state) {
			return ErrTransition
		}
		p.State, p.ExecutionID, p.Result = state, executionID, result
		return nil
	})
	return err
}

func (s *SQL) Abort(ctx context.Context, id string, result any) (Plan, error) {
	return s.update(ctx, id, true, func(p *Plan) error { return abort(p, result) })
}

func (s *SQL) SetLarkMessage(ctx context.Context, id, messageID string) error {
	_, err := s.update(ctx, id, false, func(p *Plan) error {
		p.LarkMessageID = messageID
		return nil
	})
	return err
}

func (s *SQL) Resolve(ctx context.Context, id string, state State, executionID string) error {
	_, err := s.update(ctx, id, false, func(p *Plan) error {
		if p.State != Unknown || (state != Succeeded && state != Failed) {
			return ErrTransition
		}
		p.State = state
		if executionID != "" {
			p.ExecutionID = executionID
		}
		return nil
	})
	return err
}

// Expire moves due plans to Expired one by one with a version check, so
// when replicas sweep at the same time each plan is moved (and reported)
// by only one of them.
func (s *SQL) Expire(ctx context.Context, now time.Time) ([]Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, sweepTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(
		ctx,
		s.q(
			`SELECT id FROM airlock_plans WHERE state IN ('planned','approved') AND expires_unix <= $1 ORDER BY created_unix LIMIT 500`,
		),
		now.UnixNano(),
	)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var out []Plan
	for _, id := range ids {
		plan, version, err := s.load(ctx, id)
		if err != nil || !expirable(plan, now) {
			continue
		}
		previous := plan.State
		plan.State = Expired
		doc, err := s.marshal(plan)
		if err != nil {
			return out, err
		}
		result, err := s.db.ExecContext(
			ctx,
			s.q(
				`UPDATE airlock_plans SET document = $1, state = 'expired', version = version + 1 WHERE id = $2 AND version = $3 AND state = $4`,
			),
			string(doc),
			id,
			version,
			string(previous),
		)
		if err != nil {
			return out, err
		}
		if n, _ := result.RowsAffected(); n == 1 {
			out = append(out, plan)
		}
	}
	return out, nil
}

func (s *SQL) List(ctx context.Context, filter Filter) ([]Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(
		ctx,
		s.q(
			`SELECT id, document FROM airlock_plans WHERE ($1 = '' OR state = $2) AND ($3 = '' OR owner = $4) ORDER BY created_unix DESC`,
		),
		string(filter.State),
		string(filter.State),
		filter.Owner,
		filter.Owner,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Plan
	for rows.Next() && len(out) < filter.limit() {
		var id, doc string
		if err := rows.Scan(&id, &doc); err != nil {
			return nil, err
		}
		raw, err := s.decode(id, doc)
		if err != nil {
			return nil, err
		}
		var plan Plan
		if err := json.Unmarshal(raw, &plan); err != nil {
			return nil, err
		}
		if expiredAt(plan, s.Clock.Now()) {
			plan.State = Expired
		}
		if filter.match(plan) {
			out = append(out, plan)
		}
	}
	slices.Reverse(out) // newest were read first; callers get oldest first
	return out, rows.Err()
}

// CreateGrant stores a new access window and prunes windows that ended
// more than a day ago.
func (s *SQL) CreateGrant(ctx context.Context, g Grant) (Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	if _, err := s.db.ExecContext(ctx, s.q(`DELETE FROM airlock_grants WHERE expires_unix < $1`), s.Clock.Now().Add(-retention).UnixNano()); err != nil {
		return Grant{}, err
	}
	doc, err := json.Marshal(g)
	if err != nil {
		return Grant{}, err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.q(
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

func (s *SQL) loadGrant(ctx context.Context, id string) (Grant, int64, error) {
	var doc string
	var version int64
	err := s.db.QueryRowContext(ctx, s.q(`SELECT document, version FROM airlock_grants WHERE id = $1`), id).
		Scan(&doc, &version)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, 0, ErrGrantUnavailable
	}
	if err != nil {
		return Grant{}, 0, err
	}
	var g Grant
	err = json.Unmarshal([]byte(doc), &g)
	return g, version, err
}

func (s *SQL) GetGrant(ctx context.Context, id string) (Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	g, _, err := s.loadGrant(ctx, id)
	return g, err
}

// UpdateGrant is a version compare-and-swap, so two replicas approving or
// revoking at once cannot both apply.
func (s *SQL) UpdateGrant(ctx context.Context, id string, apply func(*Grant) error) (Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	for range 8 {
		g, version, err := s.loadGrant(ctx, id)
		if errors.Is(err, ErrGrantUnavailable) {
			return Grant{}, fmt.Errorf("%w: %w", broker.ErrPlanNotFound, err)
		}
		if err != nil {
			return Grant{}, err
		}
		if err := apply(&g); err != nil {
			return Grant{}, err
		}
		doc, err := json.Marshal(g)
		if err != nil {
			return Grant{}, err
		}
		result, err := s.db.ExecContext(
			ctx,
			s.q(
				`UPDATE airlock_grants SET document = $1, expires_unix = $2, version = version + 1 WHERE id = $3 AND version = $4`,
			),
			string(doc),
			g.Expires.UnixNano(),
			id,
			version,
		)
		if err != nil {
			return Grant{}, err
		}
		if n, _ := result.RowsAffected(); n == 1 {
			return g, nil
		}
	}
	return Grant{}, fmt.Errorf("grant %s: too much contention", id)
}

func (s *SQL) Grants(ctx context.Context, subject string) ([]Grant, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(
		ctx,
		s.q(`SELECT document FROM airlock_grants WHERE ($1 = '' OR subject = $2) ORDER BY created_unix DESC LIMIT 200`),
		subject,
		subject,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Grant
	for rows.Next() {
		var doc string
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		var g Grant
		if err := json.Unmarshal([]byte(doc), &g); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}
