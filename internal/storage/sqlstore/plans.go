package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker/plans"
	"slices"
	"strconv"
	"strings"
	"time"
	"uuid"

	"github.com/kochabx/airlock/internal/broker"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// PlanStore stores plans in SQLite (single node) or PostgreSQL (replicated
// gateways). Every transition is a compare-and-swap on a version column, so
// concurrent replicas can never claim one plan twice.
type PlanStore struct {
	db *sqldb.DB
	// sealer encrypts plan documents (nil: stored as JSON).
	sealer *Sealer
	// Clock decides expiry and stamps decisions (nil: time.Now).
	Clock plans.Clock
}

// OpenPlans opens the plan and grant tables in db, migrating the schema
// first. The caller owns db.
func OpenPlans(ctx context.Context, db *sqldb.DB) (*PlanStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &PlanStore{db: db}, nil
}

// marshal encodes a plan for storage (encrypted when a key is set).
func (s *PlanStore) marshal(plan plans.Plan) (string, error) {
	plan.LarkMessageID = "" // stored in its own column
	raw, err := json.Marshal(plan)
	if err != nil {
		return "", err
	}
	return s.encode(plan.ID, raw)
}

func (s *PlanStore) Create(ctx context.Context, plan plans.Plan) (plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	now := s.Clock.Now()
	plan.ID, plan.State, plan.Created = uuid.NewV7().String(), plans.Planned, now
	doc, err := s.marshal(plan)
	if err != nil {
		return plans.Plan{}, err
	}
	_, err = s.db.ExecContext(
		ctx,
		s.db.Rebind(
			`INSERT INTO airlock_plans (id, state, owner, expires_unix, created_unix, version, document) VALUES ($1, $2, $3, $4, $5, 1, $6)`,
		),
		plan.ID,
		string(plan.State),
		plan.Owner,
		plan.Expires.UnixNano(),
		now.UnixNano(),
		string(doc),
	)
	return plan, err
}

func (s *PlanStore) load(ctx context.Context, id string) (plans.Plan, int64, error) {
	var doc, lark string
	var version int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT document, version, lark_message_id FROM airlock_plans WHERE id = $1`), id).
		Scan(&doc, &version, &lark)
	if errors.Is(err, sql.ErrNoRows) {
		return plans.Plan{}, 0, plans.ErrUnavailable
	}
	if err != nil {
		return plans.Plan{}, 0, err
	}
	plan, err := s.unmarshal(id, doc, lark)
	return plan, version, err
}

// unmarshal decodes a stored plan; the Lark card ID lives in its own column.
func (s *PlanStore) unmarshal(id, doc, lark string) (plans.Plan, error) {
	raw, err := s.decode(id, doc)
	if err != nil {
		return plans.Plan{}, err
	}
	var plan plans.Plan
	if err := json.Unmarshal(raw, &plan); err != nil {
		return plans.Plan{}, err
	}
	plan.LarkMessageID = lark
	return plan, nil
}

func (s *PlanStore) Get(ctx context.Context, id string) (plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	plan, _, err := s.load(ctx, id)
	if err != nil {
		return plans.Plan{}, err
	}
	if !plan.State.Claimed() && !s.Clock.Now().Before(plan.Expires) {
		return plans.Plan{}, plans.ErrUnavailable
	}
	return plan, nil
}

// Inspect returns any stored plan for read-only review, including rejected and
// expired plans that List still surfaces until Sweep removes them.
func (s *PlanStore) Inspect(ctx context.Context, id string) (plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	plan, _, err := s.load(ctx, id)
	if err != nil {
		return plans.Plan{}, err
	}
	if plan.ExpiredAt(s.Clock.Now()) {
		plan.State = plans.Expired
	}
	return plan, nil
}

// update reads, applies and writes back with a version check, retrying on
// concurrent modification. live requires the plan to be unexpired.
func (s *PlanStore) update(ctx context.Context, id string, live bool, apply func(*plans.Plan) error) (plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	for range 8 {
		plan, version, err := s.load(ctx, id)
		if err != nil {
			return plans.Plan{}, err
		}
		if live && !plan.State.Claimed() && !s.Clock.Now().Before(plan.Expires) {
			return plans.Plan{}, plans.ErrUnavailable
		}
		if err := apply(&plan); err != nil {
			return plans.Plan{}, err
		}
		doc, err := s.marshal(plan)
		if err != nil {
			return plans.Plan{}, err
		}
		result, err := s.db.ExecContext(
			ctx,
			s.db.Rebind(
				`UPDATE airlock_plans SET document = $1, state = $2, version = version + 1 WHERE id = $3 AND version = $4`,
			),
			string(doc),
			string(plan.State),
			id,
			version,
		)
		if err != nil {
			return plans.Plan{}, err
		}
		if n, err := result.RowsAffected(); err != nil {
			return plans.Plan{}, err
		} else if n == 1 {
			return plan, nil
		}
	}
	return plans.Plan{}, fmt.Errorf("plan %s: too much contention", id)
}

func (s *PlanStore) Approve(ctx context.Context, id string, reviewer plans.Reviewer) (plans.Plan, error) {
	return s.update(ctx, id, true, func(p *plans.Plan) error { return p.Review(reviewer, s.Clock.Now()) })
}

func (s *PlanStore) Reject(ctx context.Context, id string, reviewer plans.Reviewer) error {
	_, err := s.update(ctx, id, true, func(p *plans.Plan) error { return p.Reject(reviewer) })
	return err
}

func (s *PlanStore) BreakGlass(ctx context.Context, id string, reviewer plans.Reviewer, reason string) (plans.Plan, error) {
	return s.update(ctx, id, true, func(p *plans.Plan) error { return p.ForceApprove(reviewer, reason, s.Clock.Now()) })
}

// Claim is a single conditional update: only the replica whose version
// check succeeds moves the plan to Executing.
func (s *PlanStore) Claim(ctx context.Context, id, owner, hash string) (plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	plan, version, err := s.load(ctx, id)
	if err != nil {
		return plans.Plan{}, err
	}
	if !s.Clock.Now().Before(plan.Expires) {
		return plans.Plan{}, plans.ErrUnavailable
	}
	if err := plan.Claimable(owner, hash); err != nil {
		return plans.Plan{}, err
	}
	previous := plan.State
	plan.State = plans.Executing
	doc, err := s.marshal(plan)
	if err != nil {
		return plans.Plan{}, err
	}
	result, err := s.db.ExecContext(
		ctx,
		s.db.Rebind(
			`UPDATE airlock_plans SET document = $1, state = 'executing', version = version + 1 WHERE id = $2 AND version = $3 AND state = $4`,
		),
		string(doc),
		id,
		version,
		string(previous),
	)
	if err != nil {
		return plans.Plan{}, err
	}
	if n, err := result.RowsAffected(); err != nil {
		return plans.Plan{}, err
	} else if n != 1 {
		return plans.Plan{}, plans.ErrTransition
	}
	return plan, nil
}

func (s *PlanStore) Complete(ctx context.Context, id string, state plans.State, executionID string, result any) error {
	_, err := s.update(ctx, id, false, func(p *plans.Plan) error {
		if p.State != plans.Executing || !state.Final() {
			return plans.ErrTransition
		}
		p.State, p.ExecutionID, p.Result = state, executionID, result
		return nil
	})
	return err
}

func (s *PlanStore) Abort(ctx context.Context, id string, result any) (plans.Plan, error) {
	return s.update(ctx, id, true, func(p *plans.Plan) error { return p.Abort(result) })
}

// SetLarkMessage writes only the card column: it does not bump the plan
// version, so recording a card never makes a concurrent claim retry.
func (s *PlanStore) SetLarkMessage(ctx context.Context, id, messageID string) error {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	result, err := s.db.ExecContext(ctx, s.db.Rebind(`UPDATE airlock_plans SET lark_message_id = $1 WHERE id = $2`), messageID, id)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return plans.ErrUnavailable
	}
	return nil
}

func (s *PlanStore) Resolve(ctx context.Context, id string, state plans.State, executionID string) error {
	_, err := s.update(ctx, id, false, func(p *plans.Plan) error {
		if err := p.Resolvable(state, s.Clock.Now(), plans.ExecutingGrace); err != nil {
			return err
		}
		p.State = state
		if executionID != "" {
			p.ExecutionID = executionID
		}
		return nil
	})
	return err
}

// Expire moves due plans to Expired with one read and a conditional update
// per plan, so when replicas sweep at the same time each plan is moved (and
// reported) by only one of them.
func (s *PlanStore) Expire(ctx context.Context, now time.Time) ([]plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, planSweepTimeout)
	defer cancel()
	rows, err := s.db.QueryContext(
		ctx,
		s.db.Rebind(`SELECT id, document, version, lark_message_id FROM airlock_plans
			WHERE state IN ('planned','approved') AND expires_unix <= $1 ORDER BY created_unix LIMIT 500`),
		now.UnixNano(),
	)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	type due struct {
		plan    plans.Plan
		version int64
	}
	var candidates []due
	for rows.Next() {
		var id, doc, lark string
		var version int64
		if err := rows.Scan(&id, &doc, &version, &lark); err != nil {
			return nil, err
		}
		plan, err := s.unmarshal(id, doc, lark)
		if err != nil {
			return nil, err
		}
		candidates = append(candidates, due{plan, version})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	_ = rows.Close()
	// All conditional updates share one transaction: one commit (one
	// fsync on SQLite) per sweep instead of one per plan. Each update still
	// checks its version, so racing replicas move each plan once.
	update := s.db.Rebind(
		`UPDATE airlock_plans SET document = $1, state = 'expired', version = version + 1 WHERE id = $2 AND version = $3 AND state = $4`,
	)
	var out []plans.Plan
	err = s.db.WithTx(ctx, func(tx *sql.Tx) error {
		for _, c := range candidates {
			plan := c.plan
			if !plan.Expirable(now) {
				continue
			}
			previous := plan.State
			plan.State = plans.Expired
			doc, err := s.marshal(plan)
			if err != nil {
				return err
			}
			result, err := tx.ExecContext(ctx, update, string(doc), plan.ID, c.version, string(previous))
			if err != nil {
				return err
			}
			if n, err := result.RowsAffected(); err != nil {
				return err
			} else if n == 1 {
				out = append(out, plan)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// maxPostFilterScan bounds the rows a document-filtered List decrypts.
const maxPostFilterScan = 5000

// List filters by state and owner in PlanStore (counting wall-clock expiry) and
// limits there unless a document-only filter (tool, requester) applies.
func (s *PlanStore) List(ctx context.Context, filter plans.Filter) ([]plans.Plan, error) {
	ctx, cancel := context.WithTimeout(ctx, storeTimeout)
	defer cancel()
	now := s.Clock.Now()
	var where []string
	var args []any
	bind := func(value any) string {
		args = append(args, value)
		return "$" + strconv.Itoa(len(args))
	}
	switch filter.State {
	case "":
	case plans.Expired:
		where = append(where, "(state = 'expired' OR (state IN ('planned','approved') AND expires_unix <= "+bind(now.UnixNano())+"))")
	case plans.Planned, plans.Approved:
		where = append(where, "state = "+bind(string(filter.State))+" AND expires_unix > "+bind(now.UnixNano()))
	default:
		where = append(where, "state = "+bind(string(filter.State)))
	}
	if filter.Owner != "" {
		where = append(where, "owner = "+bind(filter.Owner))
	}
	if filter.Owners != nil {
		if len(filter.Owners) == 0 {
			return nil, nil
		}
		placeholders := make([]string, len(filter.Owners))
		for i, owner := range filter.Owners {
			placeholders[i] = bind(owner)
		}
		where = append(where, "owner IN ("+strings.Join(placeholders, ", ")+")")
	}
	if !filter.CreatedBefore.IsZero() {
		where = append(where, "created_unix < "+bind(filter.CreatedBefore.UnixNano()))
	}
	query := "SELECT id, document, lark_message_id FROM airlock_plans"
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY created_unix DESC"
	postFilter := filter.Tool != "" || filter.WithRequester || filter.Reviewer != nil
	if postFilter {
		// Tool and requester live in the sealed document: read (and
		// decrypt) a bounded window, newest first, instead of the table.
		query += " LIMIT " + strconv.Itoa(max(filter.Cap(), maxPostFilterScan))
	} else {
		query += " LIMIT " + strconv.Itoa(filter.Cap())
	}
	rows, err := s.db.QueryContext(ctx, s.db.Rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []plans.Plan
	for rows.Next() && len(out) < filter.Cap() {
		var id, doc, lark string
		if err := rows.Scan(&id, &doc, &lark); err != nil {
			return nil, err
		}
		plan, err := s.unmarshal(id, doc, lark)
		if err != nil {
			return nil, err
		}
		if plan.ExpiredAt(now) {
			plan.State = plans.Expired
		}
		if filter.Match(plan) {
			out = append(out, plan)
		}
	}
	slices.Reverse(out) // newest were read first; callers get oldest first
	return out, rows.Err()
}

const sweepBatch = 5000

// Sweep deletes plans and windows that ended more than plans.Retention
// before now (a background task; the request path never deletes). Plans
// still executing or of unknown outcome are kept until reconciled.
func (s *PlanStore) Sweep(ctx context.Context, now time.Time) (int, error) {
	cutoff := now.Add(-plans.Retention).UnixNano()
	removed := 0
	for _, stmt := range []string{
		`DELETE FROM airlock_plans WHERE id IN (SELECT id FROM airlock_plans WHERE expires_unix < $1 AND state IN ('planned','approved','rejected','expired','succeeded','failed') LIMIT 5000)`,
		`DELETE FROM airlock_grants WHERE id IN (SELECT id FROM airlock_grants WHERE expires_unix < $1 LIMIT 5000)`,
	} {
		rebound := s.db.Rebind(stmt)
		for {
			batchCtx, cancel := context.WithTimeout(ctx, planSweepTimeout)
			result, err := s.db.ExecContext(batchCtx, rebound, cutoff)
			cancel()
			if err != nil {
				return removed, err
			}
			n, err := result.RowsAffected()
			if err != nil {
				return removed, err
			}
			removed += int(n)
			if n < sweepBatch || ctx.Err() != nil {
				break
			}
		}
	}
	return removed, nil
}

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

const planSweepTimeout = 10 * time.Second
