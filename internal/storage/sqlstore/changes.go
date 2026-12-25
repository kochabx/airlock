package sqlstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

// ChangeStore persists short-lived out-of-band change intents in airlock_change_intents.
type ChangeStore struct {
	db  *sqldb.DB
	Now func() time.Time
}

var _ brokercp.ChangeStore = (*ChangeStore)(nil)

// OpenChanges returns a ChangeStore backed by db.
func OpenChanges(ctx context.Context, db *sqldb.DB) *ChangeStore {
	_ = Migrate(ctx, db)
	return &ChangeStore{db: db}
}

func (s *ChangeStore) now() time.Time {
	if s.Now != nil {
		return s.Now().UTC()
	}
	return time.Now().UTC()
}

// CreateChange inserts a new pending change intent and prunes expired intents.
func (s *ChangeStore) CreateChange(ctx context.Context, intent brokercp.ChangeIntent) error {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	now := intent.CreatedAt.UTC()
	if now.IsZero() {
		now = s.now()
	}
	domain := intent.Domain
	if domain == "" {
		domain = "iam"
	}
	_, _ = s.db.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_change_intents WHERE id IN (SELECT id FROM airlock_change_intents WHERE expires_unix < $1 ORDER BY expires_unix LIMIT 128)`), sqldb.UnixNano(now.Add(-time.Hour)))
	_, err := s.db.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_change_intents (id, domain, action, target, actor, payload_hash, summary, expires_unix, consumed_unix, created_unix)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0, $9)
	`), intent.ID, domain, intent.Action, intent.Target, intent.Actor, intent.PayloadHash, intent.Summary, sqldb.UnixNano(intent.ExpiresAt.UTC()), sqldb.UnixNano(now))
	return err
}

// GetChange loads a pending or consumed change intent by ID.
func (s *ChangeStore) GetChange(ctx context.Context, id string) (brokercp.ChangeIntent, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	var out brokercp.ChangeIntent
	var expiresUnix, consumedUnix, createdUnix int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT id, domain, action, target, actor, payload_hash, summary, expires_unix, consumed_unix, created_unix
		FROM airlock_change_intents WHERE id = $1
	`), id).Scan(&out.ID, &out.Domain, &out.Action, &out.Target, &out.Actor, &out.PayloadHash, &out.Summary, &expiresUnix, &consumedUnix, &createdUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return brokercp.ChangeIntent{}, brokercp.ErrSignatureInvalid
	}
	if err != nil {
		return brokercp.ChangeIntent{}, err
	}
	out.ExpiresAt = sqldb.FromUnixNano(expiresUnix)
	out.CreatedAt = sqldb.FromUnixNano(createdUnix)
	if consumedUnix > 0 {
		out.ConsumedAt = sqldb.FromUnixNano(consumedUnix)
	}
	return out, nil
}

// ConsumeChange atomically marks an unexpired, unconsumed change intent as consumed.
func (s *ChangeStore) ConsumeChange(ctx context.Context, id string, now time.Time) (bool, error) {
	ctx, cancel := ctxTimeout(ctx)
	defer cancel()
	nowUnix := sqldb.UnixNano(now.UTC())
	res, err := s.db.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_change_intents
		SET consumed_unix = $1
		WHERE id = $2 AND consumed_unix = 0 AND expires_unix >= $3
	`), nowUnix, id, nowUnix)
	if err != nil {
		return false, err
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return rows == 1, nil
}
