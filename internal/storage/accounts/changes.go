package accounts

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

var _ iam.ChangeStore = (*Store)(nil)

// CreateChange inserts a new pending IAM change intent and prunes expired intents.
func (s *Store) CreateChange(ctx context.Context, intent iam.ChangeIntent) error {
	now := intent.CreatedAt.UTC()
	if now.IsZero() {
		now = time.Now().UTC()
	}
	_, _ = s.db.ExecContext(ctx, s.db.Rebind(`DELETE FROM airlock_iam_changes WHERE expires_unix < $1`), sqldb.UnixNano(now.Add(-time.Hour)))
	_, err := s.db.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_iam_changes (id, action, target, actor, payload_hash, summary, expires_unix, consumed_unix, created_unix)
		VALUES ($1, $2, $3, $4, $5, $6, $7, 0, $8)
	`), intent.ID, intent.Action, intent.Target, intent.Actor, intent.PayloadHash, intent.Summary, sqldb.UnixNano(intent.ExpiresAt.UTC()), sqldb.UnixNano(now))
	return err
}

// GetChange loads a pending or consumed IAM change intent by ID.
func (s *Store) GetChange(ctx context.Context, id string) (iam.ChangeIntent, error) {
	var out iam.ChangeIntent
	var expiresUnix, consumedUnix, createdUnix int64
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`
		SELECT id, action, target, actor, payload_hash, summary, expires_unix, consumed_unix, created_unix
		FROM airlock_iam_changes WHERE id = $1
	`), id).Scan(&out.ID, &out.Action, &out.Target, &out.Actor, &out.PayloadHash, &out.Summary, &expiresUnix, &consumedUnix, &createdUnix)
	if errors.Is(err, sql.ErrNoRows) {
		return iam.ChangeIntent{}, iam.ErrSignatureInvalid
	}
	if err != nil {
		return iam.ChangeIntent{}, err
	}
	out.ExpiresAt = sqldb.FromUnixNano(expiresUnix)
	out.CreatedAt = sqldb.FromUnixNano(createdUnix)
	if consumedUnix > 0 {
		out.ConsumedAt = sqldb.FromUnixNano(consumedUnix)
	}
	return out, nil
}

// ConsumeChange atomically marks an unexpired, unconsumed IAM change intent as consumed.
func (s *Store) ConsumeChange(ctx context.Context, id string, now time.Time) (bool, error) {
	nowUnix := sqldb.UnixNano(now.UTC())
	res, err := s.db.ExecContext(ctx, s.db.Rebind(`
		UPDATE airlock_iam_changes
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
