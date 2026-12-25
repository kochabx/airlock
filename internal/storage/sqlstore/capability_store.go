package sqlstore

import (
	"context"
	"database/sql"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
)

const discoverySweepTimeout = 30 * time.Second

// CapabilityStore persists unified tools, derived variants, resources, prompts,
// and discovery scan state in SQLite or PostgreSQL.
type CapabilityStore struct {
	db       *sqldb.DB
	sealer   *Sealer
	Clock    func() time.Time
	mu       sync.RWMutex
	onChange func()
}

var _ controlplane.CapabilityStore = (*CapabilityStore)(nil)

// OpenCapabilities returns a CapabilityStore backed by db. sealer may be nil (plaintext).
func OpenCapabilities(ctx context.Context, db *sqldb.DB, sealer *Sealer) (*CapabilityStore, error) {
	if err := Migrate(ctx, db); err != nil {
		return nil, err
	}
	return &CapabilityStore{db: db, sealer: sealer}, nil
}

func (s *CapabilityStore) SetOnChange(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onChange = fn
}

func (s *CapabilityStore) changed() {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (s *CapabilityStore) now() time.Time {
	if s.Clock != nil {
		return s.Clock().UTC()
	}
	return time.Now().UTC()
}

func catalogAAD(kind, id string) string {
	return "catalog:" + kind + ":" + id
}

func (s *CapabilityStore) sealJSON(kind, id string, v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	if s.sealer == nil {
		return string(raw), nil
	}
	return s.sealer.Seal(catalogAAD(kind, id), raw)
}

func (s *CapabilityStore) openJSON(kind, id, stored string, dst any) error {
	if stored == "" {
		return nil
	}
	var raw []byte
	if IsSealed(stored) {
		if s.sealer == nil {
			return fmt.Errorf("%w: sealed catalog record cannot be opened without secretKey", controlplane.ErrToolInvalid)
		}
		plain, err := s.sealer.Open(catalogAAD(kind, id), stored)
		if err != nil {
			return fmt.Errorf("%w: %w", controlplane.ErrToolInvalid, err)
		}
		raw = plain
	} else {
		raw = []byte(stored)
	}
	return json.Unmarshal(raw, dst)
}

func toolKey(upstream, downstream string) string {
	return upstream + "/" + downstream
}

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "duplicate key value violates unique constraint")
}

func (s *CapabilityStore) Revision(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	return ReadRevision(ctx, s.db, controlplane.DomainCapabilities)
}

func (s *CapabilityStore) GetMeta(ctx context.Context, key string) (string, bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	var val string
	err := s.db.QueryRowContext(ctx, s.db.Rebind(`SELECT value FROM airlock_meta WHERE key = $1`), key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return val, true, nil
}

func (s *CapabilityStore) SetMetaOnce(ctx context.Context, key, value string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	res, err := s.db.ExecContext(ctx, s.db.Rebind(`
		INSERT INTO airlock_meta (key, value, updated_unix)
		VALUES ($1, $2, $3)
		ON CONFLICT(key) DO NOTHING`), key, value, sqldb.UnixNano(s.now()))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n == 1, nil
}
