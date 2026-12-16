package app

// Storage: everything the gateway keeps, chosen by the storage block:
// sqlite (a SQLite file and process memory, one replica), postgres (PostgreSQL
// and Redis, any number of replicas) or memory (development: nothing
// survives a restart, no user accounts). The rest of the gateway sees only
// the store interfaces of Stores.

import (
	"context"
	"errors"
	"fmt"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/policy"
	"github.com/kochabx/airlock/internal/storage/auditstore"
	"github.com/kochabx/airlock/internal/storage/planstore"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"github.com/kochabx/airlock/internal/storage/reviews"
	"github.com/kochabx/airlock/internal/storage/seal"
	"github.com/kochabx/airlock/internal/storage/session"
	"io"
	"slices"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/egress"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/exportstore"
	"github.com/kochabx/airlock/internal/storage/governance"
	"github.com/kochabx/airlock/internal/storage/roles"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/upstreams"
)

// StoreOptions are the parts of the gateway configuration the stores need.
type StoreOptions struct {
	// Sealer derives domain-separated encryption keys (nil: plaintext).
	Sealer *seal.Sealer
	// Timeout bounds connecting to Redis (default 15 * time.Second).
	Timeout time.Duration
	// DB replaces the configured database (tests that run replicas without
	// PostgreSQL); the caller closes it.
	DB *sqldb.DB
}

// Stores is the opened storage. Durable records live in DB; the counters
// replicas must agree on live in Redis (shared) or in this process.
type Stores struct {
	Mode string
	DB   *sqldb.DB
	// Plans holds plans and JIT windows (also an plans.GrantStore).
	Plans plans.Store
	// Accounts are users and API tokens (nil in memory mode).
	Accounts     iam.AccountStore
	Reviews      brokercp.ReviewStore
	Audit        broker.AuditStore
	Upstreams    brokercp.UpstreamStore
	Exports      brokercp.ExportsStore
	Governance   brokercp.GovernanceStore
	Roles        iam.RoleStore
	NotifySealer broker.Sealer

	Limiter broker.Limiter
	Counter broker.Counter
	Drift   broker.DriftStore
	// Pending relays the console's badge signals between replicas (nil:
	// one replica, signals stay in process).
	Pending    brokercp.PendingRelay
	SyncStatus brokercp.SyncStatusStore
	Replay     broker.ReplayGuard
	LoopTraces broker.LoopTraces
	Sessions   broker.SessionStore
	History    broker.HistoryStore

	redis   *redisstore.Conn
	closers []io.Closer
}

// Open opens the stores cfg selects.
func OpenStores(ctx context.Context, cfg controlplane.Storage, opts StoreOptions) (*Stores, error) {
	b := &Stores{Mode: cfg.ModeName()}
	if err := b.open(ctx, cfg, opts); err != nil {
		_ = b.Close()
		return nil, err
	}
	return b, nil
}

func (b *Stores) open(ctx context.Context, cfg controlplane.Storage, opts StoreOptions) (err error) {
	if b.DB = opts.DB; b.DB == nil {
		if b.DB, err = openDB(ctx, cfg, true); err != nil {
			return err
		}
		b.closers = append(b.closers, b.DB)
	}
	rev, err := reviews.Open(ctx, b.DB)
	if err != nil {
		return fmt.Errorf("tool review store: %w", err)
	}
	b.Reviews = rev
	aud, err := auditstore.Open(ctx, b.DB)
	if err != nil {
		return fmt.Errorf("audit store: %w", err)
	}
	b.Audit = aud
	rol, err := roles.Open(ctx, b.DB)
	if err != nil {
		return fmt.Errorf("role store: %w", err)
	}
	b.Roles = rol
	if !cfg.Durable() {
		b.Plans = planstore.NewMemory()
	} else {
		var (
			plansSealer    *seal.Sealer
			totpSealer     broker.Sealer
			upstreamSealer *seal.Sealer
			exportsSealer  *seal.Sealer
		)
		if opts.Sealer != nil {
			if plansSealer, err = opts.Sealer.Derive("airlock:plans:v1"); err != nil {
				return err
			}
			if totpSealer, err = opts.Sealer.Derive("airlock:totp:v1"); err != nil {
				return err
			}
			if upstreamSealer, err = opts.Sealer.Derive("airlock:upstream-secrets:v1"); err != nil {
				return err
			}
			if exportsSealer, err = opts.Sealer.Derive("airlock:exports:v1"); err != nil {
				return err
			}
			ns, err := opts.Sealer.Derive("airlock:governance-notify:v1")
			if err != nil {
				return err
			}
			if ns != nil {
				b.NotifySealer = ns
			}
		}
		sqlPlans, err := planstore.OpenSQL(ctx, b.DB)
		if err != nil {
			return err
		}
		if err := sqlPlans.Encrypt(plansSealer, opts.Sealer != nil); err != nil {
			return err
		}
		b.Plans = sqlPlans
		acc, err := accounts.Open(ctx, b.DB, totpSealer)
		if err != nil {
			return err
		}
		if acc != nil {
			b.Accounts = acc
		}
		ups, err := upstreams.Open(ctx, b.DB, upstreamSealer)
		if err != nil {
			return err
		}
		if ups != nil {
			b.Upstreams = ups
		}
		gov, err := governance.Open(ctx, b.DB)
		if err != nil {
			return err
		}
		if gov != nil {
			b.Governance = gov
		}
		exp, err := exportstore.Open(ctx, b.DB, exportsSealer)
		if err != nil {
			return err
		}
		if exp != nil {
			b.Exports = exp
		}
	}
	if cfg.IsPostgres() {
		if b.redis, err = ConnectRedis(ctx, cfg.Redis, opts.Timeout); err != nil {
			return err
		}
		b.closers = append(b.closers, b.redis)
		b.Limiter = b.redis.Limiter()
		b.Counter = b.redis.Counter()
		b.Drift = b.redis.Drift()
		b.Pending = b.redis.Pending()
		b.SyncStatus = b.redis.SyncStatus()
		b.Replay = b.redis.Replay()
		b.LoopTraces = b.redis.LoopTraces()
		b.Sessions = session.Redis{Client: b.redis.Client(), Prefix: redisstore.Prefix}
		b.History = b.redis.History()
		return nil
	}
	b.SyncStatus = &MemorySyncStatusStore{}
	b.Limiter = &connector.LocalLimiter{}
	b.Counter = &connector.MemoryCounter{}
	b.Drift = &connector.MemoryDrift{}
	b.Replay = &approval.MemoryReplay{}
	b.LoopTraces = &connector.MemoryLoopTraces{}
	b.Sessions = &session.Memory{}
	b.History = &policy.MemoryHistory{}
	return nil
}

// OpenDB opens only the durable database (the CLI's recovery and review
// commands). Memory mode gets a private in-memory SQLite database.
func OpenDB(ctx context.Context, cfg controlplane.Storage) (*sqldb.DB, error) {
	return openDB(ctx, cfg, false)
}

func openDB(ctx context.Context, cfg controlplane.Storage, waitForPostgres bool) (*sqldb.DB, error) {
	switch {
	case cfg.IsMemory():
		return sqldb.OpenSQLite(ctx, ":memory:")
	case cfg.IsPostgres():
		if cfg.Postgres == nil {
			return nil, errors.New("storage.postgres is required")
		}
		dsn, err := cfg.Postgres.DSN.Reveal()
		if err != nil {
			return nil, err
		}
		if !cfg.Postgres.Password.IsZero() {
			password, err := cfg.Postgres.Password.Reveal()
			if err != nil {
				return nil, err
			}
			if dsn, err = sqldb.WithPassword(dsn, password); err != nil {
				return nil, fmt.Errorf("storage.postgres.dsn: %w", err)
			}
		}
		pool := sqldb.Pool{
			MaxOpen:     cfg.Postgres.MaxOpenConns,
			MaxIdle:     cfg.Postgres.MaxIdleConns,
			MaxLifetime: time.Duration(cfg.Postgres.ConnMaxLifetimeSec) * time.Second,
			MaxIdleTime: time.Duration(cfg.Postgres.ConnMaxIdleSec) * time.Second,
		}
		var db *sqldb.DB
		connect := func(ctx context.Context) error {
			var err error
			db, err = sqldb.OpenPostgres(ctx, dsn, pool)
			return err
		}
		if waitForPostgres {
			err = retryStartup(ctx, transientStartupNetwork, connect)
		} else {
			err = connect(ctx)
		}
		if err != nil {
			return nil, fmt.Errorf("postgres: %w", err)
		}
		return db, nil
	case cfg.IsSQLite():
		if cfg.Path == "" {
			return nil, errors.New("storage.path is empty")
		}
		db, err := sqldb.OpenSQLite(ctx, cfg.Path)
		if err != nil {
			return nil, fmt.Errorf("sqlite %s: %w", cfg.Path, err)
		}
		return db, nil
	default:
		return nil, fmt.Errorf("invalid storage mode %q", cfg.ModeName())
	}
}

// ConnectRedis connects to r and pings it within timeout.
func ConnectRedis(ctx context.Context, r *controlplane.Redis, timeout time.Duration) (*redisstore.Conn, error) {
	if r == nil {
		return nil, errors.New("storage.postgres needs storage.redis")
	}
	cfg := redisstore.Config{Address: r.Address, DB: r.DB}
	if !r.Password.IsZero() {
		var err error
		if cfg.Password, err = r.Password.Reveal(); err != nil {
			return nil, err
		}
	}
	if r.TLS != nil {
		config, err := broker.ClientTLS(r.TLS.CAFile, r.TLS.CertFile, r.TLS.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("redis tls: %w", err)
		}
		cfg.TLS = config
	}
	return redisstore.Connect(ctx, cfg, timeout)
}

// Shared reports whether counters are shared across replicas.
func (b *Stores) Shared() bool { return b.redis != nil }

// Salts keeps per-session pseudonym salts for ttl.
func (b *Stores) Salts(ttl time.Duration) broker.SaltStore {
	if b.redis != nil {
		return b.redis.Salts(ttl)
	}
	return &egress.MemorySalts{TTL: ttl}
}

// Ping checks the database and Redis answer (readiness).
func (b *Stores) Ping(ctx context.Context) error {
	if err := b.DB.PingContext(ctx); err != nil {
		return fmt.Errorf("database: %w", err)
	}
	if b.redis != nil {
		if err := b.redis.Ping(ctx); err != nil {
			return fmt.Errorf("redis: %w", err)
		}
	}
	return nil
}

// Close closes the database and Redis.
func (b *Stores) Close() error {
	var errs []error
	for _, v := range slices.Backward(b.closers) {
		errs = append(errs, v.Close())
	}
	b.closers = nil
	return errors.Join(errs...)
}

type memoryReplicaStatus struct {
	status  brokercp.ReplicaSyncStatus
	expires time.Time
}

// MemorySyncStatusStore tracks replica status and epoch within one process.
type MemorySyncStatusStore struct {
	mu       sync.Mutex
	replicas map[string]memoryReplicaStatus
	epoch    uint64
}

func (s *MemorySyncStatusStore) Report(_ context.Context, st brokercp.ReplicaSyncStatus, ttl time.Duration) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.replicas == nil {
		s.replicas = make(map[string]memoryReplicaStatus)
	}
	s.replicas[st.ReplicaID] = memoryReplicaStatus{st, time.Now().Add(ttl)}
	return nil
}

func (s *MemorySyncStatusStore) Remove(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.replicas, id)
	return nil
}

func (s *MemorySyncStatusStore) List(context.Context) ([]brokercp.ReplicaSyncStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result []brokercp.ReplicaSyncStatus
	now := time.Now()
	for id, entry := range s.replicas {
		if now.Before(entry.expires) {
			result = append(result, entry.status)
		} else {
			delete(s.replicas, id)
		}
	}
	return result, nil
}

func (s *MemorySyncStatusStore) BumpEpoch(context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	return s.epoch, nil
}

func (s *MemorySyncStatusStore) CurrentEpoch(context.Context) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch, nil
}
