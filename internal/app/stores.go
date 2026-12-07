package storage

// Storage: everything the gateway keeps, chosen by the storage block:
// sqlite (a SQLite file and process memory, one replica), postgres (PostgreSQL
// and Redis, any number of replicas) or memory (development: nothing
// survives a restart, no user accounts). The rest of the gateway sees only
// the store interfaces of Stores.

import (
	"airlock/internal/storage/redisstore"
	"airlock/internal/storage/session"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/redis/go-redis/v9"

	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
	"airlock/internal/ingress"
	"airlock/internal/storage/accounts"
	"airlock/internal/storage/sqldb"
)

// redisPrefix namespaces every key the gateway writes to Redis.
const redisPrefix = "airlock:"

// Options are the parts of the gateway configuration the stores need.
type Options struct {
	// Sealer encrypts plan documents and TOTP keys (nil: plaintext).
	Sealer *approval.Sealer
	// RequireEncryption refuses plaintext plan documents.
	RequireEncryption bool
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
	// Plans holds plans and JIT windows (also an approval.GrantStore).
	Plans approval.Store
	// Accounts are users and API tokens (nil in memory mode).
	Accounts *accounts.Store
	Reviews  *ReviewStore
	Audit    *AuditStore

	Limiter    connector.Limiter
	Counter    connector.Counter
	Drift      connector.DriftStore
	Replay     approval.ReplayGuard
	LoopTraces connector.LoopTraces
	Sessions   ingress.SessionStore

	redis   *redis.Client
	closers []io.Closer
}

// Open opens the stores cfg selects.
func Open(ctx context.Context, cfg controlplane.Storage, opts Options) (*Stores, error) {
	b := &Stores{Mode: cfg.Mode}
	if err := b.open(ctx, cfg, opts); err != nil {
		b.Close()
		return nil, err
	}
	return b, nil
}

func (b *Stores) open(ctx context.Context, cfg controlplane.Storage, opts Options) (err error) {
	if b.DB = opts.DB; b.DB == nil {
		if b.DB, err = OpenDB(ctx, cfg); err != nil {
			return err
		}
		b.closers = append(b.closers, b.DB)
	}
	if b.Reviews, err = OpenReviews(ctx, b.DB); err != nil {
		return fmt.Errorf("tool review store: %w", err)
	}
	if b.Audit, err = OpenAudit(ctx, b.DB); err != nil {
		return fmt.Errorf("audit store: %w", err)
	}
	if cfg.Mode == controlplane.StorageMemory {
		b.Plans = approval.NewMemory()
	} else {
		plans, err := approval.OpenSQL(ctx, b.DB)
		if err != nil {
			return err
		}
		if err := plans.Encrypt(opts.Sealer, opts.RequireEncryption); err != nil {
			return err
		}
		b.Plans = plans
		var seal accounts.Sealer
		if opts.Sealer != nil {
			seal = opts.Sealer
		}
		if b.Accounts, err = accounts.Open(ctx, b.DB, seal); err != nil {
			return err
		}
	}
	if cfg.Mode == controlplane.StoragePostgres {
		if b.redis, err = ConnectRedis(ctx, cfg.Redis, opts.Timeout); err != nil {
			return err
		}
		b.closers = append(b.closers, b.redis)
		b.Limiter = redisstore.RedisLimiter{Client: b.redis, Prefix: redisPrefix}
		b.Counter = redisstore.RedisCounter{Client: b.redis, Prefix: redisPrefix}
		b.Drift = RedisDrift{Client: b.redis, Prefix: redisPrefix}
		b.Replay = redisstore.RedisReplay{Client: b.redis, Prefix: redisPrefix}
		b.LoopTraces = redisstore.RedisLoopTraces{Client: b.redis}
		b.Sessions = session.RedisSessions{Client: b.redis}
		return nil
	}
	b.Limiter = &connector.LocalLimiter{}
	b.Counter = &connector.MemoryCounter{}
	b.Drift = &connector.MemoryDrift{}
	b.Replay = &approval.MemoryReplay{}
	b.LoopTraces = &connector.MemoryLoopTraces{}
	b.Sessions = &session.MemorySessions{}
	return nil
}

// OpenDB opens only the durable database (the CLI's recovery and review
// commands). Memory mode gets a private in-memory SQLite database.
func OpenDB(ctx context.Context, cfg controlplane.Storage) (*sqldb.DB, error) {
	switch cfg.Mode {
	case controlplane.StorageMemory:
		return sqldb.OpenSQLite(ctx, ":memory:")
	case controlplane.StoragePostgres:
		if cfg.Postgres == nil {
			return nil, errors.New("storage.mode postgres needs storage.postgres.dsn")
		}
		dsn, err := cfg.Postgres.DSN.Reveal()
		if err != nil {
			return nil, err
		}
		db, err := sqldb.Open(ctx, sqldb.Postgres, dsn)
		if err != nil {
			return nil, fmt.Errorf("postgres: %w", err)
		}
		return db, nil
	case controlplane.StorageSQLite, "":
		if cfg.Path == "" {
			return nil, errors.New("storage.path is empty")
		}
		db, err := sqldb.OpenSQLite(ctx, cfg.Path)
		if err != nil {
			return nil, fmt.Errorf("sqlite %s: %w", cfg.Path, err)
		}
		return db, nil
	default:
		return nil, fmt.Errorf("invalid storage.mode %q", cfg.Mode)
	}
}

// ConnectRedis connects to r and pings it within timeout.
func ConnectRedis(ctx context.Context, r *controlplane.Redis, timeout time.Duration) (*redis.Client, error) {
	if r == nil {
		return nil, errors.New("storage.mode postgres needs storage.redis")
	}
	client, err := newRedis(r)
	if err != nil {
		return nil, err
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ping, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := client.Ping(ping).Err(); err != nil {
		client.Close()
		return nil, fmt.Errorf("redis: %w", err)
	}
	return client, nil
}

// newRedis builds a client for r without connecting.
func newRedis(r *controlplane.Redis) (*redis.Client, error) {
	password := ""
	if !r.Password.IsZero() {
		var err error
		if password, err = r.Password.Reveal(); err != nil {
			return nil, err
		}
	}
	options := &redis.Options{Addr: r.Address, Password: password, DB: r.DB}
	if r.TLS {
		config, err := broker.ClientTLS(r.CAFile, r.CertFile, r.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("redis tls: %w", err)
		}
		options.TLSConfig = config
	}
	return redis.NewClient(options), nil
}

// Shared reports whether counters are shared across replicas.
func (b *Stores) Shared() bool { return b.redis != nil }

// Salts keeps per-session pseudonym salts for ttl.
func (b *Stores) Salts(ttl time.Duration) egress.SaltStore {
	if b.redis != nil {
		return RedisSalts{Client: b.redis, Prefix: redisPrefix, TTL: ttl}
	}
	return &egress.MemorySalts{TTL: ttl}
}

// Ping checks Redis answers (readiness); database errors surface per call.
func (b *Stores) Ping(ctx context.Context) error {
	if b.redis != nil {
		if err := b.redis.Ping(ctx).Err(); err != nil {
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
