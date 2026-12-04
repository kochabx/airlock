package app

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/redis/go-redis/v9"

	"airlock/internal/accounts"
	"airlock/internal/approval"
	"airlock/internal/broker"
	"airlock/internal/connector"
	"airlock/internal/controlplane"
	"airlock/internal/egress"
)

// Shared state assembly: plan and grant stores (with encryption at rest),
// Redis, notifiers, TOTP and the Lark review bot.

// setupState opens plan storage, Redis and notification channels.
func (gw *Gateway) setupState(ctx context.Context) error {
	var sealer *approval.Sealer
	if key := gw.cfg.Approval.EncryptionKey; !key.IsZero() {
		text, err := key.Reveal()
		if err != nil {
			return err
		}
		if sealer, err = approval.ParseEncryptionKey(text); err != nil {
			return fmt.Errorf("approval.encryptionKey: %w", err)
		}
	}
	open := func() (approval.Store, error) {
		s, err := gw.openSQL(ctx)
		if err != nil {
			return nil, err
		}
		// Users, TOTP keys and API tokens share the plan database.
		var seal accounts.Sealer
		if sealer != nil {
			seal = sealer
		}
		if gw.Accounts, err = accounts.Open(ctx, s.DB(), s.Dialect(), seal); err != nil {
			return nil, err
		}
		return s, s.Encrypt(sealer, gw.cfg.Approval.RequireEncryption)
	}
	var store approval.Store
	switch gw.cfg.Approval.Store {
	case "", controlplane.StoreMemory:
		store = approval.NewMemory()
	case controlplane.StoreSQLite, controlplane.StorePostgres:
		s, err := open()
		if err != nil {
			return err
		}
		store = s
	}
	gw.Grants, _ = store.(approval.GrantStore)
	var notifiers []approval.Notifier
	for _, n := range gw.cfg.Approval.Notify {
		url, err := n.URL.Reveal()
		if err != nil {
			return err
		}
		secret := ""
		if !n.Secret.IsZero() {
			if secret, err = n.Secret.Reveal(); err != nil {
				return err
			}
		}
		notifiers = append(notifiers, approval.Webhook{Kind: n.Type, URL: url, Events: n.Events, Secret: secret})
	}
	if l := gw.cfg.Approval.Lark; l != nil {
		if err := gw.setupLark(l); err != nil {
			return err
		}
		notifiers = append(notifiers, gw.lark)
	}
	if len(notifiers) > 0 {
		store = approval.Notifying{
			Store:     store,
			Notifiers: notifiers,
			ReviewURL: gw.cfg.Approval.ReviewURL,
			Logger:    gw.logger,
		}
	}
	gw.Plans = store
	totp, err := gw.totp()
	if err != nil {
		return err
	}
	gw.TOTP = totp
	if gw.lark != nil {
		gw.lark.Store, gw.lark.Desk = gw.Plans, gw.Desk()
	}
	ttl := time.Duration(gw.cfg.Egress.PseudonymTTLSeconds) * time.Second
	if gw.Redis != nil {
		gw.Salts = egress.RedisSalts{Client: gw.Redis, Prefix: redisPrefix, TTL: ttl}
	} else {
		gw.Salts = &egress.MemorySalts{TTL: ttl}
	}
	return nil
}

// openSQL opens the sqlite or postgres approval database once; plans,
// accounts and reviewed tool descriptors share it.
func (gw *Gateway) openSQL(ctx context.Context) (*approval.SQL, error) {
	if gw.sql != nil {
		return gw.sql, nil
	}
	var driver, dsn string
	switch gw.cfg.Approval.Store {
	case controlplane.StoreSQLite:
		driver, dsn = approval.DriverSQLite, gw.cfg.Approval.Path
		if err := os.MkdirAll(filepath.Dir(dsn), 0o700); err != nil {
			return nil, err
		}
	case controlplane.StorePostgres:
		revealed, err := gw.cfg.Approval.DSN.Reveal()
		if err != nil {
			return nil, err
		}
		driver, dsn = approval.DriverPostgres, revealed
	default:
		return nil, fmt.Errorf("approval store %q is not a database", gw.cfg.Approval.Store)
	}
	s, err := approval.OpenSQL(ctx, driver, dsn)
	if err != nil {
		return nil, err
	}
	gw.closers = append(gw.closers, s)
	gw.sql = s
	return s, nil
}

// totp checks users' enrolled TOTP keys (always required); used codes are
// shared through Redis when replicas share one.
func (gw *Gateway) totp() (*approval.TOTP, error) {
	if gw.Accounts == nil {
		return nil, nil
	}
	t := &approval.TOTP{Lookup: gw.Accounts.TOTPKey, Replay: &approval.MemoryReplay{}}
	if gw.Redis != nil {
		t.Replay = approval.RedisReplay{Client: gw.Redis, Prefix: redisPrefix}
	}
	return t, nil
}

// setupRedis connects to Redis when configured and picks the drift store
// replicas share.
func (gw *Gateway) setupRedis(ctx context.Context) error {
	r := gw.cfg.Redis
	if r == nil {
		gw.drift = &connector.MemoryDrift{}
		return nil
	}
	password := ""
	if !r.Password.IsZero() {
		var err error
		if password, err = r.Password.Reveal(); err != nil {
			return err
		}
	}
	options := &redis.Options{Addr: r.Address, Password: password, DB: r.DB}
	if r.TLS {
		config, err := broker.ClientTLS(r.CAFile, r.CertFile, r.KeyFile)
		if err != nil {
			return fmt.Errorf("redis tls: %w", err)
		}
		options.TLSConfig = config
	}
	gw.Redis = redis.NewClient(options)
	gw.closers = append(gw.closers, gw.Redis)
	ping, cancel := context.WithTimeout(ctx, startupTimeout)
	defer cancel()
	if err := gw.Redis.Ping(ping).Err(); err != nil {
		return fmt.Errorf("redis: %w", err)
	}
	gw.drift = connector.RedisDrift{Client: gw.Redis, Prefix: redisPrefix}
	return nil
}

// setupLark resolves the app credentials; card clicks act as the user
// whose profile holds the clicking open_id.
func (gw *Gateway) setupLark(l *controlplane.Lark) error {
	base, err := approval.LarkBaseURL(l.Domain)
	if err != nil {
		return err
	}
	id, err := l.AppID.Reveal()
	if err != nil {
		return err
	}
	secret, err := l.AppSecret.Reveal()
	if err != nil {
		return err
	}
	gw.larkApp = approval.LarkApp{BaseURL: base, AppID: id, AppSecret: secret}
	gw.lark = &approval.Lark{
		API:           approval.NewLarkAPI(gw.larkApp),
		ReceiveIDType: l.ReceiveIDType,
		ReceiveID:     l.ReceiveID,
		Lookup: func(ctx context.Context, openID string) (approval.Reviewer, bool) {
			if gw.Accounts == nil {
				return approval.Reviewer{}, false
			}
			u, err := gw.Accounts.ByLarkOpenID(ctx, openID)
			if err != nil || u.Disabled {
				return approval.Reviewer{}, false
			}
			return approval.Reviewer{Subject: u.Username, Roles: u.Roles, AllowedEnvs: u.Environments}, true
		},
		Logger: gw.logger,
	}
	return nil
}
