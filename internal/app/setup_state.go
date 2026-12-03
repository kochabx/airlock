package app

import (
	"context"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"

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
	if env := gw.cfg.Approval.EncryptionKeyEnv; env != "" {
		text, err := (controlplane.EnvSecrets{}).Get(env)
		if err != nil {
			return err
		}
		if sealer, err = approval.ParseEncryptionKey(text); err != nil {
			return fmt.Errorf("approval.encryptionKeyEnv: %w", err)
		}
	}
	open := func(driver, dsn string) (approval.Store, error) {
		s, err := approval.OpenSQL(ctx, driver, dsn)
		if err != nil {
			return nil, err
		}
		gw.closers = append(gw.closers, s)
		return s, s.Encrypt(sealer, gw.cfg.Approval.RequireEncryption)
	}
	var store approval.Store
	switch gw.cfg.Approval.Store {
	case "", "memory":
		store = approval.NewMemory()
	case "sqlite":
		s, err := open("sqlite", gw.cfg.Approval.Path)
		if err != nil {
			return err
		}
		store = s
	case "postgres":
		dsn, err := (controlplane.EnvSecrets{}).Get(gw.cfg.Approval.DSNEnv)
		if err != nil {
			return err
		}
		s, err := open("pgx", dsn)
		if err != nil {
			return err
		}
		store = s
	}
	gw.Grants, _ = store.(approval.GrantStore)
	var notifiers []approval.Notifier
	for _, n := range gw.cfg.Approval.Notify {
		url, err := (controlplane.EnvSecrets{}).Get(n.URLEnv)
		if err != nil {
			return err
		}
		secret := ""
		if n.SecretEnv != "" {
			if secret, err = (controlplane.EnvSecrets{}).Get(n.SecretEnv); err != nil {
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
		store = approval.Notifying{Store: store, Notifiers: notifiers, ReviewURL: gw.cfg.Approval.ReviewURL, Logger: gw.logger}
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

// totp loads reviewers' TOTP secrets; used codes are shared through Redis
// when replicas share one.
func (gw *Gateway) totp() (*approval.TOTP, error) {
	t := &approval.TOTP{Secrets: map[string][]byte{}, Require: gw.cfg.Approval.RequireTOTP, Replay: &approval.MemoryReplay{}}
	for _, r := range gw.cfg.Reviewers {
		if r.TOTPSecretEnv == "" {
			continue
		}
		text, err := (controlplane.EnvSecrets{}).Get(r.TOTPSecretEnv)
		if err != nil {
			return nil, err
		}
		key, err := approval.DecodeTOTPSecret(text)
		if err != nil {
			return nil, fmt.Errorf("reviewer %q: %w", r.Subject, err)
		}
		t.Secrets[r.Subject] = key
	}
	if len(t.Secrets) == 0 && !t.Require {
		return nil, nil
	}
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
	if r.PasswordEnv != "" {
		var err error
		if password, err = (controlplane.EnvSecrets{}).Get(r.PasswordEnv); err != nil {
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

// setupLark resolves the app credentials and the open_id → reviewer map.
func (gw *Gateway) setupLark(l *controlplane.Lark) error {
	base, err := approval.LarkBaseURL(l.Domain)
	if err != nil {
		return err
	}
	id, err := (controlplane.EnvSecrets{}).Get(l.AppIDEnv)
	if err != nil {
		return err
	}
	secret, err := (controlplane.EnvSecrets{}).Get(l.AppSecretEnv)
	if err != nil {
		return err
	}
	gw.larkApp = approval.LarkApp{BaseURL: base, AppID: id, AppSecret: secret}
	reviewers := map[string]approval.Reviewer{}
	for _, r := range gw.cfg.Reviewers {
		if r.LarkOpenID != "" {
			reviewers[r.LarkOpenID] = approval.Reviewer{Subject: r.Subject, Roles: r.Roles}
		}
	}
	gw.lark = &approval.Lark{API: approval.NewLarkAPI(gw.larkApp), ReceiveIDType: l.ReceiveIDType, ReceiveID: l.ReceiveID, Reviewers: reviewers, Logger: gw.logger}
	return nil
}
