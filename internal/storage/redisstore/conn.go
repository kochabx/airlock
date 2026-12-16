package redisstore

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"time"

	"github.com/redis/go-redis/v9"
)

// Prefix namespaces every key the gateway writes to Redis.
const Prefix = "airlock:"

// Config selects a Redis server.
type Config struct {
	Address  string
	Password string
	DB       int
	// TLS enables TLS with this configuration (nil: plaintext).
	TLS *tls.Config
}

// Conn is a connected Redis client and the shared-state adapters built on
// it; every adapter namespaces its keys under Prefix.
type Conn struct {
	client *redis.Client
}

// Connect connects to cfg and pings it within timeout (default 15s).
func Connect(ctx context.Context, cfg Config, timeout time.Duration) (*Conn, error) {
	if cfg.Address == "" {
		return nil, errors.New("redis address is empty")
	}
	client := redis.NewClient(&redis.Options{
		Addr: cfg.Address, Password: cfg.Password, DB: cfg.DB, TLSConfig: cfg.TLS,
		ContextTimeoutEnabled: true,
	})
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	ping, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := client.Ping(ping).Err(); err != nil {
		_ = client.Close()
		return nil, fmt.Errorf("redis: %w", err)
	}
	return &Conn{client: client}, nil
}

// Wrap adopts an existing client (tests).
func Wrap(client *redis.Client) *Conn { return &Conn{client: client} }

// Client is the underlying client, for adapters in sibling packages.
func (c *Conn) Client() *redis.Client { return c.client }

// Ping checks the server answers.
func (c *Conn) Ping(ctx context.Context) error { return c.client.Ping(ctx).Err() }

// Close closes the client.
func (c *Conn) Close() error { return c.client.Close() }

func (c *Conn) Limiter() Limiter       { return Limiter{Client: c.client, Prefix: Prefix} }
func (c *Conn) Counter() Counter       { return Counter{Client: c.client, Prefix: Prefix} }
func (c *Conn) Drift() Drift           { return Drift{Client: c.client, Prefix: Prefix} }
func (c *Conn) Pending() Pending       { return Pending{Client: c.client, Prefix: Prefix} }
func (c *Conn) Replay() Replay         { return Replay{Client: c.client, Prefix: Prefix} }
func (c *Conn) LoopTraces() LoopTraces { return LoopTraces{Client: c.client, Prefix: Prefix} }

// Salts keeps per-session pseudonym salts for ttl.
func (c *Conn) Salts(ttl time.Duration) Salts {
	return Salts{Client: c.client, Prefix: Prefix, TTL: ttl}
}

// History shares policy call history.
func (c *Conn) History() History { return History{Client: c.client, Prefix: Prefix} }
