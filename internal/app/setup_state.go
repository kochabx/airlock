package app

import (
	"context"
	"fmt"
	"sync/atomic"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/plans"
	"github.com/kochabx/airlock/internal/controlplane"

	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

// Shared state assembly: the storage backend, notifiers, TOTP and the Lark
// review bot.

// openBackend is Open; tests replace it to run replicas that share
// Redis without PostgreSQL.
var openBackend = OpenStores

// Approval notices go through a bounded pool: notifyWorkers senders and at
// most notifyBacklog notices waiting.
const (
	notifyWorkers = 8
	notifyBacklog = 1024
)

// openStorage opens the storage backend cfg.Storage selects; plans,
// accounts, tool reviews and the audit log share its database.
func (gw *Gateway) openStorage(ctx context.Context, cfg controlplane.Config) error {
	sealer, err := encryptionKey(cfg)
	if err != nil {
		return err
	}
	b, err := openBackend(ctx, cfg.Storage, StoreOptions{
		Sealer: sealer, Timeout: startupTimeout,
	})
	if err != nil {
		return err
	}
	gw.store = b
	gw.lifecycle.closers = append(gw.lifecycle.closers, b)
	gw.Accounts = b.Accounts
	gw.Capabilities = b.Catalog
	gw.events.hub = &brokercp.PendingHub{}
	gw.events.wake = make(chan struct{}, 1)
	if b.Catalog != nil {
		b.Catalog.SetOnChange(func() { gw.notifyPending(brokercp.PendingCapabilities) })
	}
	gw.drift = b.Drift
	return nil
}

// encryptionKey parses secretKey (nil when unset).
func encryptionKey(cfg controlplane.Config) (*sqlstore.Sealer, error) {
	key := cfg.SecretKey
	if key.IsZero() {
		return nil, nil
	}
	text, err := key.Reveal()
	if err != nil {
		return nil, err
	}
	sealer, err := sqlstore.ParseEncryptionKey(text)
	if err != nil {
		return nil, fmt.Errorf("secretKey: %w", err)
	}
	return sealer, nil
}

type dynamicNotifier struct {
	list atomic.Pointer[[]approval.Notifier]
}

func (d *dynamicNotifier) set(list []approval.Notifier) {
	cp := append([]approval.Notifier(nil), list...)
	d.list.Store(&cp)
}

func (d *dynamicNotifier) current() []approval.Notifier {
	if p := d.list.Load(); p != nil {
		return *p
	}
	return nil
}

// setupState wraps plan storage with notification channels and sets up
// TOTP and pseudonym salts.
func (gw *Gateway) setupState() error {
	store := gw.store.Plans
	if grants, ok := store.(plans.GrantStore); ok {
		gw.Grants = approval.PendingGrants{GrantStore: grants, Notify: gw.notifyPending}
	}
	store = approval.PendingPlans{Store: store, Notify: gw.notifyPending}
	if l := gw.effectiveConfig().Approval.Lark; l != nil {
		if err := gw.setupLark(l); err != nil {
			return err
		}
	}
	notifiers, err := gw.prepareNotifiers(context.Background())
	if err != nil {
		return err
	}
	gw.dynNotifier.set(notifiers)
	queue := approval.NewQueue(notifyWorkers, notifyBacklog)
	gw.addStop(func() {
		ctx, cancel := context.WithTimeout(context.Background(), shutdownGrace)
		defer cancel()
		if err := queue.Close(ctx); err != nil {
			gw.logger.Warn("pending approval notifications dropped at shutdown", "error", err)
		}
	})
	store = approval.Notifying{
		Store:         store,
		NotifiersFunc: gw.dynNotifier.current,
		ReviewURL:     gw.effectiveConfig().ReviewURL(),
		Logger:        gw.logger,
		Queue:         queue,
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
	gw.Salts = gw.store.Salts((controlplane.Egress{}).PseudonymTTL())
	return nil
}

// totp checks users' enrolled TOTP keys (always required); used codes are
// shared through Redis when replicas share one.
func (gw *Gateway) totp() (*approval.TOTP, error) {
	if gw.Accounts == nil {
		if gw.effectiveConfig().Storage.IsMemory() {
			// Development mode has no accounts to enroll: it opts out of
			// the second factor explicitly. Any other mode fails closed.
			gw.logger.Warn("memory storage: approvals do not require TOTP (development only)")
			return approval.InsecureAcceptAnyTOTP(), nil
		}
		return nil, nil
	}
	return &approval.TOTP{Lookup: gw.Accounts.TOTPKey, Replay: gw.store.Replay}, nil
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
		Lookup: func(ctx context.Context, openID string) (plans.Reviewer, bool) {
			if gw.Accounts == nil {
				return plans.Reviewer{}, false
			}
			u, err := gw.Accounts.ByLarkOpenID(ctx, openID)
			if err != nil || u.Disabled {
				return plans.Reviewer{}, false
			}
			return plans.Reviewer{Subject: u.Username, SystemRoles: u.SystemRoles, AllowedScopes: u.Scopes}, true
		},
		Logger: gw.logger,
	}
	if gw.store != nil && gw.store.Shared() {
		gw.lark.Attempts = gw.store.Counter
	}
	return nil
}
