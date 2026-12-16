package app

import (
	"context"
	"fmt"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/controlplane"
)

func (d *checker) accounts(ctx context.Context, store iam.AccountStore) {
	if store == nil {
		return
	}
	need, err := store.NeedsSetup(ctx)
	switch {
	case err != nil:
		d.add("accounts", checkFail, err.Error(), "Check the storage database.")
	case need:
		d.add(
			"accounts",
			checkWarn,
			"no administrator yet",
			"Run `airlock account setup-token` for a one-time setup token (the gateway also logs one at start), then open /ui/ on the admin port to create one.",
		)
	default:
		users, _ := store.List(ctx)
		d.add("accounts", checkOK, fmt.Sprintf("%d users", len(users)), "")
	}
	if d.cfg.SecretKey.IsZero() {
		d.add(
			"accounts totp",
			checkWarn,
			"secretKey is not set: users cannot enroll TOTP, so nobody can approve plans or sign in to the console",
			"Set secretKey (32 random bytes, hex or base64) to enable TOTP enrollment and seal plan documents at rest.",
		)
	}
}

func (d *checker) state(ctx context.Context) {
	cfg := d.cfg
	sctx, cancel := context.WithTimeout(ctx, checkStoreTimeout)
	defer cancel()
	st := cfg.Storage
	if !st.Durable() {
		detail := "in-memory development mode: plans are lost on restart and there are no user accounts"
		if len(cfg.Rules) > 0 {
			detail += "; rule tools are exposed without review"
		}
		d.add("storage", checkWarn, detail, "Use storage.path (SQLite, one replica) or storage.postgres (several) outside development.")
		return
	}
	var stores doctorStateStores
	var err error
	if d.deps.OpenState != nil {
		stores, err = d.deps.OpenState(sctx, st)
	}
	var what string
	if st.IsPostgres() {
		what = controlplane.StorageModePostgres
	} else {
		what = controlplane.StorageModeSQLite + " " + st.Path
	}
	d.result(
		"storage",
		err,
		what+" reachable and migrated",
		"Check storage.path / storage.postgres.dsn and that the database accepts connections.",
	)
	if err == nil {
		if cfg.Listen != "" {
			d.accounts(sctx, stores.Accounts)
		}
		if len(cfg.Rules) > 0 {
			d.reviews(sctx, stores.Reviews)
		}
		if stores.Close != nil {
			_ = stores.Close()
		}
	}
	if r := st.Redis; r != nil && d.deps.PingRedis != nil {
		err := d.deps.PingRedis(sctx, r)
		d.result("redis", err, r.Address+" reachable", "Check storage.redis address, password, TLS and network access.")
	}
}

func (d *checker) reviews(ctx context.Context, store brokercp.ReviewStore) {
	if store == nil {
		return
	}
	all, err := store.List(ctx, "")
	if err != nil {
		d.add("tool review", checkFail, err.Error(), "")
		return
	}
	count := map[brokercp.ReviewState]int{}
	for _, r := range all {
		if controlplane.MatchingRule(d.cfg.Rules, r.Upstream, r.Tool) > 0 {
			count[r.State]++
		}
	}
	detail := fmt.Sprintf("%d approved, %d pending", count[brokercp.ReviewApproved], count[brokercp.ReviewPending])
	switch {
	case count[brokercp.ReviewApproved] == 0:
		d.add("tool review", checkWarn, detail+": rules expose nothing yet",
			"Run `airlock exports sync`, then approve in the console or with `airlock exports approve`.")
	case count[brokercp.ReviewPending] > 0:
		d.add("tool review", checkWarn, detail, "Review pending tools in the console or with `airlock exports review`.")
	default:
		d.add("tool review", checkOK, detail, "")
	}
}
