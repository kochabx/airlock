package preflight

import (
	"context"
	"fmt"

	"github.com/kochabx/airlock/internal/app"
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
	sctx, cancel := context.WithTimeout(ctx, app.CheckStoreTimeout)
	defer cancel()
	st := cfg.Storage
	if !st.Durable() {
		detail := "in-memory development mode: plans are lost on restart and there are no user accounts; discovered tools auto-activate"
		d.add("storage", checkWarn, detail, "Use storage.path (SQLite, one replica) or storage.postgres (several) outside development.")
		return
	}
	stores, err := openDoctorState(sctx, st)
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
		d.capabilities(sctx, stores.Catalog)
		if stores.Close != nil {
			_ = stores.Close()
		}
	}
	if r := st.Redis; r != nil {
		client, err := app.ConnectRedis(sctx, r, app.CheckStoreTimeout)
		if err == nil {
			err = client.Close()
		}
		d.result("redis", err, r.Address+" reachable", "Check storage.redis address, password, TLS and network access.")
	}
}

func (d *checker) capabilities(ctx context.Context, store brokercp.CapabilityStore) {
	if store == nil {
		return
	}
	all, err := store.ListTools(ctx, "", "")
	if err != nil {
		d.add("capabilities", checkFail, err.Error(), "")
		return
	}
	count := map[brokercp.ToolState]int{}
	for _, r := range all {
		count[r.State]++
	}
	detail := fmt.Sprintf("%d active, %d discovered, %d drifted",
		count[brokercp.ToolActive], count[brokercp.ToolDiscovered], count[brokercp.ToolDrifted])
	switch {
	case count[brokercp.ToolDrifted] > 0:
		d.add("capabilities", checkWarn, detail, "Review drifted tools in the console or with `airlock tools approve`.")
	case count[brokercp.ToolDiscovered] > 0 && count[brokercp.ToolActive] == 0:
		d.add("capabilities", checkWarn, detail+": no tools active yet",
			"Approve tools in the console or with `airlock tools approve`.")
	default:
		d.add("capabilities", checkOK, detail, "")
	}
}
