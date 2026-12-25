package preflight

import (
	"context"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func openDoctorState(ctx context.Context, cfg controlplane.Config) (doctorStateStores, error) {
	db, err := app.OpenDB(ctx, cfg.Storage)
	if err != nil {
		return doctorStateStores{}, err
	}
	if _, err = sqlstore.OpenPlans(ctx, db); err != nil {
		_ = db.Close()
		return doctorStateStores{}, err
	}
	out := doctorStateStores{Close: db.Close}
	if acc, err := sqlstore.OpenAccounts(ctx, db, nil); err == nil {
		out.Accounts = acc
	}
	var catSealer *sqlstore.Sealer
	if !cfg.SecretKey.IsZero() {
		if text, err := cfg.SecretKey.Reveal(); err == nil {
			if sealer, err := sqlstore.ParseEncryptionKey(text); err == nil {
				catSealer, _ = sealer.Derive("airlock:catalog:v1")
			}
		}
	}
	if cat, err := sqlstore.OpenCatalog(ctx, db, catSealer); err == nil {
		out.Catalog = cat
	}
	return out, nil
}
