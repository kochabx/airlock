package preflight

import (
	"context"

	"github.com/kochabx/airlock/internal/app"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func openDoctorState(ctx context.Context, st controlplane.Storage) (doctorStateStores, error) {
	db, err := app.OpenDB(ctx, st)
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
	if cat, err := sqlstore.OpenCapabilities(ctx, db, nil); err == nil {
		out.Catalog = cat
	}
	return out, nil
}
