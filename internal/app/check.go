package app

import (
	"context"

	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

func expandDoctorRules(ctx context.Context, cfg *controlplane.Config) error {
	db, err := OpenDB(ctx, cfg.Storage)
	if err != nil {
		return err
	}
	defer db.Close()
	store, err := sqlstore.OpenReviews(ctx, db)
	if err != nil {
		return err
	}
	set, err := manage.ApprovedSet(ctx, store)
	if err != nil {
		return err
	}
	_, err = controlplane.ExpandFromStore(cfg, set)
	return err
}

func openDoctorState(ctx context.Context, st controlplane.Storage) (doctorStateStores, error) {
	db, err := OpenDB(ctx, st)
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
	if rev, err := sqlstore.OpenReviews(ctx, db); err == nil {
		out.Reviews = rev
	}
	return out, nil
}
