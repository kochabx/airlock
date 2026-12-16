package app

import (
	"context"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/connector"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/secrets"
	"github.com/kochabx/airlock/internal/controlplane/manage"
	"github.com/kochabx/airlock/internal/storage/accounts"
	"github.com/kochabx/airlock/internal/storage/planstore"
	"github.com/kochabx/airlock/internal/storage/reviews"
)

func connectOnly(ctx context.Context, cfg controlplane.Config, name string, settings controlplane.Upstream, rc brokercp.RunnerClient) error {
	return connectOnlyDoctor(ctx, cfg, name, settings, rc, newRunnerAwareMCP)
}

// Check runs every pre-flight check against the configuration at path.
func Check(ctx context.Context, path string) Report {
	return runDoctorCheck(ctx, path, doctorDeps{
		ApplyPlugins: func(cfg controlplane.Config) (controlplane.Config, error) {
			applied, _, err := ApplyPlugins(cfg)
			return applied, err
		},
		CompileCatalog: compileCatalog,
		ExpandFromStore: func(ctx context.Context, cfg *controlplane.Config) error {
			db, err := OpenDB(ctx, cfg.Storage)
			if err != nil {
				return err
			}
			defer db.Close()
			store, err := reviews.Open(ctx, db)
			if err != nil {
				return err
			}
			set, err := manage.ApprovedSet(ctx, store)
			if err != nil {
				return err
			}
			_, err = controlplane.ExpandFromStore(cfg, set)
			return err
		},
		OpenState: func(ctx context.Context, st controlplane.Storage) (doctorStateStores, error) {
			db, err := OpenDB(ctx, st)
			if err != nil {
				return doctorStateStores{}, err
			}
			if _, err = planstore.OpenSQL(ctx, db); err != nil {
				_ = db.Close()
				return doctorStateStores{}, err
			}
			var out doctorStateStores
			out.Close = db.Close
			if acc, err := accounts.Open(ctx, db, nil); err == nil {
				out.Accounts = acc
			}
			if rev, err := reviews.Open(ctx, db); err == nil {
				out.Reviews = rev
			}
			return out, nil
		},
		PingRedis: func(ctx context.Context, r *controlplane.Redis) error {
			client, err := ConnectRedis(ctx, r, checkStoreTimeout)
			if err != nil {
				return err
			}
			return client.Close()
		},
		NewRunnerClient: defaultRunnerClient,
		NewConnector:    newRunnerAwareMCP,
		Fingerprints: func(ctx context.Context, cfg controlplane.Config) ([]doctorPin, error) {
			pins, err := Fingerprints(ctx, cfg)
			out := make([]doctorPin, len(pins))
			for i, p := range pins {
				out[i] = doctorPin{
					Upstream:   p.Upstream,
					Tool:       p.Tool,
					Downstream: p.Downstream,
					Configured: p.Configured,
					SHA256:     p.SHA256,
				}
			}
			return out, err
		},
		OAuthCredentials: func(configured map[string]controlplane.OAuthCredential) (map[string]*secrets.OAuth, error) {
			return oauthCredentials(configured, func(s controlplane.SecretString) (string, error) { return s.RevealOrEmpty(), nil })
		},
		UpstreamOpenAPI: func(u controlplane.Upstream) *connector.OpenAPI {
			return upstreamSettings(u).OpenAPI
		},
	})
}
