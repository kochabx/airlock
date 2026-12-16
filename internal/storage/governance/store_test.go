package governance

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/storage/sqldb"
	"github.com/kochabx/airlock/internal/storage/sqldb/sqldbtest"
)

func TestGovernanceStoreLifecycle(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	st, err := Open(t.Context(), db)
	if err != nil {
		t.Fatal(err)
	}
	rev0, err := st.Revision(t.Context())
	if err != nil || rev0 != "1" {
		t.Fatalf("initial revision: %q %v", rev0, err)
	}

	// Settings
	s, err := st.PutSetting(t.Context(), controlplane.SettingLimits, json.RawMessage(`{"perPrincipal":20}`), "admin", 0)
	if err != nil || s.Version <= 0 {
		t.Fatalf("PutSetting: %v %+v", err, s)
	}
	got, err := st.GetSetting(t.Context(), controlplane.SettingLimits)
	if err != nil || string(got.Value) != `{"perPrincipal":20}` {
		t.Fatalf("GetSetting: %v %+v", err, got)
	}

	// Assets
	if err := st.PutAsset(t.Context(), controlplane.AssetRecord{Name: "web-prod", Environment: "prod", OwnerTeam: "sre", Criticality: "P1"}, "admin", 0); err != nil {
		t.Fatal(err)
	}
	assets, err := st.ListAssets(t.Context())
	if err != nil || len(assets) != 1 || assets[0].Name != "web-prod" {
		t.Fatalf("ListAssets: %v %+v", err, assets)
	}
	if err := st.DeleteAsset(t.Context(), "web-prod", assets[0].Version); err != nil {
		t.Fatal(err)
	}

	// Named records (LLM route)
	if err := st.PutLLMRoute(t.Context(), "default", json.RawMessage(`{"targets":[{"provider":"openai","model":"gpt-4o"}]}`), "admin", 0); err != nil {
		t.Fatal(err)
	}
	routes, err := st.ListLLMRoutes(t.Context())
	if err != nil || len(routes) != 1 {
		t.Fatalf("ListLLMRoutes: %v %+v", err, routes)
	}
	if err := st.DeleteLLMRoute(t.Context(), "default", routes[0].Version); err != nil {
		t.Fatal(err)
	}

	// Custom policies
	pol, err := st.PutPolicy(t.Context(), controlplane.CustomPolicyRecord{
		Name: "block_prod", Rego: "package airlock.custom.block\n", Mode: "shadow", Enabled: true,
	}, "admin")
	if err != nil || pol.Version <= 0 || pol.Mode != "shadow" {
		t.Fatalf("PutPolicy: %v %+v", err, pol)
	}
	pols, err := st.ListPolicies(t.Context())
	if err != nil || len(pols) != 1 {
		t.Fatalf("ListPolicies: %v %+v", err, pols)
	}
	if err := st.DeletePolicy(t.Context(), "block_prod", pol.Version); err != nil {
		t.Fatal(err)
	}

	rev1, err := st.Revision(t.Context())
	if err != nil || rev1 == rev0 {
		t.Fatalf("expected revision to advance, got %q -> %q (%v)", rev0, rev1, err)
	}
}

func TestGovernanceCAS(t *testing.T) {
	t.Run("sqlite", func(t *testing.T) {
		db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "governance.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		testGovernanceCAS(t, db)
	})
	t.Run("postgres", func(t *testing.T) {
		dsn := sqldbtest.PostgresDSN(t)
		if dsn == "" {
			t.Skip("AIRLOCK_TEST_POSTGRES_DSN is unset")
		}
		db, err := sqldb.OpenPostgres(t.Context(), dsn, sqldb.Pool{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		testGovernanceCAS(t, db)
	})
}

func testGovernanceCAS(t *testing.T, db *sqldb.DB) {
	ctx := t.Context()
	st, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	const name = "cas"
	spec := json.RawMessage(`{}`)
	type mutation func(int64) error
	cases := []struct {
		resource Resource
		put      mutation
		remove   mutation
	}{
		{Settings, func(v int64) error {
			_, err := st.PutSetting(ctx, name, spec, "admin", v)
			return err
		}, nil},
		{Assets, func(v int64) error {
			return st.PutAsset(ctx, controlplane.AssetRecord{Name: name, Environment: "prod"}, "admin", v)
		}, func(v int64) error { return st.DeleteAsset(ctx, name, v) }},
		{LLMRoutes, func(v int64) error { return st.PutLLMRoute(ctx, name, spec, "admin", v) },
			func(v int64) error { return st.DeleteLLMRoute(ctx, name, v) }},
		{A2AAgents, func(v int64) error { return st.PutA2AAgent(ctx, name, spec, "admin", v) },
			func(v int64) error { return st.DeleteA2AAgent(ctx, name, v) }},
		{Composites, func(v int64) error { return st.PutComposite(ctx, name, spec, "admin", v) },
			func(v int64) error { return st.DeleteComposite(ctx, name, v) }},
		{Policies, func(v int64) error {
			_, err := st.PutPolicy(ctx, controlplane.CustomPolicyRecord{Name: name, Version: v}, "admin")
			return err
		}, func(v int64) error { return st.DeletePolicy(ctx, name, v) }},
	}
	for _, tc := range cases {
		t.Run(string(tc.resource), func(t *testing.T) {
			version := func() int64 {
				t.Helper()
				v, err := st.Version(ctx, tc.resource, name)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			revision := func() int64 {
				t.Helper()
				raw, err := st.Revision(ctx)
				if err != nil {
					t.Fatal(err)
				}
				v, err := strconv.ParseInt(raw, 10, 64)
				if err != nil {
					t.Fatal(err)
				}
				return v
			}
			race := func(expected int64) {
				t.Helper()
				before := revision()
				start := make(chan struct{})
				out := make(chan error, 2)
				for range 2 {
					go func() {
						<-start
						out <- tc.put(expected)
					}()
				}
				close(start)
				first, second := <-out, <-out
				if first != nil {
					first, second = second, first
				}
				if first != nil || !errors.Is(second, controlplane.ErrGovernanceConflict) {
					t.Fatalf("writes at version %d: %v, %v", expected, first, second)
				}
				if got := revision(); got != before+1 || version() != got {
					t.Fatalf("accepted write did not advance the row and global version exactly once: %d -> %d", before, got)
				}
			}
			race(0)
			old := version()
			race(old)
			if tc.remove == nil {
				return
			}
			before := revision()
			if err := tc.remove(old); !errors.Is(err, controlplane.ErrGovernanceConflict) {
				t.Fatalf("stale delete: %v", err)
			}
			if revision() != before {
				t.Fatal("stale delete advanced revision")
			}
			deleted := version()
			if err := tc.remove(deleted); err != nil {
				t.Fatal(err)
			}
			if err := tc.remove(0); !errors.Is(err, controlplane.ErrGovernanceNotFound) {
				t.Fatalf("missing delete: %v", err)
			}
			if err := tc.put(0); err != nil {
				t.Fatal(err)
			}
			if err := tc.put(deleted); !errors.Is(err, controlplane.ErrGovernanceConflict) {
				t.Fatalf("deleted version accepted after recreation: %v", err)
			}
		})
	}
}
