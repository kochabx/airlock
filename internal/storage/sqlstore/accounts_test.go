package sqlstore

import (
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/kochabx/airlock/internal/storage/sqldb"
)

func newStore(t *testing.T, sealer *Sealer) *AccountStore {
	t.Helper()
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "plans.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := OpenAccounts(t.Context(), db, sealer)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestBootstrapOnce(t *testing.T) {
	s := newStore(t, nil)
	if need, err := s.NeedsSetup(t.Context()); err != nil || !need {
		t.Fatalf("fresh store needs setup: %v %v", need, err)
	}
	if _, err := s.Bootstrap(t.Context(), "root", "short"); !errors.Is(err, iam.ErrAccountInvalid) {
		t.Fatalf("short password: %v", err)
	}
	admin, err := s.Bootstrap(t.Context(), "root", "correct horse battery")
	if err != nil || !admin.HasRole(iam.RoleAdmin) || !admin.HasRole(iam.RoleApprover) || !admin.HasRole(iam.RoleBreakGlass) || admin.MustChangePassword {
		t.Fatalf("bootstrap: %+v %v", admin, err)
	}
	if _, err := s.Bootstrap(t.Context(), "mallory", "another long password"); !errors.Is(err, iam.ErrSetupDone) {
		t.Fatalf("second bootstrap: %v", err)
	}
	if need, _ := s.NeedsSetup(t.Context()); need {
		t.Fatal("setup still needed")
	}
}

func TestPasswordLifecycle(t *testing.T) {
	s := newStore(t, nil)
	u, temp, err := s.Create(t.Context(), "alice", Profile{Roles: []string{"sre", "sre"}, Scopes: map[string][]string{"namespace": {"orders"}}})
	if err != nil || !u.MustChangePassword || len(temp) != 20 || len(u.Roles) != 1 {
		t.Fatalf("create: %+v %q %v", u, temp, err)
	}
	if _, _, err := s.Create(t.Context(), "alice", Profile{}); !errors.Is(err, iam.ErrAccountExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, _, err := s.Create(t.Context(), "bad name", Profile{}); !errors.Is(err, iam.ErrAccountInvalid) {
		t.Fatalf("bad name: %v", err)
	}
	if _, err := s.CheckPassword(t.Context(), "alice", temp); err != nil {
		t.Fatalf("temporary password: %v", err)
	}
	for _, c := range [][2]string{{"alice", "wrong password"}, {"nobody", temp}} {
		if _, err := s.CheckPassword(t.Context(), c[0], c[1]); !errors.Is(err, iam.ErrBadCredentials) {
			t.Fatalf("%v: %v", c, err)
		}
	}
	gen := u.Generation
	u, err = s.SetPassword(t.Context(), "alice", "a much better password", false)
	if err != nil || u.MustChangePassword || u.Generation == gen {
		t.Fatalf("set password: %+v %v", u, err)
	}
	if _, err := s.CheckPassword(t.Context(), "alice", temp); !errors.Is(err, iam.ErrBadCredentials) {
		t.Fatal("old password still works")
	}
	if _, err := s.Update(t.Context(), "alice", u.AccountProfile, true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckPassword(t.Context(), "alice", "a much better password"); !errors.Is(err, iam.ErrBadCredentials) {
		t.Fatal("disabled user signed in")
	}
	p := u.Principal("")
	if p.Subject != "alice" || p.Agent != "alice" || p.AllowedScopes["namespace"][0] != "orders" {
		t.Fatalf("principal: %+v", p)
	}
}

func TestServiceAccountScopes(t *testing.T) {
	s := newStore(t, nil)
	svc, err := s.CreateService(t.Context(), "db-bot", Profile{
		Roles:  []string{"readonly"},
		Scopes: map[string][]string{"database": {"analytics"}},
	}, false)
	if err != nil {
		t.Fatalf("CreateService failed: %v", err)
	}
	if !slices.Equal(svc.Scopes["database"], []string{"analytics"}) {
		t.Fatalf("unexpected service account: %+v", svc)
	}
	updated, err := s.Update(t.Context(), "db-bot", Profile{
		Roles:  []string{"readonly", "observer"},
		Scopes: map[string][]string{"database": {"analytics", "reporting"}},
	}, false)
	if err != nil {
		t.Fatalf("Update service account failed: %v", err)
	}
	if !slices.Equal(updated.Scopes["database"], []string{"analytics", "reporting"}) {
		t.Fatalf("unexpected updated scopes: %+v", updated.Scopes)
	}
}

func TestTOTPEnrollment(t *testing.T) {
	sealer, err := ParseEncryptionKey(strings.Repeat("ab", 32))
	if err != nil {
		t.Fatal(err)
	}
	s := newStore(t, sealer)
	if _, _, err := s.Create(t.Context(), "bob", Profile{}); err != nil {
		t.Fatal(err)
	}
	if key, err := s.TOTPKey(t.Context(), "bob"); key != nil || err != nil {
		t.Fatalf("no key yet: %v %v", key, err)
	}
	key := []byte("12345678901234567890")
	if err := s.EnrollTOTP(t.Context(), "bob", key); err != nil {
		t.Fatal(err)
	}
	if err := s.EnrollTOTP(t.Context(), "bob", []byte("09876543210987654321")); !errors.Is(err, iam.ErrTOTPEnrolled) {
		t.Fatalf("re-enroll over a key: %v", err)
	}
	got, err := s.TOTPKey(t.Context(), "bob")
	if err != nil || string(got) != string(key) {
		t.Fatalf("key round trip: %v", err)
	}
	var stored string
	_ = s.db.QueryRow(`SELECT totp_secret FROM airlock_users WHERE username = 'bob'`).Scan(&stored)
	if !IsSealed(stored) {
		t.Fatalf("TOTP key stored in clear: %q", stored)
	}
	if _, err := s.db.Exec("UPDATE airlock_users SET totp_secret = ? WHERE username = 'bob'", "GEZDGNBVGY3TQOJQ"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.TOTPKey(t.Context(), "bob"); err == nil {
		t.Fatal("unencrypted TOTP key accepted")
	}
	before, _ := s.Get(t.Context(), "bob")
	if err := s.ResetTOTP(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Get(t.Context(), "bob")
	if after.TOTPEnrolled || after.Generation == before.Generation {
		t.Fatalf("reset: %+v", after)
	}
}

func TestAPITokens(t *testing.T) {
	s := newStore(t, nil)
	now := time.Now()
	s.Now = func() time.Time { return now }
	if _, _, err := s.Create(t.Context(), "carol", Profile{Roles: []string{"sre"}}); err != nil {
		t.Fatal(err)
	}
	tok, secret, err := s.IssueToken(t.Context(), "carol", "ci-agent", time.Hour)
	if err != nil || !strings.HasPrefix(secret, TokenPrefix) || tok.Expires == nil {
		t.Fatalf("issue: %+v %v", tok, err)
	}
	var stored int
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM airlock_api_tokens WHERE hash = ?`, secret).Scan(&stored)
	if stored != 0 {
		t.Fatal("token stored in clear")
	}
	p, err := TokenAuth{Store: s}.Authenticate(t.Context(), secret, nil)
	if err != nil || p.Subject != "carol" || p.Agent != "ci-agent" || p.Roles[0] != "sre" {
		t.Fatalf("authenticate: %+v %v", p, err)
	}
	if _, err := (TokenAuth{Store: s}).Authenticate(t.Context(), secret+"x", nil); err == nil {
		t.Fatal("wrong token accepted")
	}
	if _, err := s.RevokeToken(t.Context(), tok.ID, "mallory"); !errors.Is(err, iam.ErrAccountNotFound) {
		t.Fatalf("revoke someone else's token: %v", err)
	}
	now = now.Add(2 * time.Hour)
	if _, _, err := s.Authenticate(t.Context(), secret); !errors.Is(err, iam.ErrAPITokenInvalid) {
		t.Fatalf("expired token: %v", err)
	}
	now = time.Now()
	_, live, _ := s.IssueToken(t.Context(), "carol", "forever", 0)
	if _, err := s.RevokeToken(t.Context(), mustTokens(t, s)[0].ID, "carol"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Authenticate(t.Context(), live); !errors.Is(err, iam.ErrAPITokenInvalid) {
		t.Fatalf("revoked token: %v", err)
	}
	_, other, _ := s.IssueToken(t.Context(), "carol", "other", 0)
	u, _ := s.Get(t.Context(), "carol")
	if _, err := s.Update(t.Context(), "carol", u.AccountProfile, true); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Authenticate(t.Context(), other); !errors.Is(err, iam.ErrAPITokenInvalid) {
		t.Fatalf("token of a disabled user: %v", err)
	}
}

func mustTokens(t *testing.T, s *AccountStore) []Token {
	t.Helper()
	tokens, err := s.Tokens(t.Context(), "carol")
	if err != nil || len(tokens) == 0 {
		t.Fatalf("tokens: %v %v", tokens, err)
	}
	return tokens
}

func TestUniqueBindingsAndOIDC(t *testing.T) {
	s := newStore(t, nil)
	if _, _, err := s.Create(t.Context(), "dave", Profile{LarkOpenID: "ou_dave"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(t.Context(), "erin", Profile{LarkOpenID: "ou_dave"}); !errors.Is(err, iam.ErrAccountValueInUse) {
		t.Fatalf("shared Lark open_id: %v", err)
	}
	if u, err := s.ByLarkOpenID(t.Context(), "ou_dave"); err != nil || u.Username != "dave" {
		t.Fatalf("lark: %+v %v", u, err)
	}
	if _, err := s.UpsertOIDC(t.Context(), "dave", Profile{}); !errors.Is(err, iam.ErrAccountSource) {
		t.Fatalf("SSO took over a local user: %v", err)
	}
	u, err := s.UpsertOIDC(t.Context(), "frank", Profile{Roles: []string{"dev"}})
	if err != nil || u.Source != SourceOIDC || u.Roles[0] != "dev" {
		t.Fatalf("oidc create: %+v %v", u, err)
	}
	if _, err := s.Update(t.Context(), "frank", Profile{SystemRoles: []string{"admin"}, LarkOpenID: "ou_frank"}, false); err != nil {
		t.Fatal(err)
	}
	u, _ = s.Get(t.Context(), "frank")
	if u.HasRole("admin") || u.LarkOpenID != "ou_frank" {
		t.Fatalf("OIDC grants are not editable: %+v", u)
	}
	u, _ = s.UpsertOIDC(t.Context(), "frank", Profile{Roles: []string{"sre"}})
	if !u.HasRole("sre") || u.HasRole("dev") || u.LarkOpenID != "ou_frank" {
		t.Fatalf("oidc refresh: %+v", u)
	}
	if _, err := s.SetPassword(t.Context(), "frank", "some long password", false); !errors.Is(err, iam.ErrAccountInvalid) {
		t.Fatalf("password for an OIDC user: %v", err)
	}
}

// TestOpenRejectsUnversionedDatabase: tables created outside the schema
// migrator (an unversioned database) fail the v1 migration instead of being
// adopted.
func TestOpenRejectsUnversionedDatabase(t *testing.T) {
	db, err := sqldb.OpenSQLite(t.Context(), filepath.Join(t.TempDir(), "old.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.ExecContext(t.Context(), "CREATE TABLE airlock_users (username TEXT PRIMARY KEY, lark_open_id TEXT NOT NULL)"); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenAccounts(t.Context(), db, nil); err == nil || !strings.Contains(err.Error(), "schema v1") {
		t.Fatalf("existing schema should be rejected: %v", err)
	}
}

func TestEnrollTOTPWithoutKey(t *testing.T) {
	s := newStore(t, nil)
	s.sealer = nil // newStore wraps a typed nil; production passes a true nil (app/setup_state.go)
	if s.CanEnrollTOTP() {
		t.Fatal("a store without a sealer must not offer TOTP enrollment")
	}
	if _, err := s.Bootstrap(t.Context(), "root", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if err := s.EnrollTOTP(t.Context(), "root", []byte("12345678901234567890")); !errors.Is(err, iam.ErrTOTPUnavailable) {
		t.Fatalf("enroll without key: %v", err)
	}
}

func TestDeletedAccountIsGone(t *testing.T) {
	s := newStore(t, nil)
	if _, err := s.Bootstrap(t.Context(), "root", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Create(t.Context(), "bob", Profile{SystemRoles: []string{"approver"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(t.Context(), "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(t.Context(), "bob"); !errors.Is(err, iam.ErrAccountNotFound) {
		t.Fatalf("Get returned a deleted account: %v", err)
	}
	if _, err := s.CheckPassword(t.Context(), "bob", "anything at all"); err == nil {
		t.Fatal("deleted account signed in")
	}
	// The name stays reserved for historical plans.
	if _, _, err := s.Create(t.Context(), "bob", Profile{}); !errors.Is(err, iam.ErrAccountExists) {
		t.Fatalf("deleted name reused: %v", err)
	}
	if err := s.Delete(t.Context(), "bob"); !errors.Is(err, iam.ErrAccountNotFound) {
		t.Fatalf("second delete: %v", err)
	}
	// Lookup tells a deleted account apart from one that never existed, so
	// plan execution and OIDC sign-in can fail closed on it.
	if _, err := s.Lookup(t.Context(), "bob"); !errors.Is(err, iam.ErrAccountDeleted) {
		t.Fatalf("Lookup of deleted account: %v", err)
	}
	if _, err := s.Lookup(t.Context(), "nobody"); !errors.Is(err, iam.ErrAccountNotFound) ||
		errors.Is(err, iam.ErrAccountDeleted) {
		t.Fatalf("Lookup of unknown account: %v", err)
	}
}

func TestLastAdminProtected(t *testing.T) {
	s := newStore(t, nil)
	if _, err := s.Bootstrap(t.Context(), "root", "correct horse battery"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(t.Context(), "root", Profile{SystemRoles: []string{iam.RoleApprover}}, false); !errors.Is(err, iam.ErrLastAdmin) {
		t.Fatalf("demote last admin: %v", err)
	}
	if _, err := s.Update(t.Context(), "root", Profile{SystemRoles: []string{iam.RoleAdmin}}, true); !errors.Is(err, iam.ErrLastAdmin) {
		t.Fatalf("disable last admin: %v", err)
	}
	if err := s.Delete(t.Context(), "root"); !errors.Is(err, iam.ErrLastAdmin) {
		t.Fatalf("delete last admin: %v", err)
	}
	// Adding a second active admin allows demoting/disabling/deleting the first.
	if _, _, err := s.Create(t.Context(), "admin2", Profile{SystemRoles: []string{iam.RoleAdmin}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Update(t.Context(), "root", Profile{SystemRoles: []string{iam.RoleApprover}}, false); err != nil {
		t.Fatalf("demote with second admin: %v", err)
	}
	if err := s.Delete(t.Context(), "root"); err != nil {
		t.Fatalf("delete non-last admin: %v", err)
	}
	if err := s.Delete(t.Context(), "admin2"); !errors.Is(err, iam.ErrLastAdmin) {
		t.Fatalf("delete remaining last admin: %v", err)
	}
}

func TestCreateUserDisabledAtomically(t *testing.T) {
	s := newStore(t, nil)
	u, temp, err := s.CreateUser(t.Context(), "dora", Profile{Roles: []string{"viewer"}}, true)
	if err != nil || temp == "" {
		t.Fatalf("CreateUser: %v", err)
	}
	if !u.Disabled {
		t.Fatal("returned user is not disabled")
	}
	got, err := s.Get(t.Context(), "dora")
	if err != nil || !got.Disabled {
		t.Fatalf("stored user disabled = %v, err %v", got.Disabled, err)
	}
}

func TestChangeIntentLifecycle(t *testing.T) {
	s := newStore(t, nil)
	cs := OpenChanges(t.Context(), s.db)
	now := time.Now().UTC().Truncate(time.Second)
	intent := brokercp.ChangeIntent{
		ID:          "chg_test_1",
		Domain:      "capabilities",
		Action:      "approve_tool",
		Target:      "k8s/pods_log",
		Actor:       "admin",
		PayloadHash: "deadbeef",
		Summary:     "approve k8s.pods_log",
		ExpiresAt:   now.Add(5 * time.Minute),
		CreatedAt:   now,
	}
	if err := cs.CreateChange(t.Context(), intent); err != nil {
		t.Fatalf("CreateChange: %v", err)
	}
	got, err := cs.GetChange(t.Context(), intent.ID)
	if err != nil {
		t.Fatalf("GetChange: %v", err)
	}
	if got.ID != intent.ID || got.Domain != intent.Domain || got.Action != intent.Action || !got.ConsumedAt.IsZero() {
		t.Fatalf("unexpected change intent: %+v", got)
	}
	ok, err := cs.ConsumeChange(t.Context(), intent.ID, now.Add(time.Minute))
	if err != nil || !ok {
		t.Fatalf("first ConsumeChange = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = cs.ConsumeChange(t.Context(), intent.ID, now.Add(2*time.Minute))
	if err != nil || ok {
		t.Fatalf("second ConsumeChange = (%v, %v), want (false, nil)", ok, err)
	}
	consumed, err := cs.GetChange(t.Context(), intent.ID)
	if err != nil || consumed.ConsumedAt.IsZero() {
		t.Fatalf("consumed GetChange = (%+v, %v), want non-zero ConsumedAt", consumed, err)
	}
}

func TestLegacyScopeRequiresAccountReauthorization(t *testing.T) {
	s := newStore(t, nil)
	ctx := t.Context()
	u, err := s.CreateService(ctx, "deploy-bot", Profile{Roles: []string{"deploy"}}, false)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := s.IssueToken(ctx, u.Username, "automation", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE airlock_users SET profile = $1 WHERE username = $2`,
		`{"roles":["deploy"],"environments":["production"]}`, u.Username); err != nil {
		t.Fatal(err)
	}
	if account, err := s.Get(ctx, u.Username); err != nil || !account.Disabled {
		t.Fatalf("legacy account was not disabled: %+v, %v", account, err)
	}
	if _, _, err := s.Authenticate(ctx, token); err == nil {
		t.Fatal("legacy token authenticated with broader access")
	}
	profile := Profile{Roles: []string{"deploy"}, Scopes: map[string][]string{"namespace": {"orders"}}}
	if _, err := s.Update(ctx, u.Username, profile, false); err != nil {
		t.Fatal(err)
	}
	if account, _, err := s.Authenticate(ctx, token); err != nil || !slices.Equal(account.Scopes["namespace"], []string{"orders"}) {
		t.Fatalf("updated token permissions: %+v, %v", account, err)
	}
}
