package admin_test

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/kochabx/airlock/internal/approval"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"

	"github.com/kochabx/airlock/internal/storage/sqlstore"
)

type stubAdminAPI struct{}

func (stubAdminAPI) Snapshot(context.Context) map[string]any { return nil }
func (stubAdminAPI) Status(context.Context) any              { return nil }
func (stubAdminAPI) Sync(context.Context, bool) (string, controlplane.SyncStatus, error) {
	return "", controlplane.SyncStatus{}, nil
}
func (stubAdminAPI) ResumeUpstream(context.Context, string) error { return nil }

type testIAMGuard struct {
	store   iam.ChangeStore
	hmacKey []byte
}

func (g *testIAMGuard) Authorize(ctx context.Context, action, target, actor string, rawBody []byte, summary, sigHeader string) (*iam.ChangeChallenge, error) {
	if len(g.hmacKey) == 0 {
		return nil, iam.ErrSignatureUnavailable
	}
	payloadHash := iam.CanonicalPayloadHash(rawBody)
	if sigHeader == "" {
		now := time.Now().UTC()
		idBytes := make([]byte, 8)
		_, _ = rand.Read(idBytes)
		intent := iam.ChangeIntent{
			ID:          "chg_" + hexEncode(idBytes),
			Action:      action,
			Target:      target,
			Actor:       actor,
			PayloadHash: payloadHash,
			Summary:     summary,
			CreatedAt:   now,
			ExpiresAt:   now.Add(5 * time.Minute),
		}
		if err := g.store.CreateChange(ctx, intent); err != nil {
			return nil, err
		}
		return &iam.ChangeChallenge{
			ChangeID:  intent.ID,
			Command:   "airlock iam sign --id " + intent.ID,
			Summary:   summary,
			ExpiresAt: intent.ExpiresAt,
		}, iam.ErrSignatureRequired
	}
	changeID, sig, ok := strings.Cut(sigHeader, ".")
	if !ok || changeID == "" || sig == "" {
		return nil, iam.ErrSignatureInvalid
	}
	intent, err := g.store.GetChange(ctx, changeID)
	if err != nil {
		return nil, iam.ErrSignatureInvalid
	}
	if intent.Action != action || intent.Target != target || intent.Actor != actor || intent.PayloadHash != payloadHash {
		return nil, iam.ErrSignatureInvalid
	}
	if !iam.VerifyHMAC(g.hmacKey, intent, sig) {
		return nil, iam.ErrSignatureInvalid
	}
	consumed, err := g.store.ConsumeChange(ctx, changeID, time.Now().UTC())
	if err != nil || !consumed {
		return nil, iam.ErrSignatureInvalid
	}
	return nil, nil
}

func hexEncode(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}

type stubRoleManager struct {
	bound map[string]int
}

func (s *stubRoleManager) Get(context.Context, string) (iam.RoleView, error) {
	return iam.RoleView{}, iam.ErrRoleNotFound
}

func (s *stubRoleManager) List(context.Context) ([]iam.RoleView, error) { return nil, nil }
func (s *stubRoleManager) Preview([]iam.RolePermission) (iam.RolePreview, error) {
	return iam.RolePreview{}, nil
}
func (s *stubRoleManager) BoundCount(_ context.Context, name string) (int, error) {
	return s.bound[name], nil
}
func (s *stubRoleManager) Create(_ context.Context, req admin.RoleRequest, _ string) (iam.Role, error) {
	return iam.Role{Name: req.Name, Enabled: req.Enabled}, nil
}
func (s *stubRoleManager) Update(_ context.Context, name string, req admin.RoleRequest, _ string) (iam.Role, error) {
	return iam.Role{Name: name, Description: req.Description, Enabled: req.Enabled}, nil
}
func (s *stubRoleManager) Delete(context.Context, string, bool, string) error { return nil }

func setupIAMSignAdmin(t *testing.T, hmacKey []byte, roles *stubRoleManager) (http.Handler, *sqlstore.AccountStore, string) {
	t.Helper()
	store := newAccounts(t)
	key := make([]byte, 20)
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	code := approval.TOTPCode(key, now.Unix()/30)
	guard := &testIAMGuard{store: store, hmacKey: hmacKey}
	srv := httpserver.Server{
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth: httpserver.Tokens{"admin": {Subject: "root", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:     stubAdminAPI{},
				Directory: store,
				APITokens: store,
				Security:  store,
				Roles:     roles,
				IAMGuard:  guard,
				TOTP: &approval.TOTP{
					Lookup: func(context.Context, string) ([]byte, error) { return key, nil },
					Now:    func() time.Time { return now },
				},
			})
		}},
	}.Handler()
	return srv, store, code
}

func doAdminReq(t *testing.T, h http.Handler, method, path, body, totp, sig string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin")
	if totp != "" {
		req.Header.Set("X-Airlock-TOTP", totp)
	}
	if sig != "" {
		req.Header.Set(iam.HeaderIAMSignature, sig)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminIAMSignFlow(t *testing.T) {
	hmacKey := []byte("test-hmac-key-for-admin-iam-sign")
	roles := &stubRoleManager{bound: map[string]int{"bound-role": 2, "free-role": 0}}
	h, store, totp := setupIAMSignAdmin(t, hmacKey, roles)

	// 1. User create without signature -> 428 Precondition Required.
	createBody := `{"username":"alice","kind":"user","roles":["free-role"]}`
	rec := doAdminReq(t, h, http.MethodPost, "/admin/users", createBody, "", "")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("create user without sig = %d, want 428: %s", rec.Code, rec.Body.String())
	}
	var chal struct {
		Error    string `json:"error"`
		ChangeID string `json:"changeId"`
		Command  string `json:"command"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chal); err != nil {
		t.Fatal(err)
	}
	if chal.Error != "iam_signature_required" || chal.ChangeID == "" || !strings.Contains(chal.Command, chal.ChangeID) {
		t.Fatalf("unexpected challenge: %+v", chal)
	}

	// 2. Tampered payload with valid signature for original payload -> 403 Forbidden.
	intent, err := store.GetChange(t.Context(), chal.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	sig := intent.ID + "." + iam.SignHMAC(hmacKey, intent)
	rec = doAdminReq(t, h, http.MethodPost, "/admin/users", `{"username":"alice","kind":"user","systemRoles":["admin"]}`, "", sig)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("tampered payload = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 3. Exact payload + valid signature -> 201 Created.
	rec = doAdminReq(t, h, http.MethodPost, "/admin/users", createBody, "", sig)
	if rec.Code != http.StatusCreated {
		t.Fatalf("signed create user = %d, want 201: %s", rec.Code, rec.Body.String())
	}

	// 4. Replay of same signature -> 403 Forbidden.
	rec = doAdminReq(t, h, http.MethodPost, "/admin/users", createBody, "", sig)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("replayed signature = %d, want 403: %s", rec.Code, rec.Body.String())
	}

	// 5. Unbound role PUT succeeds without signature.
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/free-role", `{"enabled":true,"permissions":[]}`, totp, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("unbound role PUT = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 6. Bound role PUT requires signature (428 -> sign -> 200).
	roleBody := `{"enabled":true,"permissions":[]}`
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, totp, "")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("bound role PUT without sig = %d, want 428: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chal); err != nil {
		t.Fatal(err)
	}
	intent, err = store.GetChange(t.Context(), chal.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, totp, intent.ID+"."+iam.SignHMAC(hmacKey, intent))
	if rec.Code != http.StatusOK {
		t.Fatalf("bound role PUT with sig = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestAdminIAMSignUnavailableFailsClosed(t *testing.T) {
	h, _, _ := setupIAMSignAdmin(t, nil, &stubRoleManager{})
	rec := doAdminReq(t, h, http.MethodPost, "/admin/users", `{"username":"bob"}`, "", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable signing = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "iam_signature_unavailable") {
		t.Fatalf("expected iam_signature_unavailable, got %s", rec.Body.String())
	}
}
