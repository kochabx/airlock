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
	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"
	"github.com/kochabx/airlock/internal/ingress/admin"
	"github.com/kochabx/airlock/internal/ingress/httpserver"
)

type stubAdminAPI struct{}

func (stubAdminAPI) Snapshot(context.Context) map[string]any { return nil }
func (stubAdminAPI) Status(context.Context) any              { return nil }
func (stubAdminAPI) Sync(context.Context, bool) (string, controlplane.SyncStatus, error) {
	return "", controlplane.SyncStatus{}, nil
}
func (stubAdminAPI) ResumeUpstream(context.Context, string) error { return nil }

type memAdminChangeStore struct {
	items map[string]controlplane.ChangeIntent
}

func (m *memAdminChangeStore) CreateChange(_ context.Context, intent controlplane.ChangeIntent) error {
	if m.items == nil {
		m.items = map[string]controlplane.ChangeIntent{}
	}
	m.items[intent.ID] = intent
	return nil
}

func (m *memAdminChangeStore) GetChange(_ context.Context, id string) (controlplane.ChangeIntent, error) {
	it, ok := m.items[id]
	if !ok {
		return controlplane.ChangeIntent{}, controlplane.ErrSignatureInvalid
	}
	return it, nil
}

func (m *memAdminChangeStore) ConsumeChange(_ context.Context, id string, now time.Time) (bool, error) {
	it, ok := m.items[id]
	if !ok || !it.ConsumedAt.IsZero() || now.After(it.ExpiresAt) {
		return false, nil
	}
	it.ConsumedAt = now
	m.items[id] = it
	return true, nil
}

type testChangeGuard struct {
	store   controlplane.ChangeStore
	hmacKey []byte
}

func (g *testChangeGuard) Authorize(ctx context.Context, domain, action, target, actor string, rawBody []byte, summary, sigHeader string) (*controlplane.ChangeChallenge, error) {
	if len(g.hmacKey) == 0 {
		return nil, controlplane.ErrSignatureUnavailable
	}
	payloadHash := controlplane.CanonicalPayloadHash(rawBody)
	if sigHeader == "" {
		now := time.Now().UTC()
		idBytes := make([]byte, 8)
		_, _ = rand.Read(idBytes)
		intent := controlplane.ChangeIntent{
			ID:          "chg_" + hexEncode(idBytes),
			Domain:      domain,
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
		return &controlplane.ChangeChallenge{
			ChangeID:  intent.ID,
			Domain:    domain,
			Command:   "airlock sign --id " + intent.ID,
			Summary:   summary,
			ExpiresAt: intent.ExpiresAt,
		}, controlplane.ErrSignatureRequired
	}
	changeID, sig, ok := strings.Cut(sigHeader, ".")
	if !ok || changeID == "" || sig == "" {
		return nil, controlplane.ErrSignatureInvalid
	}
	intent, err := g.store.GetChange(ctx, changeID)
	if err != nil {
		return nil, controlplane.ErrSignatureInvalid
	}
	if intent.Domain != domain || intent.Action != action || intent.Target != target || intent.Actor != actor || intent.PayloadHash != payloadHash {
		return nil, controlplane.ErrSignatureInvalid
	}
	if !controlplane.VerifyHMAC(g.hmacKey, intent, sig) {
		return nil, controlplane.ErrSignatureInvalid
	}
	consumed, err := g.store.ConsumeChange(ctx, changeID, time.Now().UTC())
	if err != nil || !consumed {
		return nil, controlplane.ErrSignatureInvalid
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

func setupChangeSignAdmin(t *testing.T, hmacKey []byte, roles *stubRoleManager) (http.Handler, *memAdminChangeStore, string) {
	t.Helper()
	accStore := newAccounts(t)
	chgStore := &memAdminChangeStore{}
	key := make([]byte, 20)
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	code := approval.TOTPCode(key, now.Unix()/30)
	guard := &testChangeGuard{store: chgStore, hmacKey: hmacKey}
	srv := httpserver.Server{
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth:   httpserver.Tokens{"admin": {Subject: "root", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:       stubAdminAPI{},
				Directory:   accStore,
				APITokens:   accStore,
				Security:    accStore,
				Roles:       roles,
				ChangeGuard: guard,
				TOTP: &approval.TOTP{
					Lookup: func(context.Context, string) ([]byte, error) { return key, nil },
					Now:    func() time.Time { return now },
				},
			})
		}},
	}.Handler()
	return srv, chgStore, code
}

func doAdminReq(t *testing.T, h http.Handler, method, path, body, totp, sig string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer admin")
	if totp != "" {
		req.Header.Set("X-Airlock-TOTP", totp)
	}
	if sig != "" {
		req.Header.Set(controlplane.HeaderSignature, sig)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAdminChangeSignFlow(t *testing.T) {
	hmacKey := []byte("test-hmac-key-for-admin-change-sign")
	roles := &stubRoleManager{bound: map[string]int{"bound-role": 2, "free-role": 0}}
	h, store, totp := setupChangeSignAdmin(t, hmacKey, roles)

	// 1. User create without signature -> 428 Precondition Required.
	createBody := `{"username":"alice","kind":"user","roles":["free-role"]}`
	rec := doAdminReq(t, h, http.MethodPost, "/admin/users", createBody, "", "")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("create user without sig = %d, want 428: %s", rec.Code, rec.Body.String())
	}
	var chal struct {
		Error    string `json:"error"`
		Domain   string `json:"domain"`
		ChangeID string `json:"changeId"`
		Command  string `json:"command"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chal); err != nil {
		t.Fatal(err)
	}
	if chal.Error != "signature_required" || chal.Domain != "iam" || chal.ChangeID == "" || !strings.Contains(chal.Command, chal.ChangeID) {
		t.Fatalf("unexpected challenge: %+v", chal)
	}

	// 2. Tampered payload with valid signature for original payload -> 403 Forbidden.
	intent, err := store.GetChange(t.Context(), chal.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	sig := intent.ID + "." + controlplane.SignHMAC(hmacKey, intent)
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

	// 6. Bound role PUT requires signature only (428 -> sign -> 200), without TOTP.
	roleBody := `{"enabled":true,"permissions":[]}`
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, "", "")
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
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, "", intent.ID+"."+controlplane.SignHMAC(hmacKey, intent))
	if rec.Code != http.StatusOK {
		t.Fatalf("bound role PUT with sig = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestAdminChangeSignUnavailableFailsClosed(t *testing.T) {
	h, _, _ := setupChangeSignAdmin(t, nil, &stubRoleManager{})
	rec := doAdminReq(t, h, http.MethodPost, "/admin/users", `{"username":"bob"}`, "", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("unavailable signing = %d, want 503: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "signature_unavailable") {
		t.Fatalf("expected signature_unavailable, got %s", rec.Body.String())
	}
}

func TestAdminBoundRoleUpdateUsesSignatureOnly(t *testing.T) {
	hmacKey := []byte("test-hmac-key-for-admin-change-sign")
	accStore := newAccounts(t)
	chgStore := &memAdminChangeStore{}
	key := make([]byte, 20)
	now := time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC)
	code := approval.TOTPCode(key, now.Unix()/30)
	guard := &testChangeGuard{store: chgStore, hmacKey: hmacKey}
	roles := &stubRoleManager{bound: map[string]int{"bound-role": 2, "free-role": 0}}
	h := httpserver.Server{
		Admin: httpserver.AdminPlaneConfig{Mount: func(e *gin.Engine, rt *httpserver.Runtime) {
			admin.Mount(e, rt, admin.Config{
				AdminAuth:   httpserver.Tokens{"admin": {Subject: "root", SystemRoles: []string{iam.RoleAdmin}}},
				Admin:       stubAdminAPI{},
				Directory:   accStore,
				APITokens:   accStore,
				Security:    accStore,
				Roles:       roles,
				ChangeGuard: guard,
				TOTP: &approval.TOTP{
					Lookup: func(context.Context, string) ([]byte, error) { return key, nil },
					Replay: &approval.MemoryReplay{},
					Now:    func() time.Time { return now },
				},
			})
		}},
	}.Handler()

	roleBody := `{"enabled":true,"permissions":[]}`

	// 1. Bound role PUT without signature and without TOTP returns 428.
	rec := doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, "", "")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("bound role PUT without sig = %d, want 428: %s", rec.Code, rec.Body.String())
	}
	var chal struct {
		ChangeID string `json:"changeId"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &chal); err != nil {
		t.Fatal(err)
	}
	intent, err := chgStore.GetChange(t.Context(), chal.ChangeID)
	if err != nil {
		t.Fatal(err)
	}
	sig := intent.ID + "." + controlplane.SignHMAC(hmacKey, intent)

	// 2. Bound role PUT with valid signature and NO TOTP succeeds with 200 OK.
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/bound-role", roleBody, "", sig)
	if rec.Code != http.StatusOK {
		t.Fatalf("bound role PUT with sig only = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	// 3. Unbound role PUT still requires TOTP (403 without TOTP, 200 with TOTP and no sig).
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/free-role", roleBody, "", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unbound role PUT without TOTP = %d, want 403: %s", rec.Code, rec.Body.String())
	}
	rec = doAdminReq(t, h, http.MethodPut, "/admin/roles/free-role", roleBody, code, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("unbound role PUT with TOTP = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}
