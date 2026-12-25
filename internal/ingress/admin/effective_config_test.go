package admin_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/iam"
	cfg "github.com/kochabx/airlock/internal/controlplane"
)

func TestEffectiveConfigIsAdminOnlyAndAudited(t *testing.T) {
	const secret = "NEVER_RETURN_THIS_REFERENCE"
	static := cfg.Config{SecretKey: cfg.SecretFromEnv(secret)}
	effective := static
	effective.Limits.Global = 7
	var log bytes.Buffer
	h := HTTP{
		Admin: fakeAdmin{}, Audit: &audit.JSONL{Writer: &log},
		AdminAuth: Tokens{
			"admin":   {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}},
			"auditor": {Subject: "auditor", SystemRoles: []string{iam.RoleAuditor}},
		},
		EffectiveConfig: func() (any, error) { return cfg.ProjectEffective("version", static, effective) },
	}
	request := func(handler http.Handler, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/admin/config/effective", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := request(h.DataHandler(), "admin"); w.Code != http.StatusNotFound {
		t.Fatalf("data listener status = %d", w.Code)
	}
	management := h.ManagementHandler()
	if w := request(management, "auditor"); w.Code != http.StatusForbidden {
		t.Fatalf("auditor status = %d", w.Code)
	}
	w := request(management, "admin")
	body := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		strings.Contains(body, secret) || !strings.Contains(body, cfg.Redacted) || !strings.Contains(body, `"limits.global":"db"`) {
		t.Fatalf("effective config status = %d, redacted=%t, provenance=%t", w.Code,
			strings.Contains(body, cfg.Redacted), strings.Contains(body, `"limits.global":"db"`))
	}
	if strings.Count(log.String(), broker.AuditConfigEffectiveRead) != 1 || !strings.Contains(log.String(), `"principal":"admin"`) {
		t.Fatal("missing admin read audit event")
	}
}
