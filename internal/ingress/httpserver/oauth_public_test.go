package httpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker/iam"
)

type revokeOAuthFixture struct {
	iam.OAuthServer
	token, clientID string
}

func (f *revokeOAuthFixture) Revoke(_ context.Context, token, clientID string) error {
	f.token, f.clientID = token, clientID
	return nil
}

func TestOAuthRevokeRequiresFormAndDisablesCaching(t *testing.T) {
	o := &revokeOAuthFixture{}
	h := Server{Data: DataPlaneConfig{OAuth: o}}.DataHandler()
	for _, tc := range []struct {
		contentType string
		status      int
	}{
		{"application/json", http.StatusBadRequest},
		{"application/x-www-form-urlencoded; charset=UTF-8", http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader("token=fixture&client_id=client"))
		req.Header.Set("Content-Type", tc.contentType)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Pragma") != "no-cache" {
			t.Fatalf("%s returned %d with headers %v", tc.contentType, w.Code, w.Header())
		}
		if tc.status == http.StatusBadRequest && o.token != "" {
			t.Fatal("invalid request reached the revocation service")
		}
	}
	if o.token != "fixture" || o.clientID != "client" {
		t.Fatal("form fields did not reach the revocation service")
	}
}
