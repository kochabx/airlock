package policyops

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
)

func TestBundleServerProbes(t *testing.T) {
	h := BundleServer(filepath.Join(t.TempDir(), "missing"), filepath.Join(t.TempDir(), "key.pem"), "", slog.New(slog.DiscardHandler))
	for path, want := range map[string]int{"/healthz": http.StatusNoContent, "/readyz": http.StatusServiceUnavailable} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != want {
			t.Errorf("%s: %d, want %d", path, rec.Code, want)
		}
	}
}
