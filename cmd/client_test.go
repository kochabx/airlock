package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

// TestAPIClientRejectsOversizedResponse: a reply at the cap is returned
// whole; one byte more is an explicit error, not a truncated body.
func TestAPIClientRejectsOversizedResponse(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		ok   bool
	}{
		{"at limit", maxAPIResponse, true},
		{"over limit", maxAPIResponse + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := bytes.Repeat([]byte("x"), tc.size)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }))
			defer server.Close()
			t.Setenv("AIRLOCK_TEST_TOKEN", "secret")
			cmd := &cobra.Command{}
			cmd.SetContext(t.Context())
			raw, err := (&apiClient{base: server.URL, tokenEnv: "AIRLOCK_TEST_TOKEN", role: "admin"}).call(cmd, http.MethodGet, "/x", nil)
			if tc.ok {
				if err != nil || len(raw) != tc.size {
					t.Fatalf("got %d bytes, err %v", len(raw), err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "exceeds") {
				t.Fatalf("oversized response not refused: %d bytes, err %v", len(raw), err)
			}
		})
	}
}
