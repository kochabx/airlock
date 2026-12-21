package runner

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestReverseProxyAuthorization(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Received-Authorization", r.Header.Get("Authorization"))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	for _, tc := range []struct{ token, want string }{{"", ""}, {"bridge", "Bearer bridge"}} {
		proxy, err := newReverseProxy(target.URL, "", tc.token)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequest(http.MethodPost, "/mcp/demo", nil)
		req.Header.Set("Authorization", "Bearer runner-secret")
		w := httptest.NewRecorder()
		proxy.ServeHTTP(w, req)
		if w.Code != http.StatusNoContent || w.Header().Get("Received-Authorization") != tc.want {
			t.Errorf("unexpected authorization or status %d for bridge mode %t", w.Code, tc.token != "")
		}
	}
}
