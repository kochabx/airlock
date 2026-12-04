package ingress

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestConsoleURL(t *testing.T) {
	plain := httptest.NewRequest("POST", "http://gw:8080/mcp", nil)
	proxied := httptest.NewRequest("POST", "http://gw.example/mcp", nil)
	proxied.Header.Set("X-Forwarded-Proto", "https")
	direct := httptest.NewRequest("POST", "https://gw:9443/mcp", nil)
	direct.TLS = &tls.ConnectionState{}
	odd := httptest.NewRequest("POST", "http://gw/mcp", nil)
	odd.Host = "evil.example/path"
	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"plain", consoleURL(plain), "http://gw:8080/ui/"},
		{"proxied", consoleURL(proxied), "https://gw.example/ui/"},
		{"tls", consoleURL(direct), "https://gw:9443/ui/"},
		{"bad host", consoleURL(odd), ""},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}
