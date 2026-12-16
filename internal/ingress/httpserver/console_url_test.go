package httpserver

import (
	"crypto/tls"
	"net/http/httptest"
	"testing"
)

func TestConsoleURL(t *testing.T) {
	plain := httptest.NewRequest("POST", "http://gw:8080/mcp", nil)
	proxied := httptest.NewRequest("POST", "http://gw.example/mcp", nil)
	proxied.RemoteAddr = "10.1.2.3:5555"
	proxied.Header.Set("X-Forwarded-Proto", "https")
	direct := httptest.NewRequest("POST", "https://gw:9443/mcp", nil)
	direct.TLS = &tls.ConnectionState{}
	odd := httptest.NewRequest("POST", "http://gw/mcp", nil)
	odd.Host = "evil.example/path"
	spoofed := httptest.NewRequest("POST", "http://gw:8080/mcp", nil)
	spoofed.RemoteAddr = "203.0.113.9:4000"
	spoofed.Header.Set("X-Forwarded-Proto", "https")
	spoofed.Header.Set("X-Forwarded-Host", "phish.example")
	viaProxy := httptest.NewRequest("POST", "http://gw:8080/mcp", nil)
	viaProxy.RemoteAddr = "10.0.0.5:4000"
	viaProxy.Header.Set("X-Forwarded-Proto", "https")
	viaProxy.Header.Set("X-Forwarded-Host", "gw.example")
	trust := NewProxyTrust([]string{"10.0.0.0/8"})
	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"plain", consoleURL(plain, trust), "http://gw:8080/ui/"},
		{"proxied", consoleURL(proxied, trust), "https://gw.example/ui/"},
		{"proxied untrusted", consoleURL(proxied, nil), "http://gw.example/ui/"},
		{"tls", consoleURL(direct, trust), "https://gw:9443/ui/"},
		{"bad host", consoleURL(odd, trust), ""},
		{"spoofed headers", consoleURL(spoofed, trust), "http://gw:8080/ui/"},
		{"forwarded host", consoleURL(viaProxy, trust), "https://gw.example/ui/"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}
