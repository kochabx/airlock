package netguard

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestBlockedAddr(t *testing.T) {
	for addr, want := range map[string]bool{
		"127.0.0.1": true, "10.1.2.3": true, "192.168.0.1": true, "172.16.0.1": true,
		"169.254.169.254": true, "100.100.100.200": true, "fd00:ec2::254": true,
		"0.1.2.3": true, "100.64.0.1": true, "64:ff9b::a00:1": true, "::1": true,
		"224.0.0.1": true, "::ffff:127.0.0.1": true, "0.0.0.0": true, "fe80::1": true,
		"8.8.8.8": false, "2001:4860:4860::8888": false,
	} {
		if got := BlockedAddr(netip.MustParseAddr(addr)); got != want {
			t.Errorf("BlockedAddr(%s) = %v, want %v", addr, got, want)
		}
	}
	if Blocked(netip.MustParseAddr("10.0.0.1"), true) || !Blocked(netip.MustParseAddr("169.254.169.254"), true) {
		t.Fatal("allowPrivate must admit private but never metadata")
	}
	if !BlockedAddr(netip.Addr{}) {
		t.Fatal("invalid address must be blocked")
	}
}

func TestGuardedDialRefusesLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, err := GuardedDialContext(false)(context.Background(), "tcp", srv.Listener.Addr().String())
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("err = %v, want ErrBlockedAddress", err)
	}
	conn, err := GuardedDialContext(true)(context.Background(), "tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_ = net.Conn(conn)
}

func TestNoRedirect(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("credential followed the redirect")
		}
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer src.Close()
	client := &http.Client{Transport: NewTransport(TransportOptions{}), CheckRedirect: NoRedirect}
	req, _ := http.NewRequest(http.MethodGet, src.URL, nil)
	req.Header.Set("Authorization", "Bearer x")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status = %d, want 302", resp.StatusCode)
	}
}

func TestValidateSecureURL(t *testing.T) {
	for raw, ok := range map[string]bool{
		"https://idp.example/token": true, "http://127.0.0.1:8080/t": true, "http://localhost/t": true,
		"http://idp.example/token": false, "ftp://x/y": false, "https:///x": false,
	} {
		if err := ValidateSecureURL(raw, true); (err == nil) != ok {
			t.Errorf("ValidateSecureURL(%q) = %v, want ok=%v", raw, err, ok)
		}
	}
	if ValidateSecureURL("http://127.0.0.1/t", false) == nil {
		t.Fatal("loopback http must be refused without allowLoopbackHTTP")
	}
}

func TestNewTransportTLSFloor(t *testing.T) {
	if tr := NewTransport(TransportOptions{}); tr.TLSClientConfig.MinVersion < 0x0303 {
		t.Fatal("TLS floor below 1.2")
	}
}
