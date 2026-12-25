package admin_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"runtime/pprof"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/approval"
	"github.com/kochabx/airlock/internal/dataplane/audit"

	"github.com/kochabx/airlock/internal/storage/memstore"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kochabx/airlock/internal/broker/iam"
)

func splitGateway(adminListen string) HTTP {
	return HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		Reviewer:  Tokens{"alice": {Subject: "alice", Roles: []string{"sre"}, SystemRoles: []string{iam.RoleApprover}}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{}, Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Plans: approval.Desk{Store: memstore.NewPlanStore(), TOTP: approval.InsecureAcceptAnyTOTP()}, Grants: fakeGrants{}, Audit: &audit.JSONL{Writer: io.Discard},
		Limits: RateLimits{Review: 1000, Admin: 1000}, UI: true, AdminListen: adminListen,
	}
}

func TestPlanesServeDisjointRoutes(t *testing.T) {
	g := splitGateway("")
	data, management, combined := g.DataHandler(), g.ManagementHandler(), g.Handler()
	managementRoutes := []struct{ token, method, path string }{
		{"admin-token", "GET", "/admin/status"}, {"admin-token", "GET", "/admin/snapshot"}, {"admin-token", "POST", "/admin/sync?wait=true"},
		{"alice", "GET", "/approvals"}, {"alice", "GET", "/grants"}, {"", "GET", "/ui/"},
	}
	for _, r := range managementRoutes {
		if w := send(data, r.token, r.method, r.path, ""); w.Code != http.StatusNotFound {
			t.Errorf("data plane %s %s: %d", r.method, r.path, w.Code)
		}
		if w := send(management, r.token, r.method, r.path, ""); w.Code != http.StatusOK {
			t.Errorf("management plane %s %s: %d", r.method, r.path, w.Code)
		}
		if w := send(combined, r.token, r.method, r.path, ""); w.Code != http.StatusOK {
			t.Errorf("shared port %s %s: %d", r.method, r.path, w.Code)
		}
	}
	for _, method := range []string{"GET", "POST", "DELETE"} {
		if w := send(management, "agent-token", method, "/mcp", ""); w.Code != http.StatusNotFound {
			t.Errorf("management plane %s /mcp: %d", method, w.Code)
		}
	}
	if w := send(data, "", "POST", "/mcp", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("data plane /mcp without token: %d", w.Code)
	}
	for _, h := range []http.Handler{data, management} {
		for _, probe := range []string{"/healthz", "/readyz"} {
			if w := send(h, "", "GET", probe, ""); w.Code != http.StatusOK {
				t.Errorf("%s: %d", probe, w.Code)
			}
		}
	}
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func status(t *testing.T, url, token string) int {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	resp.Body.Close()
	return resp.StatusCode
}

func TestSplitListenersShutDownTogether(t *testing.T) {
	dataAddr, adminAddr := freeAddr(t), freeAddr(t)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- splitGateway(adminAddr).Listen(ctx, dataAddr) }()
	deadline := time.Now().Add(5 * time.Second)
	for status(t, "http://"+dataAddr+"/healthz", "") != http.StatusOK || status(t, "http://"+adminAddr+"/healthz", "") != http.StatusOK {
		if time.Now().After(deadline) {
			t.Fatal("listeners did not start")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if got := status(t, "http://"+dataAddr+"/admin/status", "admin-token"); got != http.StatusNotFound {
		t.Errorf("data port /admin/status: %d", got)
	}
	if got := status(t, "http://"+adminAddr+"/admin/status", "admin-token"); got != http.StatusOK {
		t.Errorf("admin port /admin/status: %d", got)
	}
	if got := status(t, "http://"+adminAddr+"/mcp", "agent-token"); got != http.StatusNotFound {
		t.Errorf("admin port /mcp: %d", got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("listeners did not shut down")
	}
	for _, addr := range []string{dataAddr, adminAddr} {
		if status(t, "http://"+addr+"/healthz", "") != 0 {
			t.Errorf("%s still serving", addr)
		}
	}
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&profile, 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile.String(), "total 0") {
		t.Fatalf("goroutine leaks: %s", profile.String())
	}
}

func TestSplitListenerFailureStopsBoth(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	dataAddr := freeAddr(t)
	done := make(chan error, 1)
	go func() { done <- splitGateway(busy.Addr().String()).Listen(t.Context(), dataAddr) }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "address already in use") {
			t.Fatalf("admin bind failure: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("data plane kept running after the admin listener failed")
	}
	if status(t, "http://"+dataAddr+"/healthz", "") != 0 {
		t.Error("data plane still serving")
	}
}
