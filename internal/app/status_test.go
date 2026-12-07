package app

import (
	"io"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/ingress"
)

// TestStatusReportsCircuitAndDrift: status shows each downstream's health,
// an open circuit and a drift pause as they are.
func TestStatusReportsCircuitAndDrift(t *testing.T) {
	_, path := writeConfig(t, opsTools)
	gw, _, _ := start(t, path)
	status := gw.Status(t.Context())
	if len(status.Upstreams) != 1 || status.PolicyVersion == "" || status.ConfigVersion == "" {
		t.Fatalf("status %+v", status)
	}
	ops := status.Upstreams[0]
	if ops.Name != "ops" || ops.Transport != "stdio" || !ops.Healthy || ops.Circuit != "closed" || ops.DriftPaused {
		t.Fatalf("healthy server reported as %+v", ops)
	}
	source := gw.rt().downstreams["ops"]
	for range 10 {
		if ticket, err := source.Breaker().Allow(); err == nil {
			source.Breaker().Done(ticket, broker.CallFailed)
		}
	}
	source.PauseUpstream()
	ops = gw.Status(t.Context()).Upstreams[0]
	if ops.Circuit != "open" || !ops.DriftPaused {
		t.Fatalf("open circuit and drift pause not reported: %+v", ops)
	}

	// The admin route serves the same document.
	server := httptest.NewServer(ingress.HTTP{AdminAuth: ingress.Tokens{"admin": {Subject: "admin", Roles: []string{broker.RoleAdmin}}}, Admin: adminAPI{gw}, Server: gw.Server(nil).MCP}.Handler())
	defer server.Close()
	req := httptest.NewRequest("GET", server.URL+"/admin/status", nil)
	req.RequestURI = ""
	req.Header.Set("Authorization", "Bearer admin")
	resp, err := server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if body := string(raw); resp.StatusCode != 200 || !strings.Contains(body, `"driftPaused":true`) || !strings.Contains(body, `"circuit":"open"`) {
		t.Fatalf("admin status %d: %s", resp.StatusCode, body)
	}
}
