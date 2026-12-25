package admin

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type revocableAuth struct{ revoked atomic.Bool }

func (a *revocableAuth) Authenticate(_ context.Context, token string, _ map[string]string) (broker.Principal, error) {
	if token != "alice" || a.revoked.Load() {
		return broker.Principal{}, errors.New("unauthorized")
	}
	return broker.Principal{Subject: "alice", SystemRoles: []string{iam.RoleApprover}}, nil
}

// P1-05: a revoked credential ends an open stream at the next heartbeat.
func TestPendingEventsEndAfterRevocation(t *testing.T) {
	old := eventsHeartbeat
	eventsHeartbeat = 50 * time.Millisecond
	t.Cleanup(func() { eventsHeartbeat = old })
	auth := &revocableAuth{}
	srv := httptest.NewServer(HTTP{
		Agent: Tokens{"agent-token": {Subject: "agent"}}, Reviewer: auth,
		Server: mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Audit:  &audit.JSONL{Writer: io.Discard}, Pending: &controlplane.PendingHub{},
	}.Handler())
	defer srv.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/events", nil)
	req.Header.Set("Authorization", "Bearer alice")
	res, err := srv.Client().Do(req)
	if err != nil || res.StatusCode != http.StatusOK {
		t.Fatalf("open: %v %v", res, err)
	}
	defer res.Body.Close()
	auth.revoked.Store(true)
	done := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, res.Body); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("stream stayed open after revocation")
	}
}
