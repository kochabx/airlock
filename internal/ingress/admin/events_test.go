package admin

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/iam"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func scanEventLines(body io.Reader) (<-chan string, <-chan error) {
	lines := make(chan string, 16)
	done := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		done <- sc.Err()
		close(lines)
	}()
	return lines, done
}

func TestPendingEventsStream(t *testing.T) {
	hub := &controlplane.PendingHub{}
	reviewers := Tokens{"alice": {Subject: "alice", SystemRoles: []string{iam.RoleApprover}}}
	srv := httptest.NewServer(HTTP{
		Agent:    Tokens{"agent-token": {Subject: "agent"}},
		Reviewer: reviewers,
		Server:   mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Audit:    &audit.JSONL{Writer: io.Discard},
		Pending:  hub,
	}.Handler())
	defer srv.Close()
	open := func(token string) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/events", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}

	if res := open("nobody"); res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("anonymous stream: %d", res.StatusCode)
	}
	res := open("alice")
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("stream: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}
	lines, scanErr := scanEventLines(res.Body)
	next := func() string {
		t.Helper()
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatalf("event stream ended early (scanner error: %v)", <-scanErr)
			}
			return l
		case <-time.After(3 * time.Second):
			t.Fatal("stream went quiet")
			return ""
		}
	}
	if l := next(); l != "retry: 3000" {
		t.Fatalf("first line %q", l)
	}
	next() // blank line ending the retry field

	// A burst coalesces into one event per kind, in a fixed order.
	hub.Publish(controlplane.PendingCapabilities)
	hub.Publish(controlplane.PendingCapabilities)
	hub.Publish(controlplane.PendingGrants)
	var got []string
	for len(got) < 6 {
		got = append(got, next())
	}
	want := []string{"event: pending", "data: grants", "", "event: pending", "data: capabilities", ""}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("events %q, want %q", got, want)
	}
}

func TestPendingEventsCapPerSubject(t *testing.T) {
	var s eventStreams
	for range eventsPerSubject {
		if !s.acquire("alice") {
			t.Fatal("refused below the cap")
		}
	}
	if s.acquire("alice") {
		t.Fatal("accepted above the cap")
	}
	if !s.acquire("bob") {
		t.Fatal("cap shared across subjects")
	}
	s.release("alice")
	if !s.acquire("alice") {
		t.Fatal("released slot not reusable")
	}
}

// A stream outlives the server's ReadTimeout (net/http lifts the read
// deadline once the request is read) and ends when the hub shuts down.
func TestPendingEventsOutliveReadTimeoutAndEndOnShutdown(t *testing.T) {
	hub := &controlplane.PendingHub{}
	srv := httptest.NewUnstartedServer(HTTP{
		Agent:    Tokens{"agent-token": {Subject: "agent"}},
		Reviewer: Tokens{"alice": {Subject: "alice", SystemRoles: []string{iam.RoleApprover}}},
		Server:   mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Audit:    &audit.JSONL{Writer: io.Discard},
		Pending:  hub,
	}.Handler())
	srv.Config.ReadTimeout = 100 * time.Millisecond
	srv.Start()
	defer srv.Close()

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/events", nil)
	req.Header.Set("Authorization", "Bearer alice")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines, scanErr := scanEventLines(res.Body)
	<-lines // retry
	<-lines

	time.Sleep(5 * srv.Config.ReadTimeout)
	hub.Publish(controlplane.PendingPlans)
	select {
	case l, ok := <-lines:
		if !ok || l != "event: pending" {
			t.Fatalf("stream ended or garbled past ReadTimeout: %q", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no event past ReadTimeout")
	}
	<-lines
	<-lines

	hub.Shutdown()
	select {
	case _, ok := <-lines:
		if ok {
			t.Fatal("stream kept writing after Shutdown")
		}
		if err := <-scanErr; err != nil {
			t.Fatalf("reading event stream during shutdown: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stream outlived Shutdown")
	}
}

func TestAdminStatusStream(t *testing.T) {
	srv := httptest.NewServer(HTTP{
		Agent:     Tokens{"agent-token": {Subject: "agent"}},
		AdminAuth: Tokens{"admin-token": {Subject: "admin", SystemRoles: []string{iam.RoleAdmin}}},
		Admin:     fakeAdmin{},
		Server:    mcp.NewServer(&mcp.Implementation{Name: "t", Version: "1"}, nil),
		Audit:     &audit.JSONL{Writer: io.Discard},
	}.Handler())
	defer srv.Close()

	// Legacy /admin/status/stream endpoint is removed.
	legacyReq, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/admin/status/stream", nil)
	legacyReq.Header.Set("Authorization", "Bearer admin-token")
	legacyRes, err := srv.Client().Do(legacyReq)
	if err != nil {
		t.Fatal(err)
	}
	legacyRes.Body.Close()
	if legacyRes.StatusCode != http.StatusNotFound {
		t.Fatalf("legacy status stream: %d, want 404", legacyRes.StatusCode)
	}

	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/events?topics=status", nil)
	req.Header.Set("Authorization", "Bearer admin-token")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/event-stream") {
		t.Fatalf("status stream: %d %q", res.StatusCode, res.Header.Get("Content-Type"))
	}

	lines, _ := scanEventLines(res.Body)
	next := func() string {
		t.Helper()
		select {
		case l, ok := <-lines:
			if !ok {
				t.Fatal("stream closed unexpectedly")
			}
			return l
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for status stream line")
			return ""
		}
	}
	if got := next(); !strings.HasPrefix(got, "retry: ") {
		t.Fatalf("expected retry line, got %q", got)
	}
	_ = next() // blank separator
	if got := next(); got != "event: status" {
		t.Fatalf("expected event: status, got %q", got)
	}
	if got := next(); !strings.HasPrefix(got, "data: ") || !strings.Contains(got, `"upstreams"`) {
		t.Fatalf("expected status JSON payload, got %q", got)
	}
}

func TestEventsDeniesReviewerOnMixedTopics(t *testing.T) {
	hub := &controlplane.PendingHub{}
	auth := Tokens{
		"reviewer-token": {Subject: "carol", SystemRoles: []string{iam.RoleApprover}},
	}
	srv := httptest.NewServer(HTTP{
		Pending:   hub,
		Reviewer:  auth,
		AdminAuth: auth,
		Admin:     &fakeAdmin{},
	}.Handler())
	defer srv.Close()

	for _, query := range []string{"?topics=pending,status", "?topics=pending,sync"} {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/events"+query, nil)
		req.Header.Set("Authorization", "Bearer reviewer-token")
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("%s: got %d, want 403", query, res.StatusCode)
		}
	}
}
