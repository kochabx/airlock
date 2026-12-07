package ingress

import (
	"bufio"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/audit"
	"github.com/kochabx/airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPendingEventsStream(t *testing.T) {
	hub := &broker.PendingHub{}
	reviewers := Tokens{"alice": {Subject: "alice", Roles: []string{broker.RoleApprover}}}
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
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	next := func() string {
		t.Helper()
		select {
		case l := <-lines:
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
	hub.Publish(broker.PendingExports)
	hub.Publish(broker.PendingExports)
	hub.Publish(broker.PendingGrants)
	var got []string
	for len(got) < 6 {
		got = append(got, next())
	}
	want := []string{"event: pending", "data: grants", "", "event: pending", "data: exports", ""}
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
	hub := &broker.PendingHub{}
	srv := httptest.NewUnstartedServer(HTTP{
		Agent:    Tokens{"agent-token": {Subject: "agent"}},
		Reviewer: Tokens{"alice": {Subject: "alice", Roles: []string{broker.RoleApprover}}},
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
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(res.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	<-lines // retry
	<-lines

	time.Sleep(5 * srv.Config.ReadTimeout)
	hub.Publish(broker.PendingPlans)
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
	case <-time.After(3 * time.Second):
		t.Fatal("stream outlived Shutdown")
	}
}
