package app

import (
	"bytes"
	"context"
	"runtime/pprof"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// TestProgressRelay: a long-running downstream tool reports progress; the
// caller receives every update under its own token, redacted and stripped
// of control characters, and nothing leaks once the session ends.
func TestProgressRelay(t *testing.T) {
	_, path := writeConfig(t, `tools:
  - name: ops.slow_job
    description: A long job.
    upstream: ops
    tool: slow_job
    access: read
    scope: upstream
    inputSchema: {type: object, additionalProperties: false}
`)
	var mu sync.Mutex
	var updates []*mcp.ProgressNotificationParams
	options := &mcp.ClientOptions{ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
		mu.Lock()
		defer mu.Unlock()
		updates = append(updates, req.Params)
	}}
	func() {
		_, session, _ := startWith(t, path, options)
		params := &mcp.CallToolParams{Name: "ops.slow_job", Arguments: map[string]any{}}
		params.SetProgressToken("client-token-7")
		result, err := session.CallTool(t.Context(), params)
		if err != nil || result.IsError || !strings.Contains(text(result), "job done") {
			t.Fatalf("call failed: %v %s", err, text(result))
		}
		deadline := time.Now().Add(5 * time.Second)
		for {
			mu.Lock()
			n := len(updates)
			mu.Unlock()
			if n >= 3 || time.Now().After(deadline) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	mu.Lock()
	defer mu.Unlock()
	if len(updates) != 3 {
		t.Fatalf("got %d progress updates, want 3", len(updates))
	}
	for i, u := range updates {
		if u.ProgressToken != "client-token-7" || u.Total != 3 {
			t.Errorf("update %d not addressed to the caller's token: %+v", i, u)
		}
		for _, bad := range []string{"hunter2", "\x1b", "\u202e", "\n"} {
			if strings.Contains(u.Message, bad) {
				t.Errorf("update %d leaked %q: %q", i, bad, u.Message)
			}
		}
		if !strings.Contains(u.Message, "of 3") {
			t.Errorf("update %d lost its text: %q", i, u.Message)
		}
	}
}

// TestProgressLeakFree: once the relay's session and gateway are closed, no
// goroutine is left blocked forever.
func TestProgressLeakFree(t *testing.T) {
	t.Run("relay", TestProgressRelay) // its cleanup closes the session and gateway
	var profile bytes.Buffer
	if err := pprof.Lookup("goroutineleak").WriteTo(&profile, 1); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(profile.String(), "total 0") {
		t.Fatalf("goroutine leaks: %s", profile.String())
	}
}
