package runner

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func startFakeStdioMCP(t *testing.T, rawToolsJSON string) (*StdioBridge, func()) {
	t.Helper()
	c2sR, c2sW := io.Pipe()
	s2cR, s2cW := io.Pipe()
	ring := NewStderrRing()
	done := make(chan struct{})

	go func() {
		defer close(done)
		defer func() { _ = s2cW.Close() }()
		sc := bufio.NewScanner(c2sR)
		for sc.Scan() {
			var req struct {
				ID     json.RawMessage `json:"id"`
				Method string          `json:"method"`
			}
			if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
				continue
			}
			if len(req.ID) == 0 || string(req.ID) == "null" {
				continue
			}
			var res string
			switch req.Method {
			case "initialize":
				res = `{"protocolVersion":"2025-03-26","capabilities":{"tools":{}},"serverInfo":{"name":"fake","version":"1.0"}}`
			case "tools/list":
				res = rawToolsJSON
			case "tools/call":
				res = `{"content":[{"type":"text","text":"ok"}]}`
			case "ping":
				res = `{}`
			default:
				res = `{}`
			}
			line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"result":%s}`+"\n", string(req.ID), res)
			_, _ = io.WriteString(s2cW, line)
		}
		if err := sc.Err(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
			t.Errorf("fake stdio mcp scanner: %v", err)
		}
	}()

	bridge := NewStdioBridge(c2sW, s2cR, ring)
	cleanup := func() {
		_ = bridge.Close()
		_ = c2sR.Close()
		<-done
	}
	return bridge, cleanup
}

func TestStdioBridgeStreamableHTTPAndBytePreservation(t *testing.T) {
	rawTools := `{"tools":[{"name":"echo","description":"Echo text","inputSchema":{"type":"object","properties":{"z":{"type":"string"},"a":{"type":"number"}}}}]}`
	bridge, cleanup := startFakeStdioMCP(t, rawTools)
	defer cleanup()

	srv := httptest.NewServer(bridge)
	defer srv.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "1.0"}, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             srv.URL,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if !bridge.Ready() {
		t.Fatal("expected bridge to be ready after initialize")
	}

	// Concurrent tool calls & list.
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			res, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Arguments: map[string]any{"a": 1}})
			if err != nil {
				t.Errorf("CallTool: %v", err)
				return
			}
			if len(res.Content) == 0 {
				t.Errorf("empty tool result")
			}
		})
	}
	wg.Wait()

	// Verify byte-for-byte preservation of tools/list result over raw HTTP POST.
	resp, err := http.Post(srv.URL, "application/json", strings.NewReader(`{"jsonrpc":"2.0","id":"raw-1","method":"tools/list"}`))
	if err != nil {
		t.Fatalf("POST tools/list: %v", err)
	}
	defer resp.Body.Close()
	var got struct {
		ID     string          `json:"id"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.ID != "raw-1" {
		t.Fatalf("id mismatch: %q", got.ID)
	}
	if !bytes.Equal(bytes.TrimSpace(got.Result), []byte(rawTools)) {
		t.Fatalf("result bytes altered:\n got: %s\nwant: %s", got.Result, rawTools)
	}
}

func TestStderrRingTruncationAndRateLimit(t *testing.T) {
	ring := NewStderrRing()
	frozen := time.Unix(1700000000, 0)
	ring.now = func() time.Time { return frozen }

	_, _ = fmt.Fprint(ring, "line1\n")
	_, _ = fmt.Fprint(ring, strings.Repeat("a", stderrMaxLine+100)+"\n")
	snap := ring.Snapshot(0)
	if len(snap.Lines) != 2 || snap.Truncated != 1 {
		t.Fatalf("unexpected snap: %+v", snap)
	}
	if len(snap.Lines[1].Line) != stderrMaxLine {
		t.Fatalf("expected truncated len %d, got %d", stderrMaxLine, len(snap.Lines[1].Line))
	}
	for i := range 200 {
		_, _ = fmt.Fprintf(ring, "flood-%d\n", i)
	}
	snap2 := ring.Snapshot(snap.Lines[1].Seq)
	if snap2.Dropped == 0 {
		t.Fatal("expected rate limiter to drop excess burst lines")
	}
}

func TestStderrRingRetainsOnlyPrefixUntilNewline(t *testing.T) {
	ring := NewStderrRing()
	for range 8 {
		_, _ = fmt.Fprint(ring, strings.Repeat("a", stderrMaxLine))
	}
	if len(ring.buf) > stderrMaxLine+1 || len(ring.Snapshot(0).Lines) != 0 {
		t.Fatal("partial line exceeded its buffer or was emitted prematurely")
	}
	_, _ = fmt.Fprint(ring, "\r\nnext\r\n")
	got := ring.Snapshot(0)
	if len(got.Lines) != 2 || got.Truncated != 1 || len(got.Lines[0].Line) != stderrMaxLine || got.Lines[1].Line != "next" {
		t.Fatalf("unexpected stderr snapshot: %+v", got)
	}
}
