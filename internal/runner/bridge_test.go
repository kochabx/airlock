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
			case "server/discover":
				line := fmt.Sprintf(`{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`+"\n", req.ID)
				_, _ = io.WriteString(s2cW, line)
				continue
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
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2026-07-28"})
	if err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer func() { _ = sess.Close() }()

	if got := sess.InitializeResult().ProtocolVersion; got != "2025-03-26" {
		t.Fatalf("negotiated protocol = %q, want the container's 2025-03-26", got)
	}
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

func TestStdioBridgeModernMCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	in, gatewayIn := io.Pipe()
	gatewayOut, out := io.Pipe()
	bridge := NewStdioBridge(gatewayIn, gatewayOut, nil)
	defer bridge.Close()

	child := mcp.NewServer(&mcp.Implementation{Name: "modern-container", Version: "1"}, &mcp.ServerOptions{
		SupportedProtocolVersions: []string{modernMCPVersion},
	})
	subscribed := make(chan struct{}, 1)
	child.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method == "initialize" {
				t.Error("modern container received legacy initialization")
			}
			if method == "subscriptions/listen" {
				select {
				case subscribed <- struct{}{}:
				default:
				}
			}
			return next(ctx, method, req)
		}
	})
	addTool := func(name string) {
		child.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				if token := req.Params.GetProgressToken(); token != nil {
					if err := req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: token, Progress: 1}); err != nil {
						return nil, err
					}
				}
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ok"}}}, nil
			})
	}
	addTool("echo")
	childSession, err := child.Connect(ctx, &mcp.IOTransport{Reader: in, Writer: out}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer childSession.Close()

	httpServer := httptest.NewServer(bridge)
	defer httpServer.Close()
	changed := make(chan struct{}, 1)
	progress := make(chan any, 1)
	client := mcp.NewClient(&mcp.Implementation{Name: "gateway", Version: "1"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			progress <- req.Params.ProgressToken
		},
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) {
			select {
			case changed <- struct{}{}:
			default:
			}
		},
	})
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: httpServer.URL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	if version := session.InitializeResult().ProtocolVersion; version != modernMCPVersion {
		t.Fatalf("negotiated %s, want %s", version, modernMCPVersion)
	}
	list, err := session.ListTools(ctx, nil)
	if err != nil || len(list.Tools) != 1 || list.Tools[0].Name != "echo" {
		t.Fatalf("tools/list: %v, %v", list, err)
	}
	result, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "echo", Meta: mcp.Meta{"progressToken": "caller-progress"}})
	if err != nil || result.IsError {
		t.Fatalf("tools/call: %v, %v", result, err)
	}
	select {
	case token := <-progress:
		if token != "caller-progress" {
			t.Fatalf("wrong progress token: %v", token)
		}
	case <-ctx.Done():
		t.Fatal("tool progress did not reach HTTP client")
	}
	started, cancelled := make(chan struct{}), make(chan struct{})
	child.AddTool(&mcp.Tool{Name: "slow", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			close(started)
			<-ctx.Done()
			close(cancelled)
			return nil, ctx.Err()
		})
	callCtx, cancelCall := context.WithCancel(ctx)
	defer cancelCall()
	go func() {
		_, _ = session.CallTool(callCtx, &mcp.CallToolParams{Name: "slow"})
	}()
	select {
	case <-started:
	case <-ctx.Done():
		t.Fatal("container did not receive tool call")
	}
	cancelCall()
	select {
	case <-cancelled:
	case <-ctx.Done():
		t.Fatal("HTTP cancellation did not reach container over stdio")
	}

	select {
	case <-subscribed:
	case <-ctx.Done():
		t.Fatal("container did not receive subscriptions/listen")
	}
	deadline := time.NewTicker(25 * time.Millisecond)
	defer deadline.Stop()
	for {
		addTool("updated")
		select {
		case <-changed:
			return
		case <-deadline.C:
		case <-ctx.Done():
			t.Fatal("tool change notification was not relayed")
		}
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
