package connector

import (
	"context"
	"errors"
	"fmt"
	"time"

	"airlock/internal/broker"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Session lifecycle: lazy connect, backoff between restarts, and teardown
// of a session whose transport broke.

func (s *MCP) connect(ctx context.Context) (*mcp.ClientSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped {
		return nil, errors.New("backend stopped")
	}
	if s.session != nil {
		return s.session, nil
	}
	if wait := time.Until(s.nextStart); wait > 0 {
		timer := time.NewTimer(wait)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	transport, err := s.transport()
	if err != nil {
		return nil, err
	}
	// A tools/list_changed notification invalidates the last pin check at once.
	client := mcp.NewClient(&mcp.Implementation{Name: "airlock", Version: "0.2.0"}, &mcp.ClientOptions{
		ProgressNotificationHandler: func(_ context.Context, req *mcp.ProgressNotificationClientRequest) {
			if report, ok := s.progress.Load(fmt.Sprint(req.Params.ProgressToken)); ok {
				report.(func(broker.Progress))(
					broker.Progress{
						Progress: req.Params.Progress,
						Total:    req.Params.Total,
						Message:  req.Params.Message,
					},
				)
			}
		},
		ToolListChangedHandler: s.toolsChanged,
	})
	if remote, ok := transport.(*mcp.StreamableClientTransport); ok {
		s.httpClient = remote.HTTPClient
	}
	session, err := client.Connect(ctx, transport, nil)
	if err != nil {
		s.closeIdle()
		s.delay()
		return nil, err
	}
	s.session = session
	if s.connected {
		// A rebuilt session usually means the server restarted, perhaps
		// upgraded: check its tools at once.
		s.verified.Store(0)
		s.Rescan()
	}
	s.connected = true
	if s.Discover != nil {
		go func() {
			_ = session.Wait()
			s.invalidate(session, errors.New("session closed"))
		}()
	}
	if local, ok := transport.(*mcp.CommandTransport); ok {
		s.process = local.Command.Process
	}
	return session, nil
}

// Rescan coalesces notifications, including those arriving during a scan.
func (s *MCP) Rescan() {
	s.workerOnce.Do(func() { go s.scanLoop() })
	select {
	case s.dirty <- struct{}{}:
	default:
	}
}

func (s *MCP) toolsChanged(context.Context, *mcp.ToolListChangedRequest) {
	s.verified.Store(0)
	s.Rescan()
}

func (s *MCP) scanLoop() {
	for {
		select {
		case <-s.scanCtx.Done():
			return
		case <-s.dirty:
		}
		for delay := backoffBase; s.scanCtx.Err() == nil; delay = min(2*delay, 30*time.Second) {
			ctx, cancel := context.WithTimeout(s.scanCtx, controlTimeout)
			err := s.scan(ctx)
			cancel()
			if err == nil {
				break
			}
			if s.Logger != nil {
				s.Logger.Warn("tool scan failed; retrying", "upstream", s.Name, "error", err)
			}
			select {
			case <-s.scanCtx.Done():
				return
			case <-s.dirty:
			case <-time.After(delay):
			}
		}
	}
}

func (s *MCP) scan(ctx context.Context) error {
	read := func() ([]broker.Descriptor, error) {
		session, err := s.connect(ctx)
		if err != nil {
			return nil, err
		}
		_, tools, err := s.readTools(ctx, session, s.Discover != nil)
		return tools, err
	}
	if s.Discover != nil {
		return s.Discover(ctx, read)
	}
	_, err := read()
	return err
}

func (s *MCP) delay() {
	s.failures = min(s.failures+1, 6)
	s.nextStart = time.Now().Add(backoffBase << (s.failures - 1))
}

func (s *MCP) Stop() error {
	if s.stopScan != nil {
		s.stopScan()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = true

	defer s.closeIdle()
	if s.session == nil {
		return nil
	}
	err := s.session.Close()
	if capture := s.stderr.Load(); capture != nil {
		capture.Flush()
	}
	s.session = nil
	return err
}

func (s *MCP) Health(ctx context.Context) error {
	session, err := s.connect(ctx)
	if err != nil {
		return err
	}
	err = session.Ping(ctx, nil)
	if err != nil && s.broken(err) {
		s.invalidate(session, err)
	}
	return err
}

// broken reports whether an error means the shared session is unusable. A
// JSON-RPC error is the downstream answering, and a timed-out HTTP request
// affects only that request; neither may tear down other callers' session.
// A stdio child that stops answering within the deadline is killed.
func (s *MCP) broken(err error) bool {
	var answered *jsonrpc.Error
	switch {
	case errors.As(err, &answered), errors.Is(err, context.Canceled):
		return false
	case errors.Is(err, context.DeadlineExceeded):
		return s.Settings.Transport != broker.TransportHTTP
	}
	return true
}

// jsonRPCTransportRejected is the SDK's code for a request the transport
// refused, such as an HTTP 5xx from the downstream.
const jsonRPCTransportRejected = -32005

// transportRejected reports a server-side failure (HTTP 5xx and similar).
// It counts against the circuit breaker but does not mean the session is
// gone, so it does not tear the session down.
func transportRejected(err error) bool {
	var answered *jsonrpc.Error
	return errors.As(err, &answered) && answered.Code == jsonRPCTransportRejected
}

func (s *MCP) invalidate(session *mcp.ClientSession, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.session != session {
		return
	}
	if errors.Is(err, context.DeadlineExceeded) && s.process != nil {
		_ = s.process.Kill()
	}
	_ = session.Close()
	if capture := s.stderr.Load(); capture != nil {
		capture.Flush()
	}
	s.session = nil
	s.process = nil
	s.closeIdle()
	s.delay()
	if !s.stopped && s.Discover != nil {
		s.Rescan()
	}
}
