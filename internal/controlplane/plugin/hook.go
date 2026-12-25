package plugin

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/structpb"
)

type Hook struct {
	name    string
	points  []string
	dir     string
	cmd     *exec.Cmd
	done    chan struct{}
	conn    *grpc.ClientConn
	stderr  hookStderr
	waitErr error
	redact  *strings.Replacer

	closeOnce sync.Once
}

const (
	// hookStartTimeout bounds the handshake with a plugin hook process.
	hookStartTimeout = 5 * time.Second
	// hookCallTimeout bounds one hook call; hooks sit on every tool call.
	hookCallTimeout = 2 * time.Second
	// maxHookMessage caps a hook's reply.
	maxHookMessage = 64 << 10
	// hookStopGrace is how long a hook may take to exit after SIGTERM.
	hookStopGrace = 3 * time.Second
	maxHookStderr = 4096
)

func StartHook(ctx context.Context, p Loaded) (*Hook, error) {
	dir, err := os.MkdirTemp("", "mcp-hook-")
	if err != nil {
		return nil, err
	}
	socket := filepath.Join(dir, "hook.sock")
	settings := p.Spec.Hooks
	h := &Hook{
		name:   p.Metadata.Name,
		points: settings.Points,
		dir:    dir,
		//nolint:gosec,noctx // G204: operator-configured plugin hook command; long-lived subprocess
		cmd:  exec.Command(settings.Command, settings.Args...),
		done: make(chan struct{}),
	}
	h.cmd.Env = []string{"AIRLOCK_HOOK_SOCKET=" + socket}
	h.cmd.SysProcAttr = hookProcAttr()
	h.cmd.Stderr = &h.stderr
	h.cmd.WaitDelay = hookStopGrace
	var replacements []string
	for alias, value := range p.Secrets {
		if value != "" {
			replacements = append(replacements, value, "[redacted]")
		}
		h.cmd.Env = append(h.cmd.Env, alias+"="+value)
	}
	h.redact = strings.NewReplacer(replacements...)
	if err := h.cmd.Start(); err != nil {
		_ = os.RemoveAll(dir)
		return nil, err
	}
	go func() { h.waitErr = h.cmd.Wait(); close(h.done) }()
	h.conn, err = grpc.NewClient(
		"unix://"+socket,
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxHookMessage)),
	)
	if err != nil {
		h.Close()
		return nil, err
	}
	context, cancel := context.WithTimeout(ctx, hookStartTimeout)
	defer cancel()
	// A hook that exits during the handshake fails at once instead of
	// leaving WaitForReady to run out the whole timeout.
	go func() {
		select {
		case <-h.done:
			cancel()
		case <-context.Done():
		}
	}()
	var info structpb.Struct
	if err := h.conn.Invoke(context, hookMethodDescribe, &emptypb.Empty{}, &info, grpc.WaitForReady(true)); err != nil {
		select {
		case <-h.done:
			if h.waitErr != nil {
				err = errors.Join(err, h.waitErr)
			}
		default:
		}
		h.Close()
		return nil, h.rpcError("handshake", err)
	}
	if info.Fields["version"].GetStringValue() != "v1" {
		h.Close()
		return nil, errors.New("unsupported hook protocol version")
	}
	for _, point := range settings.Points {
		if !slices.ContainsFunc(
			info.Fields["points"].GetListValue().GetValues(),
			func(value *structpb.Value) bool { return value.GetStringValue() == point },
		) {
			h.Close()
			return nil, fmt.Errorf("hook %s did not advertise %s", h.name, point)
		}
	}
	return h, nil
}

// Close stops the hook process: SIGTERM first so it can flush, SIGKILL
// after a grace period. It is safe to call more than once.
func (h *Hook) Close() {
	h.closeOnce.Do(func() {
		if h.conn != nil {
			_ = h.conn.Close()
		}
		select {
		case <-h.done:
		default:
			_ = signalGroup(h.cmd.Process, syscall.SIGTERM)
			select {
			case <-h.done:
			case <-time.After(hookStopGrace):
				select {
				case <-h.done:
				default:
					_ = signalGroup(h.cmd.Process, syscall.SIGKILL)
					<-h.done
				}
			}
		}
		_ = os.RemoveAll(h.dir)
	})
}

func (h *Hook) PostCall(ctx context.Context, tool string, filtered map[string]any) error {
	if !slices.Contains(h.points, "post_call") {
		return nil
	}
	payload, err := structpb.NewStruct(map[string]any{"tool": tool, "result": filtered})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, hookCallTimeout)
	defer cancel()
	var result structpb.Struct
	if err := h.conn.Invoke(ctx, hookMethodPostCall, payload, &result); err != nil {
		return h.rpcError("post_call", err)
	}
	if !result.Fields["allow"].GetBoolValue() {
		return fmt.Errorf("post_call hook %s rejected response", h.name)
	}
	return nil
}

func (h *Hook) Write(ctx context.Context, event broker.AuditEvent) error {
	if !slices.Contains(h.points, "audit_sink") {
		return nil
	}
	data, err := json.Marshal(event)
	if err != nil {
		return err
	}
	var payload structpb.Struct
	if err := protojson.Unmarshal(data, &payload); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), hookCallTimeout)
	defer cancel()
	if err := h.conn.Invoke(ctx, hookMethodAuditSink, &payload, &emptypb.Empty{}); err != nil {
		return h.rpcError("audit_sink", err)
	}
	return nil
}

type hookStderr struct {
	mu   sync.Mutex
	data []byte
}

func (s *hookStderr) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = append(s.data, p[:min(len(p), maxHookStderr-len(s.data))]...)
	return len(p), nil
}

func (h *Hook) rpcError(operation string, err error) error {
	h.stderr.mu.Lock()
	detail := h.redact.Replace(strings.TrimSpace(string(h.stderr.data)))
	h.stderr.mu.Unlock()
	if detail == "" {
		return fmt.Errorf("%s hook %s failed: %w", operation, h.name, err)
	}
	return fmt.Errorf("%s hook %s failed (stderr: %q): %w", operation, h.name, detail, err)
}
