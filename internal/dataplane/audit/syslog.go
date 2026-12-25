package audit

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// Syslog forwards events to a SIEM as syslog messages. TCP connections get
// a write deadline, so a stalled collector cannot hang calls.
type Syslog struct {
	writer *syslog.Writer // udp and local
	tcp    *tcpSyslog
	// Reliable reports whether a write error is visible to the caller
	// (TCP, local socket); UDP loses messages silently.
	Reliable bool
}

// syslogWriteTimeout bounds one TCP syslog write.
const syslogWriteTimeout = 5 * time.Second

// DialSyslog connects to "udp://host:514", "tcp://host:514" or "local".
func DialSyslog(target string) (*Syslog, error) {
	if target == "local" {
		w, err := syslog.Dial("", "", syslog.LOG_INFO|syslog.LOG_AUTH, "airlock")
		if err != nil {
			return nil, err
		}
		return &Syslog{writer: w, Reliable: true}, nil
	}
	network, address, ok := cutScheme(target)
	if !ok {
		return nil, fmt.Errorf("invalid syslog target %q", target)
	}
	if network == "tcp" {
		host, _ := os.Hostname()
		t := &tcpSyslog{address: address, host: cmpHost(host), pid: os.Getpid(), writing: make(chan struct{}, 1)}
		if _, err := t.dial(context.Background()); err != nil {
			return nil, err
		}
		return &Syslog{tcp: t, Reliable: true}, nil
	}
	w, err := syslog.Dial(network, address, syslog.LOG_INFO|syslog.LOG_AUTH, "airlock")
	if err != nil {
		return nil, err
	}
	return &Syslog{writer: w}, nil
}

func (s *Syslog) Write(ctx context.Context, event Event) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	if s.tcp != nil {
		return s.tcp.write(ctx, raw)
	}
	return s.writer.Info(string(raw))
}

func (s *Syslog) Close() error {
	if s.tcp != nil {
		return s.tcp.close()
	}
	return s.writer.Close()
}

// tcpSyslog writes RFC 5424 messages with octet-counting framing (RFC 6587).
type tcpSyslog struct {
	address string
	host    string
	pid     int
	writing chan struct{}
	mu      sync.Mutex
	conn    net.Conn
	closed  bool
}

func (t *tcpSyslog) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil, net.ErrClosed
	}
	if t.conn != nil {
		conn := t.conn
		t.mu.Unlock()
		return conn, nil
	}
	t.mu.Unlock()

	dialer := net.Dialer{Timeout: syslogWriteTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", t.address)
	if err != nil {
		return nil, err
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		_ = conn.Close()
		return nil, net.ErrClosed
	}
	if t.conn != nil {
		_ = conn.Close()
		return t.conn, nil
	}
	t.conn = conn
	return conn, nil
}

func (t *tcpSyslog) write(ctx context.Context, msg []byte) error {
	select {
	case t.writing <- struct{}{}:
		defer func() { <-t.writing }()
	case <-ctx.Done():
		return ctx.Err()
	}
	// PRI 38 = facility auth (4) * 8 + severity info (6).
	frame := fmt.Sprintf("<38>1 %s %s airlock %d - - %s", time.Now().UTC().Format(time.RFC3339Nano), t.host, t.pid, msg)
	payload := fmt.Appendf(nil, "%d %s", len(frame), frame)
	for attempt := range 2 {
		conn, err := t.dial(ctx)
		if err != nil {
			return err
		}
		deadline := time.Now().Add(syslogWriteTimeout)
		if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
			deadline = cd
		}
		if err = conn.SetWriteDeadline(deadline); err == nil {
			var n int
			n, err = conn.Write(payload)
			if err == nil && n != len(payload) {
				err = io.ErrShortWrite
			}
		}
		if err == nil {
			return nil
		}
		_ = conn.Close()
		t.mu.Lock()
		if t.conn == conn {
			t.conn = nil
		}
		t.mu.Unlock()
		if attempt == 1 {
			return err
		}
	}
	return nil
}

func (t *tcpSyslog) close() error {
	t.mu.Lock()
	t.closed = true
	conn := t.conn
	t.conn = nil
	t.mu.Unlock()
	if conn == nil {
		return nil
	}
	return conn.Close()
}

func cmpHost(h string) string {
	if h == "" {
		return "-"
	}
	return h
}

func cutScheme(target string) (string, string, bool) {
	scheme, address, ok := strings.Cut(target, "://")
	if !ok || (scheme != "udp" && scheme != "tcp") || address == "" {
		return "", "", false
	}
	return scheme, address, true
}
