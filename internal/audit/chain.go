package audit

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net"
	"net/url"
	"regexp"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/broker/netguard"
	"net/http"
	"os"
	"sync"
	"time"
)

// clickHouseTimeout bounds one ClickHouse insert.
const clickHouseTimeout = 5 * time.Second

// Chained writes JSONL records that each carry the hash of the previous
// record, so deleting, reordering or editing any line breaks the chain from
// that line on. A crash between records leaves at most a truncated last line.
//
// On a file, Write returns only once its record is on disk. Concurrent
// writers share one fsync (group commit): the first to need a sync runs it
// for every record written so far, the others wait for it. A failed sync
// fails and truncates every record it covered or that followed it.
type Chained struct {
	Writer io.Writer
	mu     sync.Mutex
	synced *sync.Cond // signalled (on mu) when a sync ends
	prev   string
	seq    uint64

	// size is the file's length including unsynced records (read once,
	// then tracked); durable is the synced prefix: its length, chain head
	// and seq.
	sizeKnown         bool
	size, durableSize int64
	durablePrev       string
	durableSeq        uint64
	// written counts appended records; syncedThrough and failedThrough are
	// the last record a sync made durable or failed.
	written, syncedThrough, failedThrough uint64
	syncing                               bool
	syncErr                               error
}

type chainRecord struct {
	Seq   uint64 `json:"seq"`
	Prev  string `json:"prev_hash"`
	Hash  string `json:"hash"`
	Event Event  `json:"event"`
}

const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

func chainHash(seq uint64, prev string, event Event) (string, error) {
	raw, err := json.Marshal(event, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	return chainHashRaw(seq, prev, raw), nil
}

// chainHashRaw hashes a record over the event's deterministic encoding.
func chainHashRaw(seq uint64, prev string, raw []byte) string {
	sum := sha256.New()
	fmt.Fprintf(sum, "%d\n%s\n", seq, prev)
	sum.Write(raw)
	return hex.EncodeToString(sum.Sum(nil))
}

// chainLine is chainRecord with the event already encoded, so a write
// encodes each event once for both the hash and the line.
type chainLine struct {
	Seq   uint64         `json:"seq"`
	Prev  string         `json:"prev_hash"`
	Hash  string         `json:"hash"`
	Event jsontext.Value `json:"event"`
}

// OpenChain opens (or creates) a chained audit file and resumes after its
// last valid record. A broken existing chain is an error: the gateway must
// not silently continue a tampered log.
func OpenChain(path string) (*Chained, *os.File, error) {
	//nolint:gosec // G304: operator-configured audit log path
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, nil, err
	}
	if err := lockFile(file); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		_ = file.Close()
		return nil, nil, err
	}
	report, err := Verify(file)
	if err != nil {
		_ = file.Close()
		return nil, nil, fmt.Errorf("existing audit chain is invalid: %w", err)
	}
	return &Chained{Writer: file, prev: report.LastHash, seq: report.Records}, file, nil
}

func (c *Chained) Write(_ context.Context, event Event) error {
	// Encoding happens before the lock; only chaining is serialized.
	raw, err := json.Marshal(event, json.Deterministic(true))
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prev == "" {
		c.prev = genesis
	}
	seq := c.seq + 1
	hash := chainHashRaw(seq, c.prev, raw)
	line, err := json.Marshal(chainLine{Seq: seq, Prev: c.prev, Hash: hash, Event: raw})
	if err != nil {
		return err
	}
	line = append(line, '\n')
	file, isFile := c.Writer.(*os.File)
	if !isFile {
		n, err := c.Writer.Write(line)
		if err == nil && n != len(line) {
			err = io.ErrShortWrite
		}
		if err != nil {
			return err
		}
		c.prev, c.seq = hash, seq
		return nil
	}
	if err := c.loadSize(file); err != nil {
		return err
	}
	n, err := file.Write(line)
	if err == nil && n != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		if n > 0 {
			// Cut a partial record off, so the chain stays verifiable and
			// the next record continues from the last complete one.
			_ = file.Truncate(c.size)
		}
		return err
	}
	c.size += int64(n)
	c.prev, c.seq = hash, seq
	c.written++
	return c.awaitSync(file, c.written)
}

// loadSize reads the file's length once; afterwards it is tracked in
// memory instead of a stat per record.
func (c *Chained) loadSize(file *os.File) error {
	if c.synced == nil {
		c.synced = sync.NewCond(&c.mu)
	}
	if c.sizeKnown {
		return nil
	}
	info, err := file.Stat()
	if err != nil {
		return err
	}
	c.sizeKnown = true
	c.size, c.durableSize = info.Size(), info.Size()
	c.durablePrev, c.durableSeq = c.prev, c.seq
	return nil
}

// awaitSync returns once record mine is on disk, running the sync itself
// when none is in progress. Called with c.mu held.
func (c *Chained) awaitSync(file *os.File, mine uint64) error {
	for {
		switch {
		case mine <= c.syncedThrough:
			return nil
		case mine <= c.failedThrough:
			return c.syncErr
		case c.syncing:
			c.synced.Wait()
			continue
		}
		c.syncing = true
		through, size, prev, seq := c.written, c.size, c.prev, c.seq
		c.mu.Unlock()
		err := file.Sync()
		c.mu.Lock()
		c.syncing = false
		if err != nil {
			// Nothing after the durable prefix counts: cut it off and
			// fail every record written since, so the chain resumes from
			// the last record known to be on disk.
			_ = file.Truncate(c.durableSize)
			c.size, c.prev, c.seq = c.durableSize, c.durablePrev, c.durableSeq
			c.failedThrough, c.syncErr = c.written, err
		} else {
			c.syncedThrough = through
			c.durableSize, c.durablePrev, c.durableSeq = size, prev, seq
		}
		c.synced.Broadcast()
	}
}

// VerifyReport summarizes a verified chain.
type VerifyReport struct {
	Records  uint64
	LastHash string
}

// ChainError locates the first broken record.
type ChainError struct {
	Line   int
	Reason string
}

func (e *ChainError) Error() string { return fmt.Sprintf("line %d: %s", e.Line, e.Reason) }

// Verify checks every record of a chained audit log.
func Verify(r io.Reader) (VerifyReport, error) {
	report := VerifyReport{LastHash: genesis}
	scanner := NewLineScanner(r)
	line := 0
	for scanner.Scan() {
		line++
		raw := bytes.TrimSpace(scanner.Bytes())
		if len(raw) == 0 {
			continue
		}
		var record chainRecord
		if err := json.Unmarshal(raw, &record); err != nil {
			return report, &ChainError{Line: line, Reason: "record is not valid JSON"}
		}
		if record.Seq != report.Records+1 {
			return report, &ChainError{
				Line: line,
				Reason: fmt.Sprintf(
					"sequence %d follows %d (records missing or reordered)",
					record.Seq,
					report.Records,
				),
			}
		}
		if record.Prev != report.LastHash {
			return report, &ChainError{
				Line:   line,
				Reason: "previous hash does not match (a record was removed or altered)",
			}
		}
		expected, err := chainHash(record.Seq, record.Prev, record.Event)
		if err != nil || expected != record.Hash {
			return report, &ChainError{Line: line, Reason: "record hash does not match its content (record was edited)"}
		}
		report.Records, report.LastHash = record.Seq, record.Hash
	}
	return report, scanner.Err()
}

// Forensics stores raw call arguments for calls whose policy demands it,
// apart from the redacted audit trail. Records are sealed with HPKE to an
// ML-KEM-768 + X25519 public key: the gateway can write them but never read
// them back, and only the offline private key opens them.
type Forensics struct {
	Writer io.Writer
	public hpke.PublicKey
	mu     sync.Mutex
}

const forensicsAlg = "hpke-mlkem768x25519-hkdfsha256-aes256gcm"

func forensicsKEM() hpke.KEM { return hpke.MLKEM768X25519() }

// forensicsInfo binds a record to its trace, so a record moved to another
// trace no longer opens.
func forensicsInfo(traceID string) []byte { return []byte("airlock forensics v1\x00" + traceID) }

// GenerateForensicsKey returns a new key pair, base64 encoded.
func GenerateForensicsKey() (public, private string, err error) {
	key, err := forensicsKEM().GenerateKey()
	if err != nil {
		return "", "", err
	}
	privateBytes, err := key.Bytes()
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(
			key.PublicKey().Bytes(),
		), base64.StdEncoding.EncodeToString(
			privateBytes,
		), nil
}

// NewForensics seals records to a base64-encoded public key.
func NewForensics(w io.Writer, publicKey string) (*Forensics, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil {
		return nil, errors.New("forensics public key must be base64")
	}
	public, err := forensicsKEM().NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("forensics public key: %w", err)
	}
	return &Forensics{Writer: w, public: public}, nil
}

// Record seals one forensic record.
func (f *Forensics) Record(traceID string, payload any) error {
	plain, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	sealed, err := hpke.Seal(f.public, hpke.HKDFSHA256(), hpke.AES256GCM(), forensicsInfo(traceID), plain)
	clear(plain) // the raw arguments never outlive sealing
	if err != nil {
		return err
	}
	line, err := json.Marshal(
		map[string]string{
			"trace_id": traceID,
			"time":     time.Now().UTC().Format(time.RFC3339Nano),
			"alg":      forensicsAlg,
			"sealed":   base64.StdEncoding.EncodeToString(sealed),
		},
	)
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	_, err = f.Writer.Write(append(line, '\n'))
	return err
}

// OpenForensic decrypts one record line with the base64 private key.
func OpenForensic(privateKey string, line []byte) (string, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil {
		return "", nil, errors.New("forensics private key must be base64")
	}
	defer clear(raw) // private key bytes, on every return path
	private, err := forensicsKEM().NewPrivateKey(raw)
	if err != nil {
		return "", nil, err
	}
	var record map[string]string
	if err := json.Unmarshal(line, &record); err != nil {
		return "", nil, err
	}
	if record["alg"] != forensicsAlg {
		return record["trace_id"], nil, fmt.Errorf("unsupported forensic record algorithm %q", record["alg"])
	}
	sealed, err := base64.StdEncoding.DecodeString(record["sealed"])
	if err != nil {
		return record["trace_id"], nil, err
	}
	plain, err := hpke.Open(private, hpke.HKDFSHA256(), hpke.AES256GCM(), forensicsInfo(record["trace_id"]), sealed)
	return record["trace_id"], plain, err
}

// ClickHouse inserts redacted events over the ClickHouse HTTP interface.
// Writes are synchronous, so a failed insert fails the call closed.
type ClickHouse struct {
	URL      string
	Table    string
	User     string
	Password string
	Client   *http.Client
}

// clickHouseTable is a plain [database.]table identifier: the name goes
// into the INSERT statement, so nothing else is accepted.
var clickHouseTable = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63})?$`)

// clickHouseClient is shared by every sink without its own client, so
// inserts reuse keep-alive connections.
var clickHouseClient = &http.Client{
	Timeout: clickHouseTimeout,
	Transport: &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		MaxIdleConnsPerHost: 16,
		IdleConnTimeout:     90 * time.Second,
	},
	CheckRedirect: netguard.NoRedirect,
}

// NewClickHouse validates the endpoint and table name.
func NewClickHouse(rawURL, table, user, password string) (ClickHouse, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !loopbackHost(u.Hostname()))) {
		return ClickHouse{}, errors.New("audit.clickhouse.url must be https (http only for localhost)")
	}
	if !clickHouseTable.MatchString(table) {
		return ClickHouse{}, fmt.Errorf("audit.clickhouse.table %q is not a plain [database.]table name", table)
	}
	return ClickHouse{URL: strings.TrimRight(rawURL, "/"), Table: table, User: user, Password: password}, nil
}

func (c ClickHouse) Write(ctx context.Context, event Event) error {
	if !clickHouseTable.MatchString(c.Table) {
		return errors.New("invalid clickhouse table name")
	}
	row, err := json.Marshal(event)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		c.URL+"/?query="+urlQuery("INSERT INTO "+c.Table+" FORMAT JSONEachRow"),
		bytes.NewReader(row),
	)
	if err != nil {
		return err
	}
	if c.User != "" {
		req.SetBasicAuth(c.User, c.Password)
	}
	client := c.Client
	if client == nil {
		client = clickHouseClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// Drain (bounded) so the connection goes back to the pool.
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse insert returned HTTP %d", resp.StatusCode)
	}
	return nil
}

func loopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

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
		t := &tcpSyslog{address: address}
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
	mu      sync.Mutex
	conn    net.Conn
}

func (t *tcpSyslog) dial(ctx context.Context) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.Lock()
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
	if t.conn != nil {
		_ = conn.Close()
		return t.conn, nil
	}
	t.conn = conn
	return conn, nil
}

func (t *tcpSyslog) write(ctx context.Context, msg []byte) error {
	host, _ := os.Hostname()
	// PRI 38 = facility auth (4) * 8 + severity info (6).
	frame := fmt.Sprintf("<38>1 %s %s airlock %d - - %s", time.Now().UTC().Format(time.RFC3339Nano), cmpHost(host), os.Getpid(), msg)
	payload := fmt.Appendf(nil, "%d %s", len(frame), frame)
	for attempt := range 2 {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := t.dial(ctx); err != nil {
			return err
		}
		deadline := time.Now().Add(syslogWriteTimeout)
		if cd, ok := ctx.Deadline(); ok && cd.Before(deadline) {
			deadline = cd
		}
		t.mu.Lock()
		conn := t.conn
		if conn == nil {
			t.mu.Unlock()
			if attempt == 1 {
				return net.ErrClosed
			}
			continue
		}
		_ = conn.SetWriteDeadline(deadline)
		_, err := conn.Write(payload)
		if err == nil {
			t.mu.Unlock()
			return nil
		}
		_ = conn.Close()
		t.conn = nil
		t.mu.Unlock()
		if attempt == 1 {
			return err
		}
	}
	return nil
}

func (t *tcpSyslog) close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.conn == nil {
		return nil
	}
	err := t.conn.Close()
	t.conn = nil
	return err
}

func cmpHost(h string) string {
	if h == "" {
		return "-"
	}
	return h
}

func urlQuery(s string) string { return url.QueryEscape(s) }

func cutScheme(target string) (string, string, bool) {
	scheme, address, ok := strings.Cut(target, "://")
	if !ok || (scheme != "udp" && scheme != "tcp") || address == "" {
		return "", "", false
	}
	return scheme, address, true
}

// ForensicsMiddleware records raw arguments for calls whose policy demands
// it, before the call proceeds. Without a forensics store such calls fail closed.
func ForensicsMiddleware(f *Forensics) broker.Middleware {
	return func(next broker.Handler) broker.Handler {
		return func(ctx context.Context, call *broker.Call) (*broker.Result, error) {
			if !call.Decision.Obligations.RecordForensics {
				return next(ctx, call)
			}
			if f == nil {
				return nil, broker.Deny(
					broker.OutcomeRejected,
					"forensics_unavailable",
					"request requires forensic recording, which is not configured",
				)
			}
			record := map[string]any{
				"principal":      call.Principal,
				"tool":           call.Binding.Name,
				"args":           call.Args,
				"facts":          call.Facts,
				"plan_id":        call.PlanID,
				"policy_version": call.Decision.PolicyVersion,
			}
			if err := f.Record(call.TraceID, record); err != nil {
				return nil, broker.Deny(
					broker.OutcomeRejected,
					"forensics_unavailable",
					"request requires forensic recording, which failed",
				)
			}
			return next(ctx, call)
		}
	}
}
