package audit

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/syslog"
	"net/url"
	"strings"

	"airlock/internal/broker"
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
type Chained struct {
	Writer io.Writer
	mu     sync.Mutex
	prev   string
	seq    uint64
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
	sum := sha256.New()
	fmt.Fprintf(sum, "%d\n%s\n", seq, prev)
	sum.Write(raw)
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// OpenChain opens (or creates) a chained audit file and resumes after its
// last valid record. A broken existing chain is an error: the gateway must
// not silently continue a tampered log.
func OpenChain(path string) (*Chained, *os.File, error) {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		file.Close()
		return nil, nil, err
	}
	report, err := Verify(file)
	if err != nil {
		file.Close()
		return nil, nil, fmt.Errorf("existing audit chain is invalid: %w", err)
	}
	return &Chained{Writer: file, prev: report.LastHash, seq: report.Records}, file, nil
}

func (c *Chained) Write(_ context.Context, event Event) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.prev == "" {
		c.prev = genesis
	}
	seq := c.seq + 1
	hash, err := chainHash(seq, c.prev, event)
	if err != nil {
		return err
	}
	line, err := json.Marshal(chainRecord{Seq: seq, Prev: c.prev, Hash: hash, Event: event}, json.Deterministic(true))
	if err != nil {
		return err
	}
	line = append(line, '\n')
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
type ClickHouse struct {
	URL      string
	Table    string
	User     string
	Password string
	Client   *http.Client
}

func (c ClickHouse) Write(ctx context.Context, event Event) error {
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
		client = &http.Client{Timeout: clickHouseTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse insert returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// Syslog forwards events to a SIEM as RFC 5424 syslog messages.
type Syslog struct {
	writer *syslog.Writer
}

// DialSyslog connects to "udp://host:514", "tcp://host:514" or "local".
func DialSyslog(target string) (*Syslog, error) {
	network, address := "", ""
	if target != "local" {
		var ok bool
		network, address, ok = cutScheme(target)
		if !ok {
			return nil, fmt.Errorf("invalid syslog target %q", target)
		}
	}
	w, err := syslog.Dial(network, address, syslog.LOG_INFO|syslog.LOG_AUTH, "airlock")
	if err != nil {
		return nil, err
	}
	return &Syslog{writer: w}, nil
}

func (s *Syslog) Write(_ context.Context, event Event) error {
	raw, err := json.Marshal(event)
	if err != nil {
		return err
	}
	return s.writer.Info(string(raw))
}

func (s *Syslog) Close() error { return s.writer.Close() }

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
