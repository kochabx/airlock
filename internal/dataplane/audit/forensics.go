package audit

import (
	"context"
	"crypto/hpke"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker"
)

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
	line = append(line, '\n')
	n, err := f.Writer.Write(line)
	if err != nil {
		return err
	}
	if n != len(line) {
		return io.ErrShortWrite
	}
	if durable, ok := f.Writer.(interface{ Sync() error }); ok {
		return durable.Sync()
	}
	return nil
}

// ForensicsOpener caches a parsed HPKE private key for decrypting many
// forensic log lines without re-decoding the key on every line.
type ForensicsOpener struct {
	private hpke.PrivateKey
}

// NewForensicsOpener decodes a base64 forensics private key.
func NewForensicsOpener(privateKey string) (*ForensicsOpener, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(privateKey))
	if err != nil {
		return nil, errors.New("forensics private key must be base64")
	}
	defer clear(raw) // private key bytes, on every return path
	private, err := forensicsKEM().NewPrivateKey(raw)
	if err != nil {
		return nil, err
	}
	return &ForensicsOpener{private: private}, nil
}

// PeekForensicTraceID extracts the trace_id from a forensic JSONL record
// without performing HPKE decapsulation.
func PeekForensicTraceID(line []byte) (string, error) {
	var meta struct {
		TraceID string `json:"trace_id"`
	}
	if err := json.Unmarshal(line, &meta); err != nil {
		return "", err
	}
	return meta.TraceID, nil
}

// Open decrypts one forensic record line.
func (o *ForensicsOpener) Open(line []byte) (string, []byte, error) {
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
	plain, err := hpke.Open(o.private, hpke.HKDFSHA256(), hpke.AES256GCM(), forensicsInfo(record["trace_id"]), sealed)
	return record["trace_id"], plain, err
}

// OpenForensic decrypts one record line with the base64 private key.
func OpenForensic(privateKey string, line []byte) (string, []byte, error) {
	opener, err := NewForensicsOpener(privateKey)
	if err != nil {
		return "", nil, err
	}
	return opener.Open(line)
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
					broker.ReasonForensicsUnavailable,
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
					broker.ReasonForensicsUnavailable,
					"request requires forensic recording, which failed",
				)
			}
			return next(ctx, call)
		}
	}
}
