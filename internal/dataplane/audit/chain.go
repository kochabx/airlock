package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"
)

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
	pending           *syncBatch
	syncing           bool
	failed            error
}

type syncBatch struct {
	maxSeq uint64
	done   bool
	err    error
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
	if c.failed != nil {
		return c.failed
	}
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
			if truncateErr := file.Truncate(c.size); truncateErr != nil {
				c.failed = errors.Join(err, truncateErr)
				return c.failed
			}
		}
		return err
	}
	c.size += int64(n)
	c.prev, c.seq = hash, seq
	if c.pending == nil {
		c.pending = &syncBatch{}
	}
	c.pending.maxSeq = seq
	return c.awaitSync(file, c.pending)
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

// awaitSync returns the outcome of the batch containing this write. Called
// with c.mu held. A failed fsync also discards the batch queued behind it.
func (c *Chained) awaitSync(file syncFile, mine *syncBatch) error {
	for !mine.done {
		if c.syncing {
			c.synced.Wait()
			continue
		}
		batch := c.pending
		c.pending = nil
		c.syncing = true
		size, prev := c.size, c.prev
		c.mu.Unlock()
		err := file.Sync()
		c.mu.Lock()
		c.syncing = false
		if err != nil {
			if truncateErr := file.Truncate(c.durableSize); truncateErr != nil {
				err = errors.Join(err, truncateErr)
				c.failed = err
			}
			c.size, c.prev, c.seq = c.durableSize, c.durablePrev, c.durableSeq
			if c.pending != nil {
				c.pending.err, c.pending.done = err, true
				c.pending = nil
			}
		} else {
			c.durableSize, c.durablePrev, c.durableSeq = size, prev, batch.maxSeq
		}
		batch.err, batch.done = err, true
		c.synced.Broadcast()
	}
	return mine.err
}

type syncFile interface {
	Sync() error
	Truncate(int64) error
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
		if err := json.Unmarshal(raw, &record, json.RejectUnknownMembers(true)); err != nil {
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
// apart from the redacted audit trail. Records are sealed with HPKE to an
