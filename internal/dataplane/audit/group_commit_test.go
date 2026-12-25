package audit

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Concurrent writers share fsyncs; the chain they produce stays valid and
// every Write that returned nil is in the file.
func TestChainedGroupCommit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	c, f, err := OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 64 {
		wg.Go(func() {
			if err := c.Write(t.Context(), Event{Tool: string(rune('a' + i%26))}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	_ = f.Close()
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	report, err := Verify(r)
	if err != nil || report.Records != 64 {
		t.Fatalf("verify = %+v, %v", report, err)
	}
	info, _ := os.Stat(path)
	if c.size != info.Size() || c.durableSize != info.Size() {
		t.Fatalf("tracked size %d/%d, file %d", c.size, c.durableSize, info.Size())
	}
	// Reopening resumes the chain.
	c2, f2, err := OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f2.Close()
	if err := c2.Write(t.Context(), Event{Tool: "t"}); err != nil {
		t.Fatal(err)
	}
}

// A failed write (closed file) fails closed and leaves the chain state at
// the last durable record.
func TestChainedFailedWriteKeepsChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	c, f, err := OpenChain(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Write(t.Context(), Event{Tool: "a"}); err != nil {
		t.Fatal(err)
	}
	seq, prev := c.seq, c.prev
	_ = f.Close()
	if err := c.Write(t.Context(), Event{Tool: "b"}); err == nil {
		t.Fatal("write to a closed file succeeded")
	}
	if c.seq != seq || c.prev != prev {
		t.Fatal("failed write advanced the chain")
	}
}
