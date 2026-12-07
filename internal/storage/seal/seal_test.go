package seal

import (
	"encoding/base64"
	"strings"
	"testing"
)

func testSealer(t *testing.T) *Sealer {
	t.Helper()
	s, err := ParseEncryptionKey(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32))))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSealRoundTripBindsID(t *testing.T) {
	s := testSealer(t)
	stored, err := s.Seal("plan-1", []byte(`{"secret":true}`))
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(stored) || strings.Contains(stored, "secret") {
		t.Fatalf("not sealed: %q", stored)
	}
	plain, err := s.Open("plan-1", stored)
	if err != nil || string(plain) != `{"secret":true}` {
		t.Fatalf("open: %q %v", plain, err)
	}
	if _, err := s.Open("plan-2", stored); err == nil {
		t.Fatal("a sealed row opened under another id")
	}
	again, _ := s.Seal("plan-1", []byte(`{"secret":true}`))
	if again == stored {
		t.Fatal("sealing is deterministic")
	}
}

func TestParseEncryptionKeyRejectsShortKeys(t *testing.T) {
	if _, err := ParseEncryptionKey(base64.StdEncoding.EncodeToString([]byte("short"))); err == nil {
		t.Fatal("short key accepted")
	}
	if _, err := ParseEncryptionKey("not base64!"); err == nil {
		t.Fatal("invalid key accepted")
	}
}
