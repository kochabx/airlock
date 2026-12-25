package approval

import (
	"context"
	"errors"
	"github.com/kochabx/airlock/internal/storage/redisstore"
	"strconv"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/kochabx/airlock/internal/broker"
	"github.com/redis/go-redis/v9"
)

// RFC 6238 Appendix B, SHA-1 secret "12345678901234567890", truncated to
// 6 digits.
func TestTOTPRFC6238Vectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "287082", 1111111109: "081804", 1111111111: "050471", 1234567890: "005924", 2000000000: "279037", 20000000000: "353130"} {
		if got := TOTPCode(key, unix/30); got != want {
			t.Errorf("T=%d: %s, want %s", unix, got, want)
		}
	}
}

func TestTOTPVerify(t *testing.T) {
	key := []byte("12345678901234567890")
	now := time.Unix(1764633600, 0)
	step := now.Unix() / 30
	newTOTP := func() *TOTP {
		return &TOTP{Lookup: func(_ context.Context, subject string) ([]byte, error) {
			return map[string][]byte{"alice": key}[subject], nil
		}, Replay: &MemoryReplay{}, Now: func() time.Time { return now }}
	}
	invalid := func(err error) bool { return errors.Is(err, broker.ErrTOTPInvalid) }

	v := newTOTP()
	if err := v.Verify(t.Context(), "alice", TOTPCode(key, step)); err != nil {
		t.Fatalf("valid code rejected: %v", err)
	}
	if err := v.Verify(t.Context(), "alice", TOTPCode(key, step)); !invalid(err) {
		t.Fatalf("replayed code accepted: %v", err)
	}
	if err := v.Verify(t.Context(), "alice", TOTPCode(key, step-1)); err != nil {
		t.Fatalf("previous step (clock skew) rejected: %v", err)
	}
	if err := v.Verify(t.Context(), "alice", TOTPCode(key, step-2)); !invalid(err) {
		t.Fatalf("expired code accepted: %v", err)
	}
	if err := v.Verify(t.Context(), "alice", "000000"); !invalid(err) && TOTPCode(key, step+1) != "000000" {
		t.Fatalf("wrong code accepted: %v", err)
	}
	for _, malformed := range []string{"", "12345", "abcdef", "1234567"} {
		if err := v.Verify(t.Context(), "alice", malformed); !invalid(err) {
			t.Errorf("malformed %q accepted: %v", malformed, err)
		}
	}
	if err := v.Verify(t.Context(), "bob", "123456"); !invalid(err) {
		t.Fatalf("missing enrollment accepted: %v", err)
	}
	other := newTOTP()
	other.Lookup = func(context.Context, string) ([]byte, error) {
		return []byte("abcdefghijabcdefghij"), nil
	}
	if err := other.Verify(t.Context(), "carol", TOTPCode(key, step)); !invalid(err) {
		t.Fatalf("another reviewer's code accepted: %v", err)
	}
	var none *TOTP
	if err := none.Verify(t.Context(), "anyone", ""); !invalid(err) {
		t.Fatalf("nil verifier must fail closed: %v", err)
	}
	if err := InsecureAcceptAnyTOTP().Verify(t.Context(), "anyone", ""); err != nil {
		t.Fatal(err)
	}
}

// TestTOTPReplaySharedAcrossReplicas: a code used on one replica is
// rejected on another that shares Redis.
func TestTOTPReplaySharedAcrossReplicas(t *testing.T) {
	server := miniredis.RunT(t)
	client := redis.NewClient(&redis.Options{Addr: server.Addr()})
	defer client.Close()
	key := []byte("12345678901234567890")
	now := time.Unix(1764633600, 0)
	replica := func() *TOTP {
		return &TOTP{Lookup: func(_ context.Context, subject string) ([]byte, error) {
			return map[string][]byte{"alice": key}[subject], nil
		}, Replay: redisstore.Replay{Client: client, Prefix: "airlock:"}, Now: func() time.Time { return now }}
	}
	code := TOTPCode(key, now.Unix()/30)
	if err := replica().Verify(t.Context(), "alice", code); err != nil {
		t.Fatal(err)
	}
	if err := replica().Verify(t.Context(), "alice", code); !errors.Is(err, broker.ErrTOTPInvalid) {
		t.Fatalf("code replayed on a second replica: %v", err)
	}
	if ttl := server.TTL("airlock:totp:alice:" + strconv.FormatInt(now.Unix()/30, 10)); ttl <= 0 || ttl > 2*time.Minute {
		t.Fatalf("replay key ttl %v", ttl)
	}
}
