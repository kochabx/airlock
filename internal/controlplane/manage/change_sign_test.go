package manage

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"testing"
	"time"

	brokercp "github.com/kochabx/airlock/internal/broker/controlplane"
)

type memChangeStore struct {
	items map[string]brokercp.ChangeIntent
}

func (m *memChangeStore) CreateChange(_ context.Context, intent brokercp.ChangeIntent) error {
	if m.items == nil {
		m.items = map[string]brokercp.ChangeIntent{}
	}
	m.items[intent.ID] = intent
	return nil
}

func (m *memChangeStore) GetChange(_ context.Context, id string) (brokercp.ChangeIntent, error) {
	it, ok := m.items[id]
	if !ok {
		return brokercp.ChangeIntent{}, brokercp.ErrSignatureInvalid
	}
	return it, nil
}

func (m *memChangeStore) ConsumeChange(_ context.Context, id string, now time.Time) (bool, error) {
	it, ok := m.items[id]
	if !ok || !it.ConsumedAt.IsZero() || now.After(it.ExpiresAt) {
		return false, nil
	}
	it.ConsumedAt = now
	m.items[id] = it
	return true, nil
}

func TestChangeGuardHMACAndReplay(t *testing.T) {
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	key, err := DeriveChangeSignHMACKey([]byte(strings.Repeat("a", 32)))
	if err != nil {
		t.Fatal(err)
	}
	store := &memChangeStore{}
	guard := &ChangeGuard{Store: store, HMACKey: key, Now: func() time.Time { return now }}
	body := []byte(`{"username":"alice","roles":["ops"]}`)

	chal, err := guard.Authorize(t.Context(), "iam", "user_create", "alice", "admin", body, "create alice", "")
	if !errors.Is(err, brokercp.ErrSignatureRequired) || chal == nil || !strings.HasPrefix(chal.ChangeID, "chg_") || !strings.HasPrefix(chal.Command, "airlock sign --id ") {
		t.Fatalf("expected ErrSignatureRequired, got chal=%+v err=%v", chal, err)
	}
	intent, _ := store.GetChange(t.Context(), chal.ChangeID)
	sig := chal.ChangeID + "." + brokercp.SignHMAC(key, intent)

	// Cross-domain replay must be rejected.
	if _, err := guard.Authorize(t.Context(), "catalog", "user_create", "alice", "admin", body, "create alice", sig); !errors.Is(err, brokercp.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on wrong domain, got %v", err)
	}
	// Tampered body must be rejected.
	if _, err := guard.Authorize(t.Context(), "iam", "user_create", "alice", "admin", []byte(`{"username":"alice","roles":["admin"]}`), "create alice", sig); !errors.Is(err, brokercp.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on tampered body, got %v", err)
	}
	// Wrong actor must be rejected.
	if _, err := guard.Authorize(t.Context(), "iam", "user_create", "alice", "other-admin", body, "create alice", sig); !errors.Is(err, brokercp.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on wrong actor, got %v", err)
	}
	// Valid signature succeeds once.
	if _, err := guard.Authorize(t.Context(), "iam", "user_create", "alice", "admin", body, "create alice", sig); err != nil {
		t.Fatalf("expected success, got %v", err)
	}
	// Replay must fail.
	if _, err := guard.Authorize(t.Context(), "iam", "user_create", "alice", "admin", body, "create alice", sig); !errors.Is(err, brokercp.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on replay, got %v", err)
	}
}

func TestChangeGuardEd25519AndExpiry(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	store := &memChangeStore{}
	guard := &ChangeGuard{Store: store, PublicKey: pub, Now: func() time.Time { return now }}
	body := []byte(`{"roles":["sre"]}`)

	chal, err := guard.Authorize(t.Context(), "catalog", "approve_tool", "k8s/pods_log", "admin", body, "approve k8s.pods_log", "")
	if !errors.Is(err, brokercp.ErrSignatureRequired) {
		t.Fatal(err)
	}
	intent, _ := store.GetChange(t.Context(), chal.ChangeID)
	sig := chal.ChangeID + "." + brokercp.SignEd25519(priv, intent)

	// Advance past TTL.
	now = now.Add(6 * time.Minute)
	if _, err := guard.Authorize(t.Context(), "catalog", "approve_tool", "k8s/pods_log", "admin", body, "approve k8s.pods_log", sig); !errors.Is(err, brokercp.ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid on expiry, got %v", err)
	}

	// Unconfigured guard fails closed.
	unconfigured := &ChangeGuard{}
	if _, err := unconfigured.Authorize(t.Context(), "catalog", "approve_tool", "k8s/pods_log", "admin", body, "approve k8s.pods_log", ""); !errors.Is(err, brokercp.ErrSignatureUnavailable) {
		t.Fatalf("expected ErrSignatureUnavailable, got %v", err)
	}
}
