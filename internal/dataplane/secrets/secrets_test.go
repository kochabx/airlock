package secrets

import (
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/kochabx/airlock/internal/broker"
)

func TestEnvAndExec(t *testing.T) {
	t.Setenv("DB_PASS", "s3cret")
	dir := t.TempDir()
	helper := filepath.Join(dir, "helper.sh")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\necho '{\"values\":{\"access_key\":\"AK\",\"secret_key\":\"SK-'$AIRLOCK_SUBJECT'\"},\"expires\":\"2030-01-01T00:00:00Z\"}'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	b := &Broker{Env: map[string]string{"db": "DB_PASS"}, Exec: map[string][]string{"sts": {helper}}}
	p := broker.Principal{Subject: "alice", Roles: []string{"sre", "dba"}}
	lease, err := b.Lease(t.Context(), p, "env:db")
	if err != nil || lease.Values["value"] != "s3cret" {
		t.Fatalf("env lease: %v %v", lease, err)
	}
	if err := lease.Release(t.Context()); err != nil || len(lease.Values) != 0 {
		t.Fatal("lease values survived release")
	}
	lease, err = b.Lease(t.Context(), p, "exec:sts")
	if err != nil || lease.Values["secret_key"] != "SK-alice" || lease.Expires.Year() != 2030 {
		t.Fatalf("helper lease: %+v %v", lease, err)
	}
	// Undeclared variables never resolve, even when they exist.
	t.Setenv("UNDECLARED_SECRET", "x")
	t.Setenv("AIRLOCK_ENCRYPTION_KEY", "k")
	b.Env["gw"] = "AIRLOCK_ENCRYPTION_KEY"
	b.Env["held"] = "HELD_KEY"
	b.Reserved = []string{"HELD_KEY"}
	t.Setenv("HELD_KEY", "h")
	for _, bad := range []string{"env:UNDECLARED_SECRET", "env:DB_PASS", "env:gw", "env:held", "env:MISSING_VAR_X", "exec:nope", "vault:kv/x", "teleport:x", "impersonate", "vault-ssh:ssh/ops"} {
		if _, err := b.Lease(t.Context(), p, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestVaultDynamicAndKV(t *testing.T) {
	revoked := ""
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "root" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/v1/database/creds/readonly":
			_ = json.MarshalWrite(w, map[string]any{"lease_id": "database/creds/readonly/abc", "lease_duration": 300, "data": map[string]any{"username": "v-ro", "password": "p"}})
		case "/v1/kv/data/app":
			_ = json.MarshalWrite(w, map[string]any{"data": map[string]any{"data": map[string]any{"token": "t1", "other": "o"}, "metadata": map[string]any{"version": 1}}})
		case "/v1/sys/leases/revoke":
			var body map[string]string
			_ = json.UnmarshalRead(r.Body, &body)
			revoked = body["lease_id"]
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	b := &Broker{Vault: &Vault{Address: server.URL, Token: "root", Client: server.Client()}}
	p := broker.Principal{Subject: "alice"}
	lease, err := b.Lease(t.Context(), p, "vault:database/creds/readonly")
	if err != nil || lease.Values["password"] != "p" {
		t.Fatalf("dynamic secret: %v %v", lease, err)
	}
	if err := lease.Release(t.Context()); err != nil || revoked != "database/creds/readonly/abc" {
		t.Fatalf("dynamic lease not revoked: %v %q", err, revoked)
	}
	lease, err = b.Lease(t.Context(), p, "vault:kv/data/app#token")
	if err != nil || lease.Values["value"] != "t1" || lease.Values["other"] != "" {
		t.Fatalf("kv field: %v %v", lease.Values, err)
	}
	if _, err := b.Lease(t.Context(), p, "vault:kv/data/app#missing"); err == nil {
		t.Fatal("missing vault field became an empty credential")
	}
	for _, bad := range []string{"vault:kv/../sys/raw", "vault:kv/%2e%2e/sys", "vault:kv/x?list=true"} {
		if _, err := b.Lease(t.Context(), p, bad); err == nil {
			t.Errorf("vault path accepted: %s", bad)
		}
	}
	if _, err := NewVault("http://vault.example:8200", "t", ""); err == nil {
		t.Fatal("plain-http remote vault accepted")
	}
}
