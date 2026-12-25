package app

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kochabx/airlock/internal/app/policyops"
	"github.com/kochabx/airlock/internal/dataplane/audit"
	"github.com/kochabx/airlock/internal/controlplane"
	"github.com/kochabx/airlock/internal/dataplane/policy"
)

func TestReloadRemoteBundleViaReconciler(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "public.pem")
	if err := os.WriteFile(public, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle := func(revision, pkg string) []byte {
		t.Helper()
		module := "package " + pkg + "\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"reasons\": [\"bundle_test\"], \"obligations\": {}}\n"
		if err := os.WriteFile(filepath.Join(dir, "bundle.rego"), []byte(module), 0o600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := policy.BuildBundle(&output, dir, private, revision, nil); err != nil {
			t.Fatal(err)
		}
		return output.Bytes()
	}
	type response struct {
		etag string
		body []byte
	}
	var next atomic.Pointer[response]
	next.Store(&response{"r1", bundle("1", "airlock.custom.initial")})
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := next.Load()
		defer requests.Add(1)
		if r.Header.Get("If-None-Match") == current.etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", current.etag)
		_, _ = w.Write(current.body)
	}))
	defer server.Close()
	cfg := controlplane.Config{
		Storage: controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
		Policy:  controlplane.Policy{BundleURL: server.URL, PublicKeyFile: public},
	}
	gw, err := newGateway(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, slog.New(slog.DiscardHandler), server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()
	notify := func() error {
		_, _, err := (adminAPI{gw}).Sync(t.Context(), true)
		return err
	}
	initial := gw.Plane.Current()
	next.Store(&response{"r2", bundle("2", "airlock.custom.updated")})
	if _, err := gw.waitSync(t.Context(), gw.requestSync("file")); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 1 || gw.Policy.Version() != initial.Value.policy.Version() {
		t.Fatal("an unrelated file event fetched a remote bundle")
	}
	if err := notify(); err != nil {
		t.Fatal(err)
	}
	active := gw.Plane.Current()
	if active.Value.policy.Version() == initial.Value.policy.Version() ||
		!strings.HasPrefix(active.Value.revisions["bundle"], "2@") {
		t.Fatal("publication notification did not switch runtime and policy")
	}
	if err := notify(); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 || gw.Plane.Current().Version != active.Version {
		t.Fatal("HTTP 304 changed the active generation version")
	}
	active = gw.Plane.Current()
	next.Store(&response{"invalid", []byte("invalid bundle document")})
	if err := notify(); err == nil || gw.Plane.Current() != active {
		t.Fatalf("failed verification modified the active generation: %v", err)
	}
	next.Store(&response{"r3", bundle("3", "other.package")})
	if err := notify(); err == nil || gw.Plane.Current() != active {
		t.Fatalf("uncompilable bundle disturbed the active generation: %v", err)
	}
}

func TestBundlePublicationAutomaticallyReloadsGateway(t *testing.T) {
	dir := t.TempDir()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	private := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	public := filepath.Join(dir, "public.pem")
	if err := os.WriteFile(public, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}

	policyDir := filepath.Join(dir, "policy")
	if err := os.Mkdir(policyDir, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name string) {
		t.Helper()
		path := filepath.Join(policyDir, "policy.rego")
		data := []byte("package airlock.custom." + name + "\nimport rego.v1\ndecision := {\"decision\": \"allow\", \"reasons\": [], \"obligations\": {}}\n")
		if err := os.WriteFile(path+".next", data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".next", path); err != nil {
			t.Fatal(err)
		}
	}
	write("initial")
	logger := slog.New(slog.DiscardHandler)
	publisher := policyops.BundleServer(policyDir, private, "", logger)
	server := httptest.NewTLSServer(publisher)
	defer server.Close()
	cfg := controlplane.Config{
		Storage: controlplane.Storage{Path: filepath.Join(dir, "airlock.db")},
		Policy:  controlplane.Policy{BundleURL: server.URL + "/bundles/airlock.tar.gz", PublicKeyFile: public},
	}
	gw, err := newGateway(t.Context(), cfg, &audit.JSONL{Writer: io.Discard}, logger, server.Client())
	if err != nil {
		t.Fatal(err)
	}
	defer gw.Close()

	ctx, cancel := context.WithCancel(t.Context())
	stopped, notified := make(chan struct{}), make(chan error, 4)
	go func() {
		defer close(stopped)
		publisher.WatchPublications(ctx, func(ctx context.Context) error {
			_, _, err := (adminAPI{gw}).Sync(ctx, true)
			select {
			case notified <- err:
			case <-ctx.Done():
			}
			return err
		})
	}()
	defer func() { cancel(); <-stopped }()
	wait := func() {
		t.Helper()
		select {
		case err := <-notified:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("publisher did not notify the gateway")
		}
	}
	wait()
	version := gw.Policy.Version()
	write("updated")
	wait()
	if gw.Policy.Version() == version {
		t.Fatal("gateway kept the previous policy after automatic publication")
	}
}
