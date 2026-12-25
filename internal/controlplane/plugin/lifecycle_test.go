package plugin

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeVersion writes the test plugin with a version marker.
func writeVersion(t *testing.T, version string) string {
	t.Helper()
	dir := writePlugin(t)
	if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(version), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func installedVersion(t *testing.T, directory string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(directory, "bundle", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// pack builds a .tar.gz of a plugin directory.
func pack(t *testing.T, dir string) []byte {
	t.Helper()
	var out bytes.Buffer
	zip := gzip.NewWriter(&out)
	stream := tar.NewWriter(zip)
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		info, err := d.Info()
		if err != nil {
			return err
		}
		header, err := tar.FileInfoHeader(info, "")
		if err != nil {
			return err
		}
		header.Name = filepath.ToSlash(rel)
		if err := stream.WriteHeader(header); err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		body, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		_, err = stream.Write(body)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(stream.Close(), zip.Close()); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func leftovers(t *testing.T, directory string) []string {
	t.Helper()
	entries, _ := os.ReadDir(directory)
	var hidden []string
	for _, e := range entries {
		// Lock files persist by design (kernel locks, no stale state).
		if strings.HasPrefix(e.Name(), ".") && !strings.HasSuffix(e.Name(), ".lock") {
			hidden = append(hidden, e.Name())
		}
	}
	return hidden
}

func TestUninstallGuardsEnabledPlugins(t *testing.T) {
	directory := t.TempDir()
	if _, err := Install(t.Context(), directory, writeVersion(t, "v1"), nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(directory, "bundle", []string{"bundle"}, false); err == nil || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("enabled plugin uninstalled without --force: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "bundle")); err != nil {
		t.Fatal("refused uninstall removed files")
	}
	for _, bad := range []string{"../etc", "bundle/..", ""} {
		if err := Uninstall(directory, bad, nil, true); err == nil {
			t.Errorf("uninstall %q accepted", bad)
		}
	}
	// A concurrent install/upgrade holds the lock.
	root, err := os.OpenRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	unlock, err := lockPlugin(root, "bundle")
	if err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(directory, "bundle", nil, false); err == nil || !strings.Contains(err.Error(), "lock") {
		t.Fatalf("uninstall ignored the lock: %v", err)
	}
	unlock()
	_ = root.Close()
	if err := Uninstall(directory, "bundle", []string{"bundle"}, true); err != nil {
		t.Fatalf("forced uninstall: %v", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "bundle")); !errors.Is(err, fs.ErrNotExist) || len(leftovers(t, directory)) != 0 {
		t.Fatalf("plugin not removed cleanly: %v %v", err, leftovers(t, directory))
	}
	if err := Uninstall(directory, "bundle", nil, false); err == nil {
		t.Fatal("uninstall of a missing plugin succeeded")
	}
	// Offline reinstall after uninstall still works.
	if _, err := Install(t.Context(), directory, writeVersion(t, "v1"), nil, nil); err != nil {
		t.Fatalf("reinstall: %v", err)
	}
}

func TestUpgradeAtomicWithRollback(t *testing.T) {
	t.Setenv("SIGNATURE_TEST_TOKEN", "fixture")
	public, private, err := GenerateKey(AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	verify, _ := NewSignatureVerifier(public, true)
	signed := func(version string) string {
		dir := writeVersion(t, version)
		if err := Sign(dir, private, nil); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	directory := t.TempDir()
	if _, err := Upgrade(t.Context(), directory, signed("v1"), verify, nil); err == nil || !strings.Contains(err.Error(), "not installed") {
		t.Fatalf("upgrade of a missing plugin: %v", err)
	}
	if _, err := Install(t.Context(), directory, signed("v1"), verify, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(t.Context(), directory, signed("v2"), verify, nil); err == nil || !strings.Contains(err.Error(), "upgrade") {
		t.Fatalf("install over an installed plugin: %v", err)
	}

	// Tampered after signing: rejected during staging, v1 untouched.
	tampered := signed("v2")
	if err := os.WriteFile(filepath.Join(tampered, "VERSION"), []byte("evil"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Upgrade(t.Context(), directory, tampered, verify, nil); err == nil {
		t.Fatal("tampered upgrade accepted")
	}
	// Invalid manifest (signed): rejected during validation, v1 untouched.
	broken := writeVersion(t, "v2")
	_ = os.WriteFile(filepath.Join(broken, "plugin.yaml"), []byte(strings.Replace(installManifest, "transport: stdio", "transport: carrier-pigeon", 1)), 0o600)
	_ = Sign(broken, private, nil)
	if _, err := Upgrade(t.Context(), directory, broken, verify, nil); err == nil {
		t.Fatal("upgrade with an invalid manifest accepted")
	}
	// Failure after the old version was moved aside: rolled back.
	swap := upgradeSwap
	upgradeSwap = func(*os.Root, string, string) error { return errors.New("disk full") }
	_, err = Upgrade(t.Context(), directory, signed("v2"), verify, nil)
	upgradeSwap = swap
	if err == nil || !strings.Contains(err.Error(), "previous version restored") {
		t.Fatalf("swap failure: %v", err)
	}
	if v := installedVersion(t, directory); v != "v1" || len(leftovers(t, directory)) != 0 {
		t.Fatalf("after failed upgrades: version %q, leftovers %v", v, leftovers(t, directory))
	}

	if _, err := Upgrade(t.Context(), directory, signed("v2"), verify, nil); err != nil {
		t.Fatalf("upgrade: %v", err)
	}
	if v := installedVersion(t, directory); v != "v2" || len(leftovers(t, directory)) != 0 {
		t.Fatalf("after upgrade: version %q, leftovers %v", v, leftovers(t, directory))
	}
	if _, err := Discover(settings(directory), verify); err != nil {
		t.Fatalf("upgraded plugin does not load: %v", err)
	}
}

func TestResolveRemoteRefusesFloatingVersions(t *testing.T) {
	good := map[string]string{
		"github:acme/bundle@v1.2.0":      "https://github.com/acme/bundle/releases/download/v1.2.0/bundle.tar.gz",
		"github:acme/bundle@2024.06.1":   "https://github.com/acme/bundle/releases/download/2024.06.1/bundle.tar.gz",
		"https://x.example/p/b.tar.gz":   "https://x.example/p/b.tar.gz",
		"https://x.example/b.tar.gz?a=1": "https://x.example/b.tar.gz?a=1",
	}
	for source, want := range good {
		if got, err := ResolveRemote(source, ""); err != nil || got != want {
			t.Errorf("%s: %q %v", source, got, err)
		}
	}
	for _, source := range []string{
		"github:acme/bundle", "github:acme/bundle@", "github:acme/bundle@latest", "github:acme/bundle@main",
		"github:acme/bundle@MASTER", "github:acme/bundle@release", "github:acme/../x@v1", "github:acme/bundle@v1/../../x",
		"github:acme@v1", "http://x.example/b.tar.gz", "https://user:pw@x.example/b.tar.gz", "https://x.example/b.zip", "ftp://x/b.tar.gz",
	} {
		if got, err := ResolveRemote(source, ""); err == nil {
			t.Errorf("%s accepted as %s", source, got)
		}
	}
}

func TestRemoteInstallPinnedRelease(t *testing.T) {
	archive := pack(t, writeVersion(t, "v1.2.0"))
	sum := sha256.Sum256(archive)
	digest := hex.EncodeToString(sum[:])
	mux := http.NewServeMux()
	mux.HandleFunc("/acme/bundle/releases/download/v1.2.0/bundle.tar.gz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(archive) })
	mux.HandleFunc("/tampered.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		bad := bytes.Clone(archive)
		bad[len(bad)/2] ^= 0xff
		_, _ = w.Write(bad)
	})
	mux.HandleFunc("/huge.tar.gz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", "600000000")
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/downgrade.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/x.tar.gz", http.StatusFound)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	opts := FetchOptions{Client: server.Client(), GitHubBase: server.URL, SHA256: digest}

	path, cleanup, err := Resolve(t.Context(), "github:acme/bundle@v1.2.0", false, opts)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	if _, err := Install(t.Context(), directory, path, nil, nil); err != nil {
		t.Fatalf("install of a fetched release: %v", err)
	}
	cleanup()
	if _, err := os.Stat(path); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal("download not cleaned up")
	}
	if v := installedVersion(t, directory); v != "v1.2.0" {
		t.Fatalf("installed %q", v)
	}

	for name, run := range map[string]func() error{
		"no integrity check": func() error {
			_, _, err := Fetch(t.Context(), "github:acme/bundle@v1.2.0", false, FetchOptions{Client: server.Client(), GitHubBase: server.URL})
			return err
		},
		"floating tag": func() error {
			_, _, err := Fetch(t.Context(), "github:acme/bundle@latest", false, opts)
			return err
		},
		"tampered archive": func() error {
			_, _, err := Fetch(t.Context(), server.URL+"/tampered.tar.gz", false, opts)
			return err
		},
		"oversized archive": func() error {
			_, _, err := Fetch(t.Context(), server.URL+"/huge.tar.gz", false, opts)
			return err
		},
		"redirect to http": func() error {
			_, _, err := Fetch(t.Context(), server.URL+"/downgrade.tar.gz", false, opts)
			return err
		},
		"missing release": func() error {
			_, _, err := Fetch(t.Context(), "github:acme/bundle@v9.9.9", false, opts)
			return err
		},
		"bad digest format": func() error {
			_, _, err := Fetch(t.Context(), "github:acme/bundle@v1.2.0", false, FetchOptions{Client: server.Client(), GitHubBase: server.URL, SHA256: "abc"})
			return err
		},
	} {
		if err := run(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// With a signature verifier configured, a digest is optional, but the
	// signature check still runs on the fetched archive.
	public, _, _ := GenerateKey(AlgorithmEd25519)
	verify, _ := NewSignatureVerifier(public, true)
	path, cleanup, err = Resolve(t.Context(), "github:acme/bundle@v1.2.0", true, FetchOptions{Client: server.Client(), GitHubBase: server.URL})
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if _, err := Install(t.Context(), t.TempDir(), path, verify, nil); err == nil {
		t.Fatal("unsigned remote archive installed under requireSignature")
	}
}

func TestLocalSHA256AndClientTLS(t *testing.T) {
	archivePath := filepath.Join(t.TempDir(), "bundle.tar.gz")
	archive := pack(t, writeVersion(t, "v1"))
	if err := os.WriteFile(archivePath, archive, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(archive)
	if _, _, err := Resolve(t.Context(), archivePath, false, FetchOptions{SHA256: hex.EncodeToString(sum[:])}); err != nil {
		t.Fatalf("matching local digest: %v", err)
	}
	if _, _, err := Resolve(t.Context(), archivePath, false, FetchOptions{SHA256: strings.Repeat("0", 64)}); err == nil {
		t.Fatal("mismatching local digest accepted")
	}
	client := remoteClient(nil)
	if transport := client.Transport.(*http.Transport); transport.TLSClientConfig.MinVersion < tls.VersionTLS12 {
		t.Fatalf("remote client allows TLS below 1.2: %x", transport.TLSClientConfig.MinVersion)
	}
}

func TestPluginPolicyRejectsUnboundedCIDRExpansion(t *testing.T) {
	var p Loaded
	p.Metadata.Name = "fixture"
	p.PolicySource = `package airlock.plugin.fixture
allow if count(net.cidr_expand("192.0.2.0/30")) > 0
`
	if _, err := CompilePolicies(t.Context(), []Loaded{p}); err == nil {
		t.Fatal("CIDR expansion was accepted in a plugin policy")
	}
}
