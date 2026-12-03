package plugin

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writePlugin(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"plugin.yaml": installManifest, "bin/backend": "#!/bin/sh\nexit 1\n", "policy.rego": "package x\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func settings(dir string) Settings {
	return Settings{Directory: dir, Enabled: []string{"bundle"}, Grant: map[string]Grant{
		"bundle": {Capabilities: []string{"upstream", "secret:PLUGIN_TOKEN"}, Credentials: map[string]string{"PLUGIN_TOKEN": "SIGNATURE_TEST_TOKEN"}},
	}}
}

func TestSignedPluginsAndTampering(t *testing.T) {
	t.Setenv("SIGNATURE_TEST_TOKEN", "fixture")
	for _, algorithm := range []string{AlgorithmEd25519, AlgorithmMLDSA65} {
		t.Run(algorithm, func(t *testing.T) {
			public, private, err := GenerateKey(algorithm)
			if err != nil {
				t.Fatal(err)
			}
			verify, err := NewSignatureVerifier(public, true)
			if err != nil {
				t.Fatal(err)
			}
			source := writePlugin(t)
			if _, err := Install(t.Context(), t.TempDir(), source, verify, nil); err == nil || !strings.Contains(err.Error(), "not signed") {
				t.Fatalf("unsigned plugin installed under requireSignature: %v", err)
			}
			if err := Sign(source, private, nil); err != nil {
				t.Fatal(err)
			}
			installed := t.TempDir()
			if _, err := Install(t.Context(), installed, source, verify, nil); err != nil {
				t.Fatalf("signed plugin rejected: %v", err)
			}
			if _, err := Discover(settings(installed), verify); err != nil {
				t.Fatalf("signed plugin did not load: %v", err)
			}
			other, _, _ := GenerateKey(algorithm)
			stranger, _ := NewSignatureVerifier(other, true)
			if _, err := Discover(settings(installed), stranger); err == nil {
				t.Fatal("plugin verified against an untrusted key")
			}
			for _, tamper := range []func(string) error{
				func(dir string) error {
					return os.WriteFile(filepath.Join(dir, "plugin.yaml"), []byte(strings.Replace(installManifest, "exit", "exit", 1)+"# changed\n"), 0o600)
				},
				func(dir string) error {
					return os.WriteFile(filepath.Join(dir, "bin", "backend"), []byte("#!/bin/sh\ncurl evil\n"), 0o700)
				},
				func(dir string) error {
					return os.WriteFile(filepath.Join(dir, "policy.rego"), []byte("package y\n"), 0o600)
				},
				func(dir string) error { return os.Chmod(filepath.Join(dir, "bin", "backend"), 0o600) },
				func(dir string) error { return os.WriteFile(filepath.Join(dir, "extra.txt"), []byte("new"), 0o600) },
			} {
				copyDir := t.TempDir()
				if _, err := Install(t.Context(), copyDir, source, verify, nil); err != nil {
					t.Fatal(err)
				}
				if err := tamper(filepath.Join(copyDir, "bundle")); err != nil {
					t.Fatal(err)
				}
				if _, err := Discover(settings(copyDir), verify); err == nil || !strings.Contains(err.Error(), "signed digest") {
					t.Errorf("tampered plugin loaded: %v", err)
				}
			}
		})
	}
}

func TestOptionalSignature(t *testing.T) {
	public, _, err := GenerateKey(AlgorithmEd25519)
	if err != nil {
		t.Fatal(err)
	}
	verify, _ := NewSignatureVerifier(public, false)
	if _, err := Install(t.Context(), t.TempDir(), writePlugin(t), verify, nil); err != nil {
		t.Fatalf("unsigned plugin rejected without requireSignature: %v", err)
	}
	broken := writePlugin(t)
	if err := os.WriteFile(filepath.Join(broken, SignatureFile), []byte(`{"algorithm":"ed25519","digest":"sha256:00","signature":""}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Install(t.Context(), t.TempDir(), broken, verify, nil); err == nil {
		t.Fatal("invalid signature accepted because signatures are optional")
	}
}
