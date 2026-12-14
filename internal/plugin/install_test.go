package plugin

import (
	"archive/tar"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

const installManifest = `apiVersion: airlock/v1
metadata:
  name: bundle
  kind: Upstream
spec:
  upstream:
    transport: stdio
    image: ghcr.io/example/bundle:v1.0.0
    credential: PLUGIN_TOKEN
  requires: ["upstream", "secret:PLUGIN_TOKEN"]
`

func TestInstallDirectoryPublishesWithoutCredentials(t *testing.T) {
	source, destination := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(source, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"plugin.yaml": installManifest, "bin/backend": "#!/bin/sh\nexit 1\n"} {
		if err := os.WriteFile(filepath.Join(source, name), []byte(body), 0700); err != nil {
			t.Fatal(err)
		}
	}
	name, err := Install(t.Context(), destination, source, nil, nil)
	if err != nil || name != "bundle" {
		t.Fatalf("install got %q, %v", name, err)
	}
	command := filepath.Join(destination, "bundle", "bin", "backend")
	info, err := os.Stat(command)
	if err != nil || info.Mode().Perm()&0100 == 0 {
		t.Fatalf("bundled command is not executable: %v", err)
	}
	plugins, err := Discover(Settings{Directory: destination}, nil)
	if err != nil || len(plugins) != 0 {
		t.Fatalf("installed plugin should require enablement: %v", err)
	}
	cfg := Settings{
		Directory: destination, Enabled: []string{"bundle"},
		Grant: map[string]Grant{
			"bundle": {Capabilities: []string{"upstream", "secret:PLUGIN_TOKEN"}, Credentials: map[string]string{"PLUGIN_TOKEN": "INSTALL_TEST_TOKEN"}},
		},
	}
	t.Setenv("INSTALL_TEST_TOKEN", "fixture")
	plugins, err = Discover(cfg, nil)
	if err != nil || plugins[0].Spec.Upstream.Image != "ghcr.io/example/bundle:v1.0.0" {
		t.Fatalf("bundled executable did not resolve from installed directory: %v", err)
	}
	if _, err := Install(t.Context(), destination, source, nil, nil); err == nil {
		t.Fatal("duplicate install succeeded")
	}
}

func TestInstallArchiveRejectsTraversalAndRollsBack(t *testing.T) {
	for _, entry := range []string{"bin/backend", "../escape"} {
		t.Run(entry, func(t *testing.T) {
			destination := t.TempDir()
			archive := filepath.Join(t.TempDir(), "artifact.tar.gz")
			file, err := os.Create(archive)
			if err != nil {
				t.Fatal(err)
			}
			zip := gzip.NewWriter(file)
			stream := tar.NewWriter(zip)
			for _, artifact := range []struct{ name, body string }{{"plugin.yaml", installManifest}, {entry, "binary"}} {
				if err := stream.WriteHeader(&tar.Header{Name: artifact.name, Typeflag: tar.TypeReg, Mode: 0700, Size: int64(len(artifact.body))}); err != nil {
					t.Fatal(err)
				}
				if _, err := fmt.Fprint(stream, artifact.body); err != nil {
					t.Fatal(err)
				}
			}
			for _, closeFile := range []func() error{stream.Close, zip.Close, file.Close} {
				if err := closeFile(); err != nil {
					t.Fatal(err)
				}
			}
			name, err := Install(t.Context(), destination, archive, nil, nil)
			if entry == "bin/backend" {
				if err != nil || name != "bundle" {
					t.Fatalf("install got %q, %v", name, err)
				}
				return
			}
			if err == nil {
				t.Fatal("archive traversal succeeded")
			}
			entries, err := os.ReadDir(destination)
			if err != nil || len(entries) != 0 {
				t.Fatalf("failed install left files: %v, %v", entries, err)
			}
		})
	}
}
