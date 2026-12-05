package policy

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/open-policy-agent/opa/v1/bundle"
	"go.yaml.in/yaml/v3"
)

const (
	// bundleTimeout bounds one policy bundle download.
	bundleTimeout = 30 * time.Second
	// maxBundleBytes caps a policy bundle; maxSignatureBytes its detached
	// ML-DSA signature.
	maxBundleBytes    = 32 << 20
	maxSignatureBytes = 64 << 10
)

// LoadDirectory reads every non-test *.rego module and merges data.json and
// data.yaml documents from dir.
func LoadDirectory(dir string) (Source, error) { return LoadDirectoryWith(dir, nil) }

// DataDecoder decodes a data.yaml document into a map, keeping every key
// exactly. The gateway passes its shared configuration loader.
type DataDecoder func(raw []byte, target any) error

// LoadDirectoryWith is LoadDirectory with the YAML decoder to use for
// data.yaml (nil uses yaml.v3 directly).
func LoadDirectoryWith(dir string, decode DataDecoder) (Source, error) {
	src := Source{Modules: map[string]string{}, Data: map[string]any{}}
	if dir == "" {
		return src, nil
	}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		name := entry.Name()
		rel, _ := filepath.Rel(dir, path)
		switch {
		case strings.HasSuffix(name, "_test.rego"):
		case strings.HasSuffix(name, ".rego"):
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			src.Modules[filepath.ToSlash(rel)] = string(raw)
		case name == "data.json" || name == "data.yaml" || name == "data.yml":
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			var doc map[string]any
			if name == "data.json" {
				err = json.Unmarshal(raw, &doc)
			} else {
				if decode != nil {
					err = decode(raw, &doc)
				} else {
					err = yaml.Unmarshal(raw, &doc)
				}
			}
			if err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
			if err := mergeData(src.Data, doc); err != nil {
				return fmt.Errorf("%s: %w", rel, err)
			}
		}
		return nil
	})
	return src, err
}

func mergeData(dst, src map[string]any) error {
	for key, value := range src {
		existing, ok := dst[key]
		if !ok {
			dst[key] = value
			continue
		}
		a, aMap := existing.(map[string]any)
		b, bMap := value.(map[string]any)
		if !aMap || !bMap {
			return fmt.Errorf("data key %q is defined twice", key)
		}
		if err := mergeData(a, b); err != nil {
			return err
		}
	}
	return nil
}

// ReadBundle reads an OPA bundle tarball. With a public key the bundle must
// carry a valid signature; without one, unsigned bundles are refused.
func ReadBundle(r io.Reader, publicKeyPEM string) (Source, error) {
	if publicKeyPEM == "" {
		return Source{}, errors.New("policy bundles must be signed; configure a public key")
	}
	keys := map[string]*bundle.KeyConfig{"airlock": {Key: publicKeyPEM, Algorithm: "RS256"}}
	reader := bundle.NewCustomReader(bundle.NewTarballLoader(r)).
		WithBundleVerificationConfig(bundle.NewVerificationConfig(keys, "airlock", "", nil))
	b, err := reader.Read()
	if err != nil {
		return Source{}, fmt.Errorf("read policy bundle: %w", err)
	}
	src := Source{Modules: map[string]string{}, Data: b.Data, Revision: b.Manifest.Revision}
	for _, module := range b.Modules {
		if strings.HasSuffix(module.Path, "_test.rego") {
			continue
		}
		src.Modules[strings.TrimPrefix(module.Path, "/")] = string(module.Raw)
	}
	return src, nil
}

// BuildBundle writes a signed OPA bundle of src's directory.
func BuildBundle(w io.Writer, dir, privateKeyPEM, revision string, decode DataDecoder) error {
	src, err := LoadDirectoryWith(dir, decode)
	if err != nil {
		return err
	}
	b := bundle.Bundle{Data: src.Data, Manifest: bundle.Manifest{Revision: revision}}
	if b.Data == nil {
		b.Data = map[string]any{}
	}
	for _, name := range slices.Sorted(maps.Keys(src.Modules)) {
		b.Modules = append(
			b.Modules,
			bundle.ModuleFile{URL: "/" + name, Path: "/" + name, Raw: []byte(src.Modules[name])},
		)
	}
	b.Manifest.Init()
	if err := b.GenerateSignature(bundle.NewSigningConfig(privateKeyPEM, "RS256", ""), "airlock", false); err != nil {
		return fmt.Errorf("sign bundle: %w", err)
	}
	return bundle.NewWriter(w).Write(b)
}

// Loader keeps an Engine's active and shadow policies current. Failed reloads
// keep the previous policy, so a bad bundle never opens the gateway.
type Loader struct {
	Engine       *Engine
	Tools        func() []string
	Directory    string
	BundleURL    string
	PublicKeyPEM string
	// MLDSAPublicKey (base64), when set, requires a detached ML-DSA-65
	// signature at BundleURL + ".mldsa" in addition to OPA's signature.
	MLDSAPublicKey string
	ShadowDir      string
	// DecodeData reads data.yaml documents (nil uses yaml.v3).
	DecodeData    DataDecoder
	Poll          time.Duration
	Client        *http.Client
	Logger        *slog.Logger
	lastSignature string
	lastTools     string
	lastRemote    Source
	etag          string
}

// Load compiles the configured sources and installs them.
func (l *Loader) Load(ctx context.Context) error {
	src, err := LoadDirectoryWith(l.Directory, l.DecodeData)
	if err != nil {
		return err
	}
	if l.BundleURL != "" {
		remote, changed, err := l.fetch(ctx)
		if err != nil {
			return err
		}
		// A 304 only means the remote bundle is unchanged; the local directory
		// may still have changed, so always recompile with the cached bundle.
		if !changed {
			remote = l.lastRemote
		}
		l.lastRemote = remote
		maps.Copy(src.Modules, remote.Modules)
		if err := mergeData(src.Data, remote.Data); err != nil {
			return err
		}
	}
	tools := l.Tools()
	compiled, err := Compile(ctx, tools, src)
	if err != nil {
		return err
	}
	// The allow-list follows the capability snapshot, so a changed tool list
	// swaps the policy even when the policy version is unchanged.
	if joined := strings.Join(tools, "\n"); compiled.Version() != l.lastSignature || joined != l.lastTools {
		l.Engine.Swap(compiled)
		l.lastSignature, l.lastTools = compiled.Version(), joined
		l.Logger.Info("policy loaded", "version", compiled.Version())
	}
	return l.loadShadow(ctx)
}

func (l *Loader) loadShadow(ctx context.Context) error {
	if l.ShadowDir == "" {
		return nil
	}
	src, err := LoadDirectoryWith(l.ShadowDir, l.DecodeData)
	if err != nil {
		return err
	}
	compiled, err := Compile(ctx, l.Tools(), src)
	if err != nil {
		return err
	}
	l.Engine.SetShadow(compiled)
	return nil
}

func (l *Loader) fetch(ctx context.Context) (Source, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.BundleURL, nil)
	if err != nil {
		return Source{}, false, err
	}
	if l.etag != "" {
		req.Header.Set("If-None-Match", l.etag)
	}
	client := l.Client
	if client == nil {
		client = &http.Client{Timeout: bundleTimeout}
	}
	resp, err := client.Do(req)
	if err != nil {
		return Source{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotModified {
		return Source{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Source{}, false, fmt.Errorf("policy bundle returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleBytes))
	if err != nil {
		return Source{}, false, err
	}
	if l.MLDSAPublicKey != "" {
		signature, err := l.get(ctx, client, l.BundleURL+".mldsa")
		if err != nil {
			return Source{}, false, fmt.Errorf("fetch ML-DSA signature: %w", err)
		}
		if err := VerifyDetached(raw, string(signature), l.MLDSAPublicKey); err != nil {
			return Source{}, false, err
		}
	}
	src, err := ReadBundle(bytes.NewReader(raw), l.PublicKeyPEM)
	if err != nil {
		return Source{}, false, err
	}
	l.etag = resp.Header.Get("ETag")
	return src, true, nil
}

func (l *Loader) get(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxSignatureBytes))
}

// Run reloads on every poll interval until ctx ends.
func (l *Loader) Run(ctx context.Context) {
	if l.Poll <= 0 {
		return
	}
	ticker := time.NewTicker(l.Poll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := l.Load(ctx); err != nil {
				l.Logger.Warn("policy reload failed; keeping previous policy", "error", err)
			}
		}
	}
}
