package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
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
			//nolint:gosec // G304: operator-configured policy file path
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			src.Modules[filepath.ToSlash(rel)] = string(raw)
		case name == "data.json" || name == "data.yaml" || name == "data.yml":
			//nolint:gosec // G304: operator-configured policy file path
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
	DecodeData DataDecoder
	// ExtraModules supplies additional Rego modules (e.g. from DB governance store).
	ExtraModules func(context.Context) (enforce, shadow map[string]string, err error)
	Poll         time.Duration
	Client       *http.Client
	Logger       *slog.Logger

	// client is built once from Client, so each poll reuses its pool.
	clientOnce sync.Once
	client     *http.Client

	// mu serializes Load: the poll loop and Plane.OnSwap both reload.
	mu            sync.Mutex
	lastSignature string
	lastRemote    Source
	lastRevision  string
	etag          string
	// lastInputs digests what the installed policy was compiled from, so a
	// poll that finds nothing changed reuses it instead of recompiling.
	lastInputs           string
	lastCompiled, lastSh *Compiled
}

// Prepared is a compiled policy ready to install. Preparing changes
// nothing, so a reload can fail at this step and leave everything live.
type Prepared struct {
	compiled, shadow *Compiled
	inputs           string  // digest of the sources and tools
	remote           *Source // a newly fetched bundle, nil when unchanged
	etag             string
}

// Load compiles the configured sources for the current tools and installs
// them (the poll loop).
func (l *Loader) Load(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	p, err := l.prepare(ctx, l.Tools())
	if err != nil {
		return err
	}
	l.install(p)
	return nil
}

// Prepare compiles the configured sources for tools without installing
// anything.
func (l *Loader) Prepare(ctx context.Context, tools []string) (*Prepared, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.prepare(ctx, tools)
}

// Install activates a prepared policy; it cannot fail.
func (l *Loader) Install(p *Prepared) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.install(p)
}

func (l *Loader) prepare(ctx context.Context, tools []string) (*Prepared, error) {
	src, err := LoadDirectoryWith(l.Directory, l.DecodeData)
	if err != nil {
		return nil, err
	}
	p := &Prepared{}
	if l.BundleURL != "" {
		remote, etag, changed, err := l.fetch(ctx)
		if err != nil {
			return nil, err
		}
		// A 304 only means the remote bundle is unchanged; the local directory
		// may still have changed, so always recompile with the cached bundle.
		if !changed {
			remote = l.lastRemote
		} else {
			if older(remote.Revision, l.lastRevision) {
				return nil, fmt.Errorf("policy bundle revision %q is older than the loaded %q: refusing a rollback",
					remote.Revision, l.lastRevision)
			}
			p.remote, p.etag = &remote, etag
		}
		maps.Copy(src.Modules, remote.Modules)
		// Merge a deep copy: the cached bundle must never alias data that
		// a later reload mutates.
		data, err := cloneData(remote.Data)
		if err != nil {
			return nil, err
		}
		if err := mergeData(src.Data, data); err != nil {
			return nil, err
		}
	}
	var shadow *Source
	if l.ShadowDir != "" {
		loaded, err := LoadDirectoryWith(l.ShadowDir, l.DecodeData)
		if err != nil {
			return nil, err
		}
		shadow = &loaded
	}
	if l.ExtraModules != nil {
		extraEnforce, extraShadow, err := l.ExtraModules(ctx)
		if err != nil {
			return nil, err
		}
		if len(extraEnforce) > 0 {
			if src.Modules == nil {
				src.Modules = map[string]string{}
			}
			maps.Copy(src.Modules, extraEnforce)
		}
		if len(extraShadow) > 0 {
			if shadow == nil {
				shadow = &Source{Modules: map[string]string{}}
			}
			if shadow.Modules == nil {
				shadow.Modules = map[string]string{}
			}
			maps.Copy(shadow.Modules, extraShadow)
		}
	}
	if p.inputs, err = digestInputs(tools, src, shadow); err != nil {
		return nil, err
	}
	if p.inputs == l.lastInputs && l.lastCompiled != nil {
		// Unchanged directory and bundle (a 304): nothing to recompile.
		p.compiled, p.shadow = l.lastCompiled, l.lastSh
		return p, nil
	}
	if p.compiled, err = Compile(ctx, tools, src); err != nil {
		return nil, err
	}
	if shadow != nil {
		if p.shadow, err = Compile(ctx, tools, *shadow); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// digestInputs identifies everything a compile depends on.
func digestInputs(tools []string, src Source, shadow *Source) (string, error) {
	raw, err := json.Marshal([]any{tools, src.Modules, src.Data, shadow}, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func (l *Loader) install(p *Prepared) {
	l.lastInputs, l.lastCompiled, l.lastSh = p.inputs, p.compiled, p.shadow
	if p.remote != nil {
		l.lastRemote, l.lastRevision, l.etag = *p.remote, p.remote.Revision, p.etag
	}
	if p.compiled.Version() != l.lastSignature {
		l.Engine.Swap(p.compiled)
		l.lastSignature = p.compiled.Version()
		if l.Logger != nil {
			l.Logger.Info("policy loaded", "version", p.compiled.Version())
		}
	}
	l.Engine.SetShadow(p.shadow)
}

// older reports whether revision is older than last. Numeric revisions
// compare as numbers, others lexically; an empty revision never counts as
// older (unversioned bundles), but once versioned, dropping it is refused.
func older(revision, last string) bool {
	if last == "" {
		return false
	}
	if revision == "" {
		return true
	}
	a, errA := strconv.ParseUint(revision, 10, 64)
	b, errB := strconv.ParseUint(last, 10, 64)
	if errA == nil && errB == nil {
		return a < b
	}
	return revision < last
}

func cloneData(data map[string]any) (map[string]any, error) {
	if data == nil {
		return map[string]any{}, nil
	}
	raw, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	return out, json.Unmarshal(raw, &out)
}

// signatureURL is the detached ML-DSA signature next to the bundle: the
// path gains .mldsa, any query string stays as it is.
func signatureURL(bundleURL string) (string, error) {
	u, err := url.Parse(bundleURL)
	if err != nil {
		return "", err
	}
	u.Path += ".mldsa"
	if u.RawPath != "" {
		u.RawPath += ".mldsa"
	}
	return u.String(), nil
}

// bundleClient requires HTTPS with TLS 1.2 or later and refuses redirects
// to another scheme.
func bundleClient(base *http.Client) *http.Client {
	var client http.Client
	if base != nil {
		client = *base
	} else {
		client = http.Client{Timeout: bundleTimeout, Transport: netguard.NewTransport(netguard.TransportOptions{})}
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" || len(via) >= 3 {
			return errors.New("policy bundle redirect refused")
		}
		return nil
	}
	return &client
}

// fetch downloads the bundle unless the server reports it unchanged. The
// returned ETag is recorded only when the bundle is installed.
func (l *Loader) httpClient() *http.Client {
	l.clientOnce.Do(func() { l.client = bundleClient(l.Client) })
	return l.client
}

// Close releases the bundle client's idle connections.
func (l *Loader) Close() {
	l.clientOnce.Do(func() {})
	if l.client != nil {
		l.client.CloseIdleConnections()
	}
}

func (l *Loader) fetch(ctx context.Context) (Source, string, bool, error) {
	if u, err := url.Parse(l.BundleURL); err != nil || u.Scheme != "https" {
		return Source{}, "", false, errors.New("policy bundleUrl must be an https:// URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.BundleURL, nil)
	if err != nil {
		return Source{}, "", false, err
	}
	if l.etag != "" {
		req.Header.Set("If-None-Match", l.etag)
	}
	resp, err := l.httpClient().Do(req)
	if err != nil {
		return Source{}, "", false, err
	}
	defer resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version < tls.VersionTLS12 {
		return Source{}, "", false, errors.New("policy bundle must be served over TLS 1.2 or later")
	}
	if resp.StatusCode == http.StatusNotModified {
		return Source{}, "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return Source{}, "", false, fmt.Errorf("policy bundle returned HTTP %d", resp.StatusCode)
	}
	// Read one byte past the cap, so an oversized bundle is refused
	// instead of silently truncated.
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleBytes+1))
	if err != nil {
		return Source{}, "", false, err
	}
	if len(raw) > maxBundleBytes {
		return Source{}, "", false, fmt.Errorf("policy bundle is larger than %d bytes", maxBundleBytes)
	}
	if l.MLDSAPublicKey != "" {
		sigURL, err := signatureURL(l.BundleURL)
		if err != nil {
			return Source{}, "", false, err
		}
		signature, err := l.get(ctx, l.httpClient(), sigURL)
		if err != nil {
			return Source{}, "", false, fmt.Errorf("fetch ML-DSA signature: %w", err)
		}
		if err := VerifyDetached(raw, string(signature), l.MLDSAPublicKey); err != nil {
			return Source{}, "", false, err
		}
	}
	src, err := ReadBundle(bytes.NewReader(raw), l.PublicKeyPEM)
	if err != nil {
		return Source{}, "", false, err
	}
	return src, resp.Header.Get("ETag"), true, nil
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
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxSignatureBytes+1))
	if err == nil && len(raw) > maxSignatureBytes {
		return nil, errors.New("signature too large")
	}
	return raw, err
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
				if l.Logger != nil {
					l.Logger.Warn("policy reload failed; keeping previous policy", "error", err)
				}
			}
		}
	}
}
