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
	return loadDirectory(dir, decode, os.ReadFile)
}

func loadDirectory(dir string, decode DataDecoder, read func(string) ([]byte, error)) (Source, error) {
	src := Source{Modules: map[string]string{}, Data: map[string]any{}}
	if dir == "" {
		return src, nil
	}
	err := walkPolicyFiles(dir, func(path string) error {
		name := filepath.Base(path)
		rel, _ := filepath.Rel(dir, path)
		switch {
		case strings.HasSuffix(name, "_test.rego"):
		case strings.HasSuffix(name, ".rego"):
			//nolint:gosec // G304: operator-configured policy file path
			raw, err := read(path)
			if err != nil {
				return err
			}
			src.Modules[filepath.ToSlash(rel)] = string(raw)
		case name == "data.json" || name == "data.yaml" || name == "data.yml":
			//nolint:gosec // G304: operator-configured policy file path
			raw, err := read(path)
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

func walkPolicyFiles(dir string, visit func(string) error) error {
	if dir == "" {
		return nil
	}
	return filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if path != dir && strings.HasPrefix(entry.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		name := entry.Name()
		if (strings.HasSuffix(name, ".rego") && !strings.HasSuffix(name, "_test.rego")) ||
			name == "data.json" || name == "data.yaml" || name == "data.yml" {
			return visit(path)
		}
		return nil
	})
}

func (l *Loader) Files() []string {
	var files []string
	for _, directory := range []string{l.Directory, l.ShadowDir} {
		_ = walkPolicyFiles(directory, func(path string) error {
			files = append(files, path)
			return nil
		})
	}
	return files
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
	return BuildBundleFromSource(w, src, privateKeyPEM, revision)
}

// BuildBundleFromSource signs the same source snapshot used to identify the release.
func BuildBundleFromSource(w io.Writer, src Source, privateKeyPEM, revision string) error {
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

// Loader caches verified remote sources and compiles serving snapshots from
// the sources selected by the gateway.
type Loader struct {
	ReadFile     func(context.Context, string) ([]byte, error)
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
	Client       *http.Client

	// client is built once from Client, so each poll reuses its pool.
	clientOnce sync.Once
	client     *http.Client

	refreshMu    sync.Mutex
	cacheMu      sync.RWMutex
	compileMu    sync.Mutex
	lastRemote   Source
	lastRevision string
	bundleDigest string
	etag         string
	// lastInputs digests what the installed policy was compiled from, so a
	// poll that finds nothing changed reuses it instead of recompiling.
	lastInputs           string
	lastCompiled, lastSh *Compiled
}

// BundleCandidate holds verified sources for a generation awaiting publication.
type BundleCandidate struct {
	remote       Source
	etag, digest string
	changed      bool
}

// Refresh fetches and commits a bundle during synchronous startup.
func (l *Loader) Refresh(ctx context.Context) (bool, error) {
	l.refreshMu.Lock()
	defer l.refreshMu.Unlock()
	candidate, err := l.Fetch(ctx)
	if candidate == nil || err != nil {
		return false, err
	}
	l.Commit(candidate)
	return candidate.changed, nil
}

// Fetch reads and verifies the remote bundle without changing the committed source.
func (l *Loader) Fetch(ctx context.Context) (*BundleCandidate, error) {
	if l.BundleURL == "" {
		return nil, nil
	}
	l.cacheMu.RLock()
	previousETag, lastDigest, lastRevision := l.etag, l.bundleDigest, l.lastRevision
	l.cacheMu.RUnlock()
	remote, etag, changed, err := l.fetch(ctx, previousETag, lastDigest != "")
	if err != nil || !changed {
		return nil, err
	}
	if older(remote.Revision, lastRevision) {
		return nil, fmt.Errorf("policy bundle revision %q is older than the loaded %q: refusing a rollback", remote.Revision, lastRevision)
	}
	digest, err := digestInputs(nil, remote, nil, nil)
	if err != nil {
		return nil, err
	}
	return &BundleCandidate{remote: remote, etag: etag, digest: digest, changed: digest != lastDigest}, nil
}

// Commit publishes the verified source after its serving generation is installed.
func (l *Loader) Commit(candidate *BundleCandidate) {
	if candidate == nil {
		return
	}
	l.cacheMu.Lock()
	defer l.cacheMu.Unlock()
	l.lastRemote, l.lastRevision = candidate.remote, candidate.remote.Revision
	l.etag, l.bundleDigest = candidate.etag, candidate.digest
}

func (l *Loader) Revision() string {
	l.cacheMu.RLock()
	defer l.cacheMu.RUnlock()
	return l.revision()
}

func (l *Loader) CompileSnapshot(ctx context.Context, tools []string, options ...CompileOption) (*Compiled, *Compiled, string, error) {
	return l.CompileCandidate(ctx, nil, tools, options...)
}

func (l *Loader) CompileCandidate(
	ctx context.Context, candidate *BundleCandidate, tools []string, options ...CompileOption,
) (*Compiled, *Compiled, string, error) {
	l.cacheMu.RLock()
	remote, revision := l.lastRemote, l.revision()
	l.cacheMu.RUnlock()
	if candidate != nil {
		remote, revision = candidate.remote, bundleRevision(candidate.remote.Revision, candidate.digest)
	}
	l.compileMu.Lock()
	defer l.compileMu.Unlock()
	return l.compile(ctx, tools, options, remote, revision)
}

func (l *Loader) revision() string {
	return bundleRevision(l.lastRevision, l.bundleDigest)
}

func bundleRevision(revision, digest string) string {
	if revision == "" {
		return digest
	}
	return revision + "@" + digest
}

func (l *Loader) compile(ctx context.Context, tools []string, options []CompileOption, remote Source,
	revision string) (*Compiled, *Compiled, string, error) {
	read := os.ReadFile
	if l.ReadFile != nil {
		read = func(path string) ([]byte, error) { return l.ReadFile(ctx, path) }
	}
	src, err := loadDirectory(l.Directory, l.DecodeData, read)
	if err != nil {
		return nil, nil, revision, err
	}
	if l.BundleURL != "" {
		maps.Copy(src.Modules, remote.Modules)
		// Merge a deep copy: the cached bundle must never alias data that
		// a later reload mutates.
		data, err := cloneData(remote.Data)
		if err != nil {
			return nil, nil, revision, err
		}
		if err := mergeData(src.Data, data); err != nil {
			return nil, nil, revision, err
		}
	}
	var shadow *Source
	if l.ShadowDir != "" {
		loaded, err := loadDirectory(l.ShadowDir, l.DecodeData, read)
		if err != nil {
			return nil, nil, revision, err
		}
		shadow = &loaded
	}
	if l.ExtraModules != nil {
		extraEnforce, extraShadow, err := l.ExtraModules(ctx)
		if err != nil {
			return nil, nil, revision, err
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
	inputs, err := digestInputs(tools, src, shadow, options)
	if err != nil {
		return nil, nil, revision, err
	}
	if inputs == l.lastInputs && l.lastCompiled != nil {
		return l.lastCompiled, l.lastSh, revision, nil
	}
	active, err := Compile(ctx, tools, src, options...)
	if err != nil {
		return nil, nil, revision, err
	}
	var comparison *Compiled
	if shadow != nil {
		comparison, err = Compile(ctx, tools, *shadow, options...)
		if err != nil {
			return nil, nil, revision, err
		}
	}
	l.lastInputs, l.lastCompiled, l.lastSh = inputs, active, comparison
	return active, comparison, revision, nil
}

func digestInputs(tools []string, src Source, shadow *Source, options []CompileOption) (string, error) {
	cfg := compileConfig{defaultRequireApproval: true}
	for _, opt := range options {
		opt(&cfg)
	}
	var ids []string
	for _, guard := range cfg.registered {
		ids = append(ids, guard.ID())
	}
	raw, err := json.Marshal([]any{tools, src, shadow, cfg.overrides, ids, cfg.defaultRequireApproval}, json.Deterministic(true))
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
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
	client.CheckRedirect = netguard.NoRedirect
	return &client
}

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

func (l *Loader) fetch(ctx context.Context, etag string, cached bool) (Source, string, bool, error) {
	if u, err := url.Parse(l.BundleURL); err != nil || u.Scheme != "https" {
		return Source{}, "", false, errors.New("policy bundleUrl must be an https:// URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, l.BundleURL, nil)
	if err != nil {
		return Source{}, "", false, err
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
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
		if !cached {
			return Source{}, "", false, errors.New("policy bundle returned HTTP 304 before a verified bundle was loaded")
		}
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
