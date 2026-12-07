package plugin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker/netguard"
)

// Remote installation: an HTTPS .tar.gz or a pinned GitHub Release asset is
// downloaded (bounded, TLS 1.2+, https-only redirects) into a private
// temporary file and then goes through the same staging, signature check and
// policy compilation as a local archive. Nothing is cloned or built.

// FetchOptions tunes Fetch.
type FetchOptions struct {
	// SHA256 is the expected hex digest of the archive. A remote artifact
	// needs this or a configured signature verifier (fail closed).
	SHA256 string
	// Client overrides the HTTP client (tests); its TLS settings are kept.
	Client *http.Client
	// GitHubBase overrides https://github.com (tests, GitHub Enterprise).
	GitHubBase string
	// Timeout bounds the whole download (default 5 minutes).
	Timeout time.Duration
}

var (
	githubRepo = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9._-]{1,100})$`)
	githubTag  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	// floatingRefs are names that move; an install must name one release.
	floatingRefs = map[string]bool{
		"latest":  true,
		"main":    true,
		"master":  true,
		"head":    true,
		"trunk":   true,
		"develop": true,
		"dev":     true,
		"nightly": true,
		"edge":    true,
		"stable":  true,
	}
	hexDigest = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// IsRemote reports whether source names a remote artifact.
func IsRemote(source string) bool {
	return strings.HasPrefix(source, "https://") || strings.HasPrefix(source, "http://") ||
		strings.HasPrefix(source, "github:")
}

// ResolveRemote turns a remote source into the HTTPS URL to download.
// github:<owner>/<repo>@<tag> maps to the release asset <repo>.tar.gz of that
// tag; floating references such as latest or main are refused.
func ResolveRemote(source, githubBase string) (string, error) {
	if spec, ok := strings.CutPrefix(source, "github:"); ok {
		repo, tag, found := strings.Cut(spec, "@")
		m := githubRepo.FindStringSubmatch(repo)
		switch {
		case len(m) < 3 || strings.Contains(m[2], ".."):
			return "", fmt.Errorf("github source must be github:<owner>/<repo>@<tag>")
		case !found || tag == "":
			return "", fmt.Errorf("github source %q needs a pinned release tag (@v1.2.3)", source)
		case !githubTag.MatchString(tag) || strings.Contains(tag, ".."):
			return "", fmt.Errorf("invalid release tag %q", tag)
		case floatingRefs[strings.ToLower(tag)] || !strings.ContainsAny(tag, "0123456789"):
			return "", fmt.Errorf("release tag %q is not a fixed version; pin a tag such as v1.2.3", tag)
		}
		base := strings.TrimSuffix(githubBase, "/")
		if base == "" {
			base = "https://github.com"
		}
		return fmt.Sprintf("%s/%s/%s/releases/download/%s/%s.tar.gz", base, m[1], m[2], url.PathEscape(tag), m[2]), nil
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return "", fmt.Errorf("remote plugin source must be an https:// URL without credentials")
	}
	if !strings.HasSuffix(u.Path, ".tar.gz") {
		return "", fmt.Errorf("remote plugin source must be a .tar.gz archive")
	}
	return u.String(), nil
}

// Fetch downloads a remote artifact into a new private temporary directory
// and returns the archive path and a cleanup function. verified says whether
// a signature verifier is configured; without one, opts.SHA256 is required.
func Fetch(ctx context.Context, source string, verified bool, opts FetchOptions) (string, func(), error) {
	noop := func() {}
	if opts.SHA256 != "" && !hexDigest.MatchString(opts.SHA256) {
		return "", noop, errors.New("--sha256 must be 64 hex characters")
	}
	if !verified && opts.SHA256 == "" {
		return "", noop, errors.New(
			"remote plugins need plugins.publicKeyFile (signature) or --sha256; refusing an unverified download",
		)
	}
	target, err := ResolveRemote(source, opts.GitHubBase)
	if err != nil {
		return "", noop, err
	}
	client := remoteClient(opts.Client, target)
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return "", noop, err
	}
	req.Header.Set("Accept", "application/octet-stream")
	resp, err := client.Do(req)
	if err != nil {
		return "", noop, fmt.Errorf("download plugin: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", noop, fmt.Errorf("download plugin: %s", resp.Status)
	}
	if resp.ContentLength > maxArtifactBytes {
		return "", noop, errors.New("plugin artifact exceeds installation limits")
	}
	dir, err := os.MkdirTemp("", "airlock-plugin-")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "artifact.tar.gz")
	//nolint:gosec // G304: verified temp file path under plugin staging dir
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		cleanup()
		return "", noop, err
	}
	digest := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(file, digest), io.LimitReader(resp.Body, maxArtifactBytes+1))
	if err := errors.Join(copyErr, file.Close()); err != nil {
		cleanup()
		return "", noop, fmt.Errorf("download plugin: %w", err)
	}
	if n > maxArtifactBytes {
		cleanup()
		return "", noop, errors.New("plugin artifact exceeds installation limits")
	}
	if opts.SHA256 != "" {
		got := hex.EncodeToString(digest.Sum(nil))
		if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(opts.SHA256))) != 1 {
			cleanup()
			return "", noop, fmt.Errorf("plugin archive sha256 %s does not match --sha256", got)
		}
	}
	return path, cleanup, nil
}

// remoteClient enforces TLS 1.2+ and https-only redirects on top of base.
// The origin URL is the operator's choice and may be internal; any other
// host a redirect leads to is dialed through netguard, which checks the
// address actually connected to (no DNS-rebinding window).
func remoteClient(base *http.Client, origin string) *http.Client {
	var client http.Client
	if base != nil {
		client = *base
	}
	transport, ok := client.Transport.(*http.Transport)
	if ok {
		transport = transport.Clone()
	} else if client.Transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	if transport != nil {
		if transport.TLSClientConfig == nil {
			transport.TLSClientConfig = &tls.Config{}
		}
		transport.TLSClientConfig.MinVersion = max(transport.TLSClientConfig.MinVersion, tls.VersionTLS12)
		transport.Proxy = http.ProxyFromEnvironment
		trusted := map[string]bool{}
		if u, err := url.Parse(origin); err == nil && u.Host != "" {
			trusted[u.Hostname()] = true
			if proxy, err := http.ProxyFromEnvironment(&http.Request{URL: u}); err == nil && proxy != nil {
				trusted[proxy.Hostname()] = true
			}
		}
		plain := transport.DialContext
		if plain == nil {
			plain = (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext
		}
		guarded := netguard.GuardedDialContext(false)
		transport.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err == nil && trusted[host] {
				return plain(ctx, network, addr)
			}
			return guarded(ctx, network, addr)
		}
		client.Transport = transport
	}
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		if req.URL.Scheme != "https" {
			return errors.New("redirect to a non-https URL refused")
		}
		return nil
	}
	return &client
}

// Resolve prepares source for Install or Upgrade: local paths pass through,
// remote sources are downloaded and checked.
func Resolve(ctx context.Context, source string, verified bool, opts FetchOptions) (string, func(), error) {
	if !IsRemote(source) {
		if opts.SHA256 != "" {
			return localDigest(source, opts.SHA256)
		}
		return source, func() {}, nil
	}
	return Fetch(ctx, source, verified, opts)
}

// localDigest checks --sha256 against a local archive. It hashes a private
// copy and returns that copy, so the file installed is exactly the file
// checked even if the original is replaced meanwhile.
func localDigest(source, want string) (string, func(), error) {
	noop := func() {}
	if !hexDigest.MatchString(want) {
		return "", noop, errors.New("--sha256 must be 64 hex characters")
	}
	//nolint:gosec // G304: verified local plugin source path
	file, err := os.Open(source)
	if err != nil {
		return "", noop, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return "", noop, err
	}
	if !info.Mode().IsRegular() {
		return "", noop, errors.New("--sha256 applies to archives, not directories")
	}
	dir, err := os.MkdirTemp("", "airlock-plugin-")
	if err != nil {
		return "", noop, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	path := filepath.Join(dir, "artifact.tar.gz")
	//nolint:gosec // G304: verified temp file path under plugin staging dir
	copyFile, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		cleanup()
		return "", noop, err
	}
	digest := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(copyFile, digest), io.LimitReader(file, maxArtifactBytes+1))
	if err := errors.Join(copyErr, copyFile.Close()); err != nil {
		cleanup()
		return "", noop, err
	}
	if n > maxArtifactBytes {
		cleanup()
		return "", noop, errors.New("plugin artifact exceeds installation limits")
	}
	if got := hex.EncodeToString(digest.Sum(nil)); subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(want))) != 1 {
		cleanup()
		return "", noop, fmt.Errorf("plugin archive sha256 %s does not match --sha256", got)
	}
	return path, cleanup, nil
}
