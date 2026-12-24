package runner

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"runtime"
	"strings"

	"github.com/kochabx/airlock/internal/broker/controlplane"
	"github.com/kochabx/airlock/internal/broker/netguard"
)

type dockerAuthEntry struct {
	Auth     string `json:"auth"`
	Username string `json:"username"`
	Password string `json:"password"`
}

type dockerAuthConfig struct {
	Auths map[string]dockerAuthEntry `json:"auths"`
}

func parseDockerConfigJSON(raw []byte) dockerAuthConfig {
	var cfg dockerAuthConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return dockerAuthConfig{}
	}
	return cfg
}

func (c dockerAuthConfig) credentialsFor(registry string) (string, string, bool) {
	candidates := []string{registry, "https://" + registry}
	if registry == "registry-1.docker.io" {
		candidates = append(candidates, "https://index.docker.io/v1/", "index.docker.io", "docker.io", "https://docker.io")
	}
	for _, k := range candidates {
		entry, ok := c.Auths[k]
		if !ok {
			continue
		}
		if entry.Username != "" || entry.Password != "" {
			return entry.Username, entry.Password, true
		}
		if entry.Auth != "" {
			if dec, err := base64.StdEncoding.DecodeString(entry.Auth); err == nil {
				u, p, ok := strings.Cut(string(dec), ":")
				if ok {
					return u, p, true
				}
			}
		}
	}
	return "", "", false
}

func parseImageRef(ref string) (registry, repo, reference string) {
	registry = "registry-1.docker.io"
	rest := ref
	if before, after, ok := strings.Cut(ref, "/"); ok {
		if strings.Contains(before, ".") || strings.Contains(before, ":") || before == "localhost" {
			registry = before
			if registry == "docker.io" || registry == "index.docker.io" {
				registry = "registry-1.docker.io"
			}
			rest = after
		}
	}
	if registry == "registry-1.docker.io" && !strings.Contains(rest, "/") {
		rest = "library/" + rest
	}
	if before, after, ok := strings.Cut(rest, "@"); ok {
		return registry, before, after
	}
	if idx := strings.LastIndex(rest, ":"); idx >= 0 && !strings.Contains(rest[idx:], "/") {
		return registry, rest[:idx], rest[idx+1:]
	}
	return registry, rest, "latest"
}

func validateImageRef(ref string) error {
	if ref == "" || strings.ContainsAny(ref, " \t\r\n?#\\") || strings.Contains(ref, "..") {
		return fmt.Errorf("invalid image reference %q", ref)
	}
	return nil
}

func ociDigest(body []byte) string {
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func validOCIDigest(digest string) bool {
	value, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(value) != sha256.Size*2 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func readOCIResponse(resp *http.Response, limit int64) ([]byte, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err == nil && int64(len(body)) > limit {
		return nil, fmt.Errorf("OCI response exceeds %d bytes", limit)
	}
	return body, err
}

func resolveOCIImage(
	ctx context.Context, client *http.Client, scheme, imageRef string, auths dockerAuthConfig,
) (controlplane.RunnerImageMeta, error) {
	if err := validateImageRef(imageRef); err != nil {
		return controlplane.RunnerImageMeta{}, err
	}
	if client == nil {
		client = netguard.NewHTTPClient(netguard.TransportOptions{DenyPrivate: true})
	}
	if scheme == "" {
		scheme = "https"
	}
	registry, repo, reference := parseImageRef(imageRef)
	if registry == "" || repo == "" || reference == "" || strings.Contains(registry, "@") {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("invalid image reference %q", imageRef)
	}
	base := fmt.Sprintf("%s://%s/v2/%s", scheme, registry, repo)

	accept := strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", ")

	//nolint:bodyclose // Responses returned by this request factory are closed by readOCIResponse or fetchOCIBlob.
	doReq := ociRequests(ctx, client, scheme, registry, auths)

	resp, err := doReq(base+"/manifests/"+reference, accept)
	if err != nil {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("fetch manifest %q: %w", imageRef, err)
	}
	body, err := readOCIResponse(resp, 4<<20)
	if err != nil {
		return controlplane.RunnerImageMeta{}, err
	}
	if resp.StatusCode >= 300 {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("fetch manifest %q: HTTP %d: %s", imageRef,
			resp.StatusCode, strings.TrimSpace(string(body)))
	}

	digest := ociDigest(body)
	if header := resp.Header.Get("Docker-Content-Digest"); header != "" && header != digest {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("registry manifest digest does not match body for %q", imageRef)
	}
	if strings.Contains(imageRef, "@") && reference != digest {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("manifest digest does not match image pin for %q", imageRef)
	}

	var manifest ociManifest
	if err := json.Unmarshal(body, &manifest); err != nil {
		return controlplane.RunnerImageMeta{}, fmt.Errorf("decode manifest %q: %w", imageRef, err)
	}

	if len(manifest.Manifests) > 0 && manifest.Config.Digest == "" {
		chosen := manifest.platformDigest()
		if !validOCIDigest(chosen) {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("invalid platform manifest digest %q", chosen)
		}
		mresp, err := doReq(base+"/manifests/"+chosen, "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
		if err != nil {
			return controlplane.RunnerImageMeta{}, err
		}
		mbody, err := readOCIResponse(mresp, 4<<20)
		if err != nil {
			return controlplane.RunnerImageMeta{}, err
		}
		if mresp.StatusCode >= 300 {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("fetch platform manifest %q: HTTP %d", chosen, mresp.StatusCode)
		}
		if ociDigest(mbody) != chosen {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("platform manifest digest mismatch for %q", chosen)
		}
		manifest.Config.Digest = ""
		if err := json.Unmarshal(mbody, &manifest); err != nil {
			return controlplane.RunnerImageMeta{}, err
		}
	}

	meta := controlplane.RunnerImageMeta{Digest: digest}
	if manifest.Config.Digest != "" {
		if !validOCIDigest(manifest.Config.Digest) {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("invalid image configuration digest %q", manifest.Config.Digest)
		}
		cbody, err := fetchOCIBlob(ctx, client, scheme, doReq, base+"/blobs/"+manifest.Config.Digest)
		if err != nil {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("fetch config blob %q: %w", manifest.Config.Digest, err)
		}
		if ociDigest(cbody) != manifest.Config.Digest {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("image configuration digest mismatch for %q", manifest.Config.Digest)
		}
		var imgCfg struct {
			Config struct {
				Entrypoint []string `json:"Entrypoint"`
				Cmd        []string `json:"Cmd"`
				User       string   `json:"User"`
			} `json:"config"`
		}
		if err := json.Unmarshal(cbody, &imgCfg); err != nil {
			return controlplane.RunnerImageMeta{}, fmt.Errorf("decode config blob %q: %w", manifest.Config.Digest, err)
		}
		meta.Entrypoint = imgCfg.Config.Entrypoint
		meta.Cmd = imgCfg.Config.Cmd
		meta.User = imgCfg.Config.User
	}
	return meta, nil
}

type ociManifest struct {
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
	Config struct {
		Digest string `json:"digest"`
	} `json:"config"`
}

func (manifest ociManifest) platformDigest() string {
	targetArch := runtime.GOARCH
	var chosen string
	for _, m := range manifest.Manifests {
		if m.Platform.OS == "linux" && m.Platform.Architecture == targetArch {
			chosen = m.Digest
			break
		}
	}
	if chosen == "" {
		for _, m := range manifest.Manifests {
			if m.Platform.OS == "linux" {
				chosen = m.Digest
				break
			}
		}
	}
	if chosen == "" {
		chosen = manifest.Manifests[0].Digest
	}
	return chosen
}

func ociRequests(
	ctx context.Context, client *http.Client, scheme, registry string, auths dockerAuthConfig,
) func(string, string) (*http.Response, error) {
	var token string
	return func(u, hdrAccept string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		if hdrAccept != "" {
			req.Header.Set("Accept", hdrAccept)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		} else if user, pass, ok := auths.credentialsFor(registry); ok {
			req.SetBasicAuth(user, pass)
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusUnauthorized {
			www := resp.Header.Get("WWW-Authenticate")
			_ = resp.Body.Close()
			if www == "" {
				return nil, fmt.Errorf("HTTP 401 unauthorized")
			}
			tok, err := fetchBearerToken(ctx, client, scheme, www, registry, auths)
			if err != nil {
				return nil, fmt.Errorf("HTTP 401 unauthorized: %w", err)
			}
			if tok == "" {
				return nil, fmt.Errorf("HTTP 401 unauthorized: empty bearer token")
			}
			token = tok
			req2, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			if hdrAccept != "" {
				req2.Header.Set("Accept", hdrAccept)
			}
			req2.Header.Set("Authorization", "Bearer "+token)
			return client.Do(req2)
		}
		return resp, nil
	}

}

// fetchOCIBlob fetches a registry blob while safely following up to 5 HTTP
// redirects (e.g. Docker Hub / GHCR 307 to CDN/S3) without leaking registry
// Authorization headers across hosts. The underlying client.Transport still
// enforces netguard SSRF rules on every hop.
func fetchOCIBlob(
	ctx context.Context,
	client *http.Client,
	defaultScheme string,
	doReq func(u, hdrAccept string) (*http.Response, error),
	blobURL string,
) ([]byte, error) {
	resp, err := doReq(blobURL, "")
	if err != nil {
		return nil, err
	}
	curURL, _ := url.Parse(blobURL)
	for range 5 {
		if resp.StatusCode != http.StatusMovedPermanently &&
			resp.StatusCode != http.StatusFound &&
			resp.StatusCode != http.StatusSeeOther &&
			resp.StatusCode != http.StatusTemporaryRedirect &&
			resp.StatusCode != http.StatusPermanentRedirect {
			break
		}
		loc := resp.Header.Get("Location")
		_ = resp.Body.Close()
		if loc == "" {
			return nil, fmt.Errorf("HTTP %d without Location header", resp.StatusCode)
		}
		nextURL, err := url.Parse(loc)
		if err != nil {
			return nil, fmt.Errorf("invalid redirect Location %q: %w", loc, err)
		}
		if !nextURL.IsAbs() && curURL != nil {
			nextURL = curURL.ResolveReference(nextURL)
		}
		if nextURL.Host == "" || nextURL.User != nil {
			return nil, fmt.Errorf("invalid redirect target %q", loc)
		}
		if nextURL.Scheme != "https" && (defaultScheme != "http" || nextURL.Scheme != "http") {
			return nil, fmt.Errorf("disallowed redirect scheme %q", nextURL.Scheme)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, nextURL.String(), nil)
		if err != nil {
			return nil, err
		}
		resp, err = client.Do(req)
		if err != nil {
			return nil, err
		}
		curURL = nextURL
	}
	body, err := readOCIResponse(resp, 2<<20)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func fetchBearerToken(ctx context.Context, client *http.Client, defaultScheme, wwwAuth, registry string,
	auths dockerAuthConfig) (string, error) {
	if !strings.HasPrefix(strings.ToLower(wwwAuth), "bearer ") {
		return "", nil
	}
	params := parseAuthParams(wwwAuth[7:])
	realm := params["realm"]
	if realm == "" {
		return "", nil
	}
	u, err := url.Parse(realm)
	if err != nil || u.Host == "" || u.User != nil {
		return "", fmt.Errorf("invalid bearer realm %q", realm)
	}
	if u.Scheme != "https" && (defaultScheme != "http" || u.Scheme != "http") {
		return "", fmt.Errorf("disallowed bearer realm scheme %q", u.Scheme)
	}
	q := u.Query()
	if s := params["service"]; s != "" {
		q.Set("service", s)
	}
	if sc := params["scope"]; sc != "" {
		q.Set("scope", sc)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	// Only send Basic credentials when the token realm belongs to the same
	// registry or has explicit credentials for that auth host.
	if realmHost := u.Hostname(); strings.EqualFold(u.Host, registry) || (strings.HasSuffix(registry,
		".docker.io") && strings.HasSuffix(realmHost, ".docker.io")) {
		if user, pass, ok := auths.credentialsFor(registry); ok {
			req.SetBasicAuth(user, pass)
		}
	} else if user, pass, ok := auths.credentialsFor(u.Host); ok {
		req.SetBasicAuth(user, pass)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil {
		return "", err
	}
	if tok.Token != "" {
		return tok.Token, nil
	}
	return tok.AccessToken, nil
}

func parseAuthParams(s string) map[string]string {
	out := make(map[string]string)
	for part := range strings.SplitSeq(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return out
}
