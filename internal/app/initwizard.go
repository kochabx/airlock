package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kochabx/airlock/internal/broker"
	"github.com/kochabx/airlock/internal/controlplane"

	"go.yaml.in/yaml/v3"
)

// `airlock init` writes a starting configuration for one of two profiles:
//
//   - standalone: one replica, SQLite on a local volume, one shared port.
//   - ha: several replicas on PostgreSQL and Redis (TLS), a separate
//     management port and mTLS towards the MCP servers.
//
// Both expose only read tools that an upstream declared read-only (when it
// is reachable) to the readonly role; writes are left as a commented
// example. Credentials are ${VAR} references listed in .env.example.

// Init profiles.
const (
	ProfileStandalone = "standalone"
	ProfileHA         = "ha"
)

// InitOptions are the wizard's answers.
type InitOptions struct {
	Dir         string
	Profile     string
	Environment string
	// Upstreams maps a name to its Streamable HTTP endpoint.
	Upstreams map[string]string
	// Offline skips connecting to upstreams to find their read-only tools.
	Offline bool
	// Force overwrites existing files.
	Force bool
}

// InitResult lists what was written.
type InitResult struct {
	Files []string
	// ReadOnly lists the tools put in each upstream's read rule.
	ReadOnly map[string][]string
	// Unreachable upstreams got a placeholder read rule.
	Unreachable map[string]string
}

// initPlaceholder is matched by no real tool: the rule exposes nothing
// until it is edited.
const initPlaceholder = "REPLACE_WITH_READ_TOOL_NAME"

// Init writes the configuration files into opts.Dir.
func Init(ctx context.Context, opts InitOptions) (InitResult, error) {
	res := InitResult{ReadOnly: map[string][]string{}, Unreachable: map[string]string{}}
	if opts.Profile != ProfileStandalone && opts.Profile != ProfileHA {
		return res, fmt.Errorf("profile must be %s or %s", ProfileStandalone, ProfileHA)
	}
	if opts.Environment == "" {
		opts.Environment = broker.EnvProduction
	}
	if len(opts.Upstreams) == 0 {
		opts.Upstreams = map[string]string{"example": "https://mcp.internal.example/mcp"}
		opts.Offline = true
	}
	files := map[string][]byte{}
	names := slices.Sorted(maps.Keys(opts.Upstreams))
	upstreams := map[string]map[string]any{}
	var rules []map[string]any
	for _, name := range names {
		endpoint := opts.Upstreams[name]
		upstreams[name] = map[string]any{
			"transport": broker.TransportHTTP, "endpoint": endpoint, "timeoutSeconds": 30, "maxConcurrency": 16,
			"circuitBreaker": map[string]any{"failureThreshold": 5, "openSeconds": 30, "halfOpenMaxCalls": 1},
		}
		match := []string{initPlaceholder}
		if !opts.Offline {
			found, err := discoverUpstream(ctx, controlplane.Config{}, name, controlplane.Upstream{Transport: broker.TransportHTTP, Endpoint: endpoint}, []controlplane.Rule{{Match: []string{"*"}}}, nil)
			if err != nil {
				res.Unreachable[name] = err.Error()
			} else {
				var readOnly []string
				for _, t := range found {
					if ok, _ := t.Annotations["readOnlyHint"].(bool); ok {
						readOnly = append(readOnly, t.Name)
					}
				}
				slices.Sort(readOnly)
				res.ReadOnly[name] = readOnly
				if len(readOnly) > 0 {
					match = make([]string, len(readOnly))
					for i, n := range readOnly {
						match[i] = globLiteral(n)
					}
				}
			}
		}
		rules = append(rules, map[string]any{
			"name": name + "-read", "upstream": name, "prefix": name + ".", "match": match,
			"access": string(broker.AccessRead), "scope": broker.ScopeUpstream,
		})
	}
	var err error
	if files["upstreams.yaml"], err = initYAML(
		"# MCP servers behind airlock. Credentials are ${VAR} references.\n", map[string]any{"upstreams": upstreams}); err != nil {
		return res, err
	}
	exportsDoc, err := initYAML(`# Exposure rules. Every matched tool is recorded for review first
# ("airlock exports review"); only approved descriptors are served.
`, map[string]any{"rules": rules})
	if err != nil {
		return res, err
	}
	files["exports.yaml"] = append(exportsDoc, []byte(`# Write tools need an approved plan. Example:
#  - name: example-write
#    upstream: example
#    prefix: example.
#    match: [restart_deployment]
#    access: write
#    scope: namespace
#    approval: true
`)...)
	main, env := initMain(opts)
	files["airlock.yaml"] = main
	files[".env.example"] = env
	if opts.Profile == ProfileHA {
		certs, err := devCertificates()
		if err != nil {
			return res, err
		}
		maps.Copy(files, certs)
	}
	if !opts.Force {
		for name := range files {
			if _, err := os.Stat(filepath.Join(opts.Dir, name)); err == nil {
				return res, fmt.Errorf("%s exists; pass --force to overwrite", filepath.Join(opts.Dir, name))
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(files)) {
		path := filepath.Join(opts.Dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return res, err
		}
		mode := os.FileMode(0o644)
		if strings.HasSuffix(name, ".key") {
			mode = 0o600
		}
		if err := os.WriteFile(path, files[name], mode); err != nil {
			return res, err
		}
		res.Files = append(res.Files, path)
	}
	if opts.Profile == ProfileStandalone {
		if err := os.MkdirAll(filepath.Join(opts.Dir, "data"), 0o700); err != nil {
			return res, err
		}
	}
	return res, nil
}

func initYAML(header string, doc any) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(header)
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), enc.Close()
}

// initMain renders airlock.yaml and the matching .env.example.
func initMain(opts InitOptions) (main, env []byte) {
	var b strings.Builder
	fmt.Fprintf(&b, "# Generated by `airlock init --profile %s`. Validate with `airlock check`.\n", opts.Profile)
	fmt.Fprintf(&b, "environment: %s\n", opts.Environment)
	e := strings.Builder{}
	e.WriteString("# Copy to .env, fill in, and load it before starting airlock\n")
	e.WriteString("# (set -a; . ./.env; set +a). Never commit the filled-in file.\n\n")
	e.WriteString("# 32-byte key: openssl rand -base64 32\n")
	e.WriteString("AIRLOCK_SECRET_KEY=\n")
	switch opts.Profile {
	case ProfileStandalone:
		b.WriteString(`listen: 0.0.0.0:8080
# Review, admin and console routes on their own port (keep it internal).
adminListen: 0.0.0.0:8081
# One replica: plans, users, tool reviews and the audit index live in SQLite.
storage:
  path: data/airlock.db
`)
	case ProfileHA:
		b.WriteString(`listen: 0.0.0.0:8080
# Review, admin and console routes on their own port (keep it internal).
adminListen: 0.0.0.0:8081
# mTLS towards https MCP servers; replace the development CA in certs/
# with your own before production.
tls:
  caFile: certs/ca.crt
  certFile: certs/client.crt
  keyFile: certs/client.key
storage:
  postgres:
    dsn: "${AIRLOCK_PLANS_DSN}"
  redis:
    address: redis:6379
    password: "${AIRLOCK_REDIS_PASSWORD}"
    tls: {}
`)
		e.WriteString("\n# postgres://airlock:PASSWORD@postgres:5432/airlock?sslmode=verify-full\nAIRLOCK_PLANS_DSN=\n")
		e.WriteString("AIRLOCK_REDIS_PASSWORD=\n")
	}
	b.WriteString(`secretKey: "${AIRLOCK_SECRET_KEY}"
upstreamsFile: upstreams.yaml
exportsFile: exports.yaml
roles:
  readonly:
    enabled: true
    permissions:
      - kind: tool
        access: [read]
        match: ["*"]
        upstreams:
`)
	for _, name := range slices.Sorted(maps.Keys(opts.Upstreams)) {
		fmt.Fprintf(&b, "          - %q\n", globLiteral(name))
	}
	b.WriteString(`audit:
  stderr: true
  failure: block
  hashChain: true
limits:
  perPrincipal: 100
  perTenant: 200
  global: 1000
`)
	return []byte(b.String()), []byte(e.String())
}

// devCertificates makes a development CA and a client certificate signed by
// it, for mTLS between airlock and the MCP servers in a test setup.
func devCertificates() (map[string][]byte, error) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: "airlock development CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	clientDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "airlock"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(0, 3, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}, ca, &clientKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{
		"certs/ca.crt":     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		"certs/client.crt": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: clientDER}),
	}
	for name, key := range map[string]*ecdsa.PrivateKey{"certs/ca.key": caKey, "certs/client.key": clientKey} {
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return nil, err
		}
		out[name] = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	}
	return out, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		panic(errors.New("crypto/rand failed"))
	}
	return n
}
