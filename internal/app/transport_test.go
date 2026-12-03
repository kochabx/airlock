package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"airlock/internal/controlplane"
	"github.com/alicebob/miniredis/v2"
)

// writeCert writes a self-signed certificate valid for 127.0.0.1 and
// returns the PEM files and the parsed pair.
func writeCert(t *testing.T, dir, name string) (certFile, keyFile string, pair tls.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	certFile, keyFile = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile, pair
}

// TestRedisMutualTLS: the gateway reaches a Redis that requires TLS and a
// client certificate, and refuses to start against an untrusted server.
func TestRedisMutualTLS(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	serverCert, _, serverPair := writeCert(t, dir, "redis")
	clientCert, clientKey, _ := writeCert(t, dir, "airlock")
	server, err := miniredis.RunTLS(&tls.Config{Certificates: []tls.Certificate{serverPair}, ClientAuth: tls.RequireAnyClientCert})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	base, _ := os.ReadFile(path)
	for name, c := range map[string]struct {
		redis string
		ok    bool
	}{
		"mutual tls":       {"redis: {address: \"" + server.Addr() + "\", tls: true, caFile: " + serverCert + ", certFile: " + clientCert + ", keyFile: " + clientKey + "}\n", true},
		"untrusted server": {"redis: {address: \"" + server.Addr() + "\", tls: true, certFile: " + clientCert + ", keyFile: " + clientKey + "}\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, append(append([]byte{}, base...), c.redis...), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := controlplane.Load(path)
			if err != nil {
				t.Fatal(err)
			}
			sink, closeAudit, err := OpenAudit(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAudit()
			gw, err := New(t.Context(), cfg, sink, slog.New(slog.NewTextHandler(io.Discard, nil)))
			if (err == nil) != c.ok {
				t.Fatalf("err = %v", err)
			}
			if err == nil {
				gw.Close()
			}
		})
	}
}

// TestCheckWarnsAboutPlaintextServers: http to another host is a warning,
// loopback http is not.
func TestCheckWarnsAboutPlaintextServers(t *testing.T) {
	dir, path := writeConfig(t, opsTools)
	servers := filepath.Join(dir, "upstreams.yaml")
	b, _ := os.ReadFile(servers)
	b = append(b, "  remote:\n    transport: http\n    endpoint: http://mcp.internal.example:8080/mcp\n  sidecar:\n    transport: http\n    endpoint: http://127.0.0.1:8080/mcp\n"...)
	if err := os.WriteFile(servers, b, 0o600); err != nil {
		t.Fatal(err)
	}
	report := Check(t.Context(), path)
	if got := checkStatus(report, "transport remote"); got != checkWarn {
		t.Fatalf("remote plaintext = %q: %+v", got, report.Checks)
	}
	if got := checkStatus(report, "transport sidecar"); got != "" {
		t.Fatalf("loopback plaintext flagged: %q", got)
	}
	for _, c := range report.Checks {
		if c.Name == "transport remote" && !strings.Contains(c.Hint, "requireDownstreamTls") {
			t.Fatalf("hint does not name the strict switch: %q", c.Hint)
		}
	}
}
