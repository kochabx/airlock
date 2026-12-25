package connector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func writeClientCert(t *testing.T, dir, cn string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// TestHTTPClientMutualTLS: the client presents its certificate, a server
// requiring one refuses clients without it, and a certificate rotated on
// disk is used for the next connection.
func TestHTTPClientMutualTLS(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.TLS.PeerCertificates[0].Subject.CommonName)
		mu.Unlock()
	}))
	server.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	server.StartTLS()
	defer server.Close()

	dir := t.TempDir()
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := writeClientCert(t, dir, "airlock-1")

	anonymous, err := HTTPClient(t.Context(), Upstream{TLS: &TLS{CAFile: caFile}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := anonymous.Get(server.URL); err == nil {
		resp.Body.Close()
		t.Fatal("server requiring a client certificate accepted none")
	}

	client, err := HTTPClient(t.Context(), Upstream{TLS: &TLS{CAFile: caFile, CertFile: certFile, KeyFile: keyFile}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	get := func() {
		t.Helper()
		resp, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	get()
	time.Sleep(1100 * time.Millisecond) // past the reload check interval
	writeClientCert(t, dir, "airlock-2")
	client.CloseIdleConnections()
	get()
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 || seen[0] != "airlock-1" || seen[1] != "airlock-2" {
		t.Fatalf("client certificates seen %v", seen)
	}
	if _, err := HTTPClient(t.Context(), Upstream{TLS: &TLS{CertFile: certFile}}, nil); err == nil {
		t.Fatal("certificate without key accepted")
	}
}
