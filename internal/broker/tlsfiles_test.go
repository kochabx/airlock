package broker

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// writeSelfSigned writes a self-signed certificate for cn to dir.
func writeSelfSigned(t *testing.T, dir, cn string) (certFile, keyFile string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(key)
	certFile, keyFile = filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

func commonName(t *testing.T, c *tls.Certificate) string {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	return leaf.Subject.CommonName
}

func TestKeyPairReloadsRotatedFiles(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "first")
	pair, err := LoadKeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pair.every = 0
	if cn := commonName(t, pair.Certificate()); cn != "first" {
		t.Fatalf("cn = %s", cn)
	}
	writeSelfSigned(t, dir, "second")
	if cn := commonName(t, pair.Certificate()); cn != "second" {
		t.Fatalf("rotation not picked up: %s", cn)
	}
	// A half-written rotation keeps serving the last good pair.
	if err := os.WriteFile(keyFile, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cn := commonName(t, pair.Certificate()); cn != "second" {
		t.Fatalf("broken rotation replaced the pair: %s", cn)
	}
	if _, err := LoadKeyPair(certFile, keyFile); err == nil {
		t.Fatal("broken pair loaded")
	}
}

func TestClientTLSValidation(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := writeSelfSigned(t, dir, "client")
	if _, err := ClientTLS("", certFile, ""); err == nil {
		t.Fatal("cert without key accepted")
	}
	if _, err := ClientTLS(keyFile, "", ""); err == nil {
		t.Fatal("non-certificate CA file accepted")
	}
	config, err := ClientTLS(certFile, certFile, keyFile)
	if err != nil || config.RootCAs == nil || config.GetClientCertificate == nil || config.MinVersion != tls.VersionTLS12 {
		t.Fatalf("config = %+v, %v", config, err)
	}
}
