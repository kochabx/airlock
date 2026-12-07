package broker

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// KeyPair serves a certificate and key from files and reloads them when
// either file changes, so certificates rotated on disk (cert-manager,
// Vault agent) take effect on the next handshake without a restart. A
// rotation that leaves an unreadable or mismatched pair keeps serving the
// last good pair.
type KeyPair struct {
	certFile, keyFile string
	// every bounds how often the files are checked for changes.
	every time.Duration

	mu      sync.Mutex
	current *tls.Certificate
	stamp   string
	checked time.Time
}

// LoadKeyPair reads the pair once and fails when it does not load.
func LoadKeyPair(certFile, keyFile string) (*KeyPair, error) {
	k := &KeyPair{certFile: certFile, keyFile: keyFile, every: time.Second}
	if err := k.reload(); err != nil {
		return nil, err
	}
	return k, nil
}

// Certificate returns the current pair, reloading it when the files changed.
func (k *KeyPair) Certificate() *tls.Certificate {
	k.mu.Lock()
	defer k.mu.Unlock()
	if time.Since(k.checked) >= k.every {
		k.checked = time.Now()
		if stamp, err := k.fileStamp(); err == nil && stamp != k.stamp {
			_ = k.reloadLocked()
		}
	}
	return k.current
}

// GetCertificate is the tls.Config hook for servers.
func (k *KeyPair) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return k.Certificate(), nil
}

// GetClientCertificate is the tls.Config hook for clients.
func (k *KeyPair) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return k.Certificate(), nil
}

func (k *KeyPair) reload() error {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.reloadLocked()
}

func (k *KeyPair) reloadLocked() error {
	stamp, err := k.fileStamp()
	if err != nil {
		return err
	}
	pair, err := tls.LoadX509KeyPair(k.certFile, k.keyFile)
	if err != nil {
		return fmt.Errorf("certificate %s: %w", k.certFile, err)
	}
	k.current, k.stamp = &pair, stamp
	return nil
}

// fileStamp changes whenever either file is replaced or rewritten.
func (k *KeyPair) fileStamp() (string, error) {
	var stamp strings.Builder
	for _, name := range []string{k.certFile, k.keyFile} {
		info, err := os.Stat(name)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&stamp, "%d:%d;", info.ModTime().UnixNano(), info.Size())
	}
	return stamp.String(), nil
}

// ClientTLS builds a client configuration: caFile adds trusted roots to the
// system pool, certFile/keyFile present a reloading client certificate (mTLS).
func ClientTLS(caFile, certFile, keyFile string) (*tls.Config, error) {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // G304: operator-configured CA bundle path
		if err != nil {
			return nil, err
		}
		roots, err := x509.SystemCertPool()
		if err != nil {
			return nil, err
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("invalid CA file %s", caFile)
		}
		config.RootCAs = roots
	}
	if (certFile == "") != (keyFile == "") {
		return nil, errors.New("certFile and keyFile must be set together")
	}
	if certFile != "" {
		pair, err := LoadKeyPair(certFile, keyFile)
		if err != nil {
			return nil, err
		}
		config.GetClientCertificate = pair.GetClientCertificate
	}
	return config, nil
}
