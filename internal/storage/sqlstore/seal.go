package sqlstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"strings"

	"github.com/kochabx/airlock/internal/broker"
)

// Plan documents hold the arguments of pending writes and the results of
// executed ones. With an encryption key, each document is sealed before it
// reaches the database: a fresh random salt per record derives a record key
// from the master key (HKDF-SHA256), and AES-256-GCM seals the document
// with the plan ID as additional data, so a document copied to another
// row, edited or read with another key fails to open.
//
// Stored form: "v1:" + base64(salt[16] || nonce[12] || ciphertext+tag).

const (
	sealPrefix = "v1:"
	saltSize   = 16
	sealInfo   = "airlock plan document v1"
)

var errSealed = errors.New("sealed record cannot be decrypted (wrong key, tampered, or moved to another record)")

// Sealer encrypts plan documents with one master key.
type Sealer struct{ master []byte }

// ParseEncryptionKey accepts a 32-byte key as base64 (standard or URL) or hex.
func ParseEncryptionKey(text string) (*Sealer, error) {
	text = strings.TrimSpace(text)
	for _, decode := range []func(string) ([]byte, error){
		hex.DecodeString,
		base64.StdEncoding.DecodeString, base64.RawStdEncoding.DecodeString,
		base64.URLEncoding.DecodeString, base64.RawURLEncoding.DecodeString,
	} {
		if key, err := decode(text); err == nil && len(key) == 32 {
			return &Sealer{master: key}, nil
		}
	}
	return nil, errors.New("encryption key must be 32 bytes, base64 or hex encoded")
}

// Derive returns a new Sealer whose key is domain-separated from s's master
// key via HKDF-SHA256.
func (s *Sealer) Derive(domain string) (*Sealer, error) {
	if s == nil {
		return nil, errors.New("sealer is nil")
	}
	key, err := DeriveKey(s.master, domain)
	if err != nil {
		return nil, err
	}
	return &Sealer{master: key}, nil
}

// DeriveKey derives a 32-byte subkey from master for domain via HKDF-SHA256.
func DeriveKey(master []byte, domain string) ([]byte, error) {
	if len(master) != 32 {
		return nil, errors.New("master key must be 32 bytes")
	}
	return hkdf.Key(sha256.New, master, nil, domain, 32)
}

// MasterBytes returns a copy of the underlying 32-byte key.
func (s *Sealer) MasterBytes() []byte {
	if s == nil {
		return nil
	}
	out := make([]byte, len(s.master))
	copy(out, s.master)
	return out
}

func (s *Sealer) aead(salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, s.master, salt, sealInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Seal encrypts a document bound to recordID.
func (s *Sealer) Seal(recordID string, plain []byte) (string, error) {
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	aead, err := s.aead(salt)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	out := append(append(salt, nonce...), aead.Seal(nil, nonce, plain, []byte(recordID))...)
	return sealPrefix + base64.StdEncoding.EncodeToString(out), nil
}

// Open decrypts a document sealed for recordID.
func (s *Sealer) Open(recordID, stored string) ([]byte, error) {
	payload, ok := strings.CutPrefix(stored, sealPrefix)
	if !ok {
		return nil, errSealed
	}
	raw, err := base64.StdEncoding.DecodeString(payload)
	if err != nil || len(raw) < saltSize+12+16 {
		return nil, errSealed
	}
	aead, err := s.aead(raw[:saltSize])
	if err != nil {
		return nil, err
	}
	nonce := raw[saltSize : saltSize+aead.NonceSize()]
	plain, err := aead.Open(nil, nonce, raw[saltSize+aead.NonceSize():], []byte(recordID))
	if err != nil {
		return nil, errSealed
	}
	return plain, nil
}

// IsSealed reports whether a stored value was written by Seal.
func IsSealed(stored string) bool { return strings.HasPrefix(stored, sealPrefix) }

// SealJSON marshals v as JSON and encrypts it bound to recordID.
func SealJSON(s broker.Sealer, recordID string, v any) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return s.Seal(recordID, plain)
}

// OpenJSON decrypts a stored payload bound to recordID and unmarshals it into out.
func OpenJSON(s broker.Sealer, recordID, stored string, out any) error {
	plain, err := s.Open(recordID, stored)
	if err != nil {
		return err
	}
	defer clear(plain)
	return json.Unmarshal(plain, out)
}

// normalizeSealer treats a typed nil *Sealer as an absent store key.
func normalizeSealer(sealer broker.Sealer) broker.Sealer {
	if impl, ok := sealer.(*Sealer); ok && impl == nil {
		return nil
	}
	return sealer
}
